import { type FormEvent, type ReactNode, useEffect, useRef, useState } from "react";

import { AppSetup, type AppSetupAnswer, CodeInput, KeyAdd, RecoveryCodes } from "./TwoStep";
import { askKey, createKey, keyRefusal, keysSupported } from "./webauthn";

// The sign-in token (preauth) is single-use and lives 5 minutes, so a fresh
// one is taken for every attempt (#260): a typo or a page left open after an
// inactivity sign-out would otherwise fail every attempt as "incorrect".
async function preauth(signal: AbortSignal | null = null): Promise<string> {
  const response = await fetch("/auth/v1/preauth", { cache: "no-store", credentials: "same-origin", signal });
  if (!response.ok) throw new Error("preauth");
  return ((await response.json()) as { csrf_token: string }).csrf_token;
}

/** The notice after a refused single sign-on attempt. */
export function SsoFailed({ failed }: { failed: boolean }) {
  return failed ? <p className="confirm__error" role="alert">Single sign-on did not work. Try again, or ask an administrator.</p> : null;
}

/** The single sign-on button below the password form (#691), after "or". */
export function SsoOption({ enabled }: { enabled: boolean }) {
  if (!enabled) return null;
  return (
    <>
      <p className="signin__or">or</p>
      <a className="button" href="/auth/sso/start">Sign in with single sign-on</a>
    </>
  );
}

/** What the server asks for after a right password (#691): with `code`,
 * the methods they may use; with `set_up`, the ones they may set up. */
type Step = { kind: "code" | "set_up"; name: string; csrf_token: string; app: boolean; key: boolean };
type KeyOptions = { publicKey: Record<string, unknown> };
type Problem = { code?: string; title?: string };

function Card({ title, children, onSubmit }: Readonly<{ title: string; children: ReactNode; onSubmit?: (event: FormEvent) => void }>) {
  return (
    <main className="signin">
      <form className="signin__card" onSubmit={(event) => { event.preventDefault(); onSubmit?.(event); }}>
        <picture>
          <source srcSet={`${import.meta.env.BASE_URL}brand/openvibes-wordmark-dark.svg`} media="(prefers-color-scheme: dark)" />
          <img className="signin__logo" src={`${import.meta.env.BASE_URL}brand/openvibes-wordmark-light.svg`} alt="OpenVIBES" />
        </picture>
        <h1>{title}</h1>
        {children}
      </form>
    </main>
  );
}

/** `onSignedIn` gets the password typed, so a one-time password need not be typed again (#576). */
export function SignIn({ onDemo, onSignedIn }: { onDemo?: (() => void) | undefined; onSignedIn: (password: string) => void }) {
  const [ready, setReady] = useState(false);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [sso, setSso] = useState({ enabled: false, passwords: true });
  const [step, setStep] = useState<Step>();
  const [recovery, setRecovery] = useState(false);
  const [code, setCode] = useState("");
  const [setup, setSetup] = useState<AppSetupAnswer>();
  const [codes, setCodes] = useState<{ list: string[]; note: string }>();
  const [keySetup, setKeySetup] = useState(false);
  // Kept until the second step is passed, for the one-time password flow.
  const typed = useRef("");
  const failed = typeof window !== "undefined" && new URLSearchParams(window.location.search).get("sso") === "failed";

  // Single sign-on is offered when an administrator turned it on and set it
  // up; password sign-in may be turned off while it is (#691).
  useEffect(() => {
    const controller = new AbortController();
    fetch("/auth/v1/sso", { cache: "no-store", credentials: "same-origin", signal: controller.signal })
      .then((response) => (response.ok ? (response.json() as Promise<{ enabled: boolean; passwords?: boolean }>) : { enabled: false, passwords: true }))
      .then((status) => setSso({ enabled: status.enabled, passwords: status.passwords ?? true }))
      .catch(() => undefined);
    return () => controller.abort();
  }, []);

  // Only checks that sign-in is available; each attempt takes its own token.
  useEffect(() => {
    const controller = new AbortController();
    preauth(controller.signal)
      .then(() => setReady(true))
      .catch(() => { if (!controller.signal.aborted) setError("Sign in is unavailable. Is the console service running?"); });
    return () => controller.abort();
  }, []);

  const restart = (why?: string) => {
    setStep(undefined);
    setSetup(undefined);
    setCodes(undefined);
    setKeySetup(false);
    setRecovery(false);
    setCode("");
    typed.current = "";
    setError(why);
  };

  const submit = async () => {
    if (!ready || busy) return;
    setBusy(true);
    setError(undefined);
    try {
      const csrf = await preauth();
      const response = await fetch("/auth/v1/login", {
        method: "POST", cache: "no-store", credentials: "same-origin",
        headers: { "content-type": "application/json", "x-csrf-token": csrf },
        body: JSON.stringify({ username, password }),
      });
      if (response.ok) {
        const answer = (await response.json()) as { authenticated: boolean; second_step?: Step };
        if (answer.second_step) { typed.current = password; setStep(answer.second_step); return; }
        onSignedIn(password);
        return;
      }
      const problem = (await response.json().catch(() => ({}))) as Problem;
      setError(problem.code === "password_signin_off" ? "Password sign-in is off: sign in with single sign-on."
        : response.status === 401 ? "Username or password is incorrect."
          : response.status === 429 ? "Too many attempts. Wait a minute and try again." : "Sign in failed. Reload and try again.");
    } catch {
      setError("The console could not be reached.");
    } finally {
      setPassword("");
      setBusy(false);
    }
  };

  /** A request of the second step; the answer, or the problem shown. */
  const stepCall = async <T,>(path: string, body?: unknown): Promise<T> => {
    const response = await fetch(path, {
      method: "POST", cache: "no-store", credentials: "same-origin",
      headers: { "content-type": "application/json", "x-csrf-token": step?.csrf_token ?? "" },
      body: JSON.stringify(body ?? null),
    });
    if (response.ok) return (await response.json()) as T;
    const problem = (await response.json().catch(() => ({}))) as Problem;
    if (problem.code === "second_step_expired" || problem.code === "second_step_locked") restart(problem.title);
    throw new Error(problem.title ?? "That did not work. Try again.");
  };

  const sendCode = async () => {
    if (busy) return;
    setBusy(true);
    setError(undefined);
    try {
      await stepCall("/auth/v1/second-step", { code });
      onSignedIn(typed.current);
    } catch (e) {
      if (step) setError((e as Error).message);
      setCode("");
    } finally {
      setBusy(false);
    }
  };

  const signInWithKey = async () => {
    if (busy) return;
    setBusy(true);
    setError(undefined);
    try {
      const credential = await askKey(await stepCall<KeyOptions>("/auth/v1/second-step/key/start"));
      await stepCall("/auth/v1/second-step/key", { credential });
      onSignedIn(typed.current);
    } catch (e) {
      if (step) setError(keyRefusal(e));
    } finally {
      setBusy(false);
    }
  };

  // The first method brings the recovery codes; with none (an earlier
  // method made them) the sign-in is done.
  const setUpDone = (list: string[] | undefined, note: string) => {
    if (list?.length) setCodes({ list, note });
    else onSignedIn(typed.current);
  };

  const addKey = async (name: string) => {
    const credential = await createKey(await stepCall<KeyOptions>("/auth/v1/second-step/key/set-up/start"));
    const answer = await stepCall<{ recovery_codes?: string[] }>("/auth/v1/second-step/key/set-up", { name, credential });
    setUpDone(answer.recovery_codes, "The key is added");
  };

  const startSetup = async () => {
    setBusy(true);
    setError(undefined);
    try { setSetup(await stepCall<AppSetupAnswer>("/auth/v1/second-step/app")); } catch (e) { setError((e as Error).message); } finally { setBusy(false); }
  };

  if (codes) {
    return <Card title="Save your recovery codes"><RecoveryCodes codes={codes.list} note={codes.note} onDone={() => onSignedIn(typed.current)} /></Card>;
  }
  if (step?.kind === "set_up" && keySetup) {
    return <Card title="Add a security key or passkey"><KeyAdd add={addKey} onCancel={() => setKeySetup(false)} /></Card>;
  }
  if (step?.kind === "set_up" && setup) {
    return (
      <Card title="Set up an authenticator app">
        <AppSetup setup={setup} onCancel={() => setSetup(undefined)}
          confirm={async (typedCode) => setUpDone((await stepCall<{ recovery_codes?: string[] }>("/auth/v1/second-step/app/confirm", { code: typedCode })).recovery_codes, "The authenticator app is set up")} />
      </Card>
    );
  }
  if (step?.kind === "set_up") {
    return (
      <Card title="Set up two-step sign-in">
        <p className="subtle">Your role needs a second step after the password. Set one up to go on; it takes a minute.</p>
        {error && <p className="confirm__error" role="alert">{error}</p>}
        {step.app && <button className="button button--primary" type="button" disabled={busy} onClick={() => void startSetup()}>Use an authenticator app</button>}
        {step.key && keysSupported() && (
          <button className={step.app ? "button" : "button button--primary"} type="button" disabled={busy} onClick={() => { setError(undefined); setKeySetup(true); }}>
            Use a security key or passkey
          </button>
        )}
        <p className="subtle">Then save the recovery codes it shows. Questions? Ask your administrator.</p>
        <button className="link-button" type="button" onClick={() => restart()}>Sign out</button>
      </Card>
    );
  }
  if (step) {
    const key = step.key && keysSupported();
    // Nothing that works here (keys while the console is reached by an
    // address, or in this browser): only a recovery code.
    const onlyCodes = !step.app && !key;
    const rec = recovery || onlyCodes;
    const typing = rec || step.app;
    const ask = rec ? "Now type one of your recovery codes." : step.app ? "Now type the code from your authenticator app." : "Now use your security key or passkey.";
    return (
      <Card title="Two-step sign-in" onSubmit={() => void (typing ? sendCode() : signInWithKey())}>
        <p className="subtle">Password accepted for {step.name}. {ask}</p>
        {rec
          ? <label className="field">Recovery code<input className="input mono" autoComplete="off" required autoFocus value={code} onChange={(e) => setCode(e.target.value)} /></label>
          : step.app && <CodeInput value={code} onChange={setCode} />}
        {error && <p className="confirm__error" role="alert">{error}</p>}
        {typing && <button className="button button--primary" type="submit" disabled={busy || (!rec && code.length !== 6)}>{busy ? "Checking…" : "Continue"}</button>}
        {key && !rec && (
          <>
            {typing && <p className="signin__or">or</p>}
            <button className={typing ? "button" : "button button--primary"} type="button" disabled={busy} onClick={() => void signInWithKey()}>
              {busy && !typing ? "Waiting for your key…" : "Use a security key or passkey"}
            </button>
          </>
        )}
        {!onlyCodes && (
          <button className="link-button" type="button" onClick={() => { setRecovery(!recovery); setCode(""); setError(undefined); }}>
            {!recovery ? "Use a recovery code" : step.app ? "Use the authenticator app" : "Use a security key"}
          </button>
        )}
        <button className="link-button" type="button" onClick={() => restart()}>Sign in as someone else</button>
      </Card>
    );
  }
  if (sso.enabled && !sso.passwords) {
    return (
      <Card title="Sign in">
        <SsoFailed failed={failed} />
        <p className="subtle">This console signs in through your organisation's identity provider.</p>
        <a className="button button--primary" href="/auth/sso/start">Sign in with single sign-on</a>
        {onDemo && <button className="link-button" type="button" onClick={onDemo}>Explore the demo instead</button>}
      </Card>
    );
  }
  return (
    <Card title="Sign in" onSubmit={() => void submit()}>
      <SsoFailed failed={failed} />
      <label className="field">Username<input className="input" autoComplete="username" required value={username} onChange={(e) => setUsername(e.target.value)} /></label>
      <label className="field">Password<input className="input" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} /></label>
      {error && <p className="confirm__error" role="alert">{error}</p>}
      <button className="button button--primary" type="submit" disabled={!ready || busy}>{busy ? "Signing in…" : "Sign in"}</button>
      <SsoOption enabled={sso.enabled} />
      {onDemo && <button className="link-button" type="button" onClick={onDemo}>Explore the demo instead</button>}
    </Card>
  );
}
