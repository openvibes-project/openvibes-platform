// Two-step sign-in (#691; approved screens mfa-02 to mfa-06): the account
// menu's dialog, setting an authenticator app up (QR code or typed key,
// then a confirming code), adding security keys and passkeys (a name, then
// the browser), and the recovery codes, shown once. The sign-in page's
// forced set-up uses the same pieces.
import { type FormEvent, useState } from "react";

import { ApiError, invalidate, request, useResource } from "../api/client";
import { ago, date } from "../ui/format";
import { Icon } from "../ui/Icon";
import { toast } from "../ui/toast";
import { DialogHead, Modal } from "../views/admin/people/NewPersonDialog";
import { createKey, keyRefusal, keysSupported } from "./webauthn";

export type AppSetupAnswer = { key: string; qr_size: number; qr_path: string };
type KeyView = { key_id: string; name: string; created_at: string; last_used_at: string | null };
type TwoStepView = {
  password_user: boolean; required: boolean; app: boolean; app_added: string | null; app_last_used: string | null;
  keys: KeyView[]; apps_allowed: boolean; keys_allowed: boolean; keys_need_a_name: boolean; recovery_codes_left: number;
};

/** The QR code the server drew, as an inline SVG (no data: images under the
 * page's policy), at a whole 4 px per module so every square is crisp (#703). */
export function QrCode({ size, path }: Readonly<{ size: number; path: string }>) {
  return (
    <svg className="qr" width={size * 4} height={size * 4} viewBox={`0 0 ${size} ${size}`} shapeRendering="crispEdges" role="img" aria-label="QR code for the authenticator app">
      <rect width={size} height={size} fill="#fff" />
      <path d={path} fill="#000" />
    </svg>
  );
}

/** Six digits, shown as `482 913`; anything else is dropped as it is typed. */
export function CodeInput({ value, onChange, label = "Code", autoFocus = true }: Readonly<{ value: string; onChange: (code: string) => void; label?: string; autoFocus?: boolean }>) {
  const digits = value.replace(/\D/g, "").slice(0, 6);
  const shown = digits.length > 3 ? `${digits.slice(0, 3)} ${digits.slice(3)}` : digits;
  return (
    <label className="field">{label}
      <input className="input code-input" inputMode="numeric" autoComplete="one-time-code" required autoFocus={autoFocus}
        value={shown} onChange={(e) => onChange(e.target.value.replace(/\D/g, "").slice(0, 6))} />
    </label>
  );
}

function why(error: unknown, otherwise: string): string {
  return error instanceof ApiError ? error.message : otherwise;
}

/** Scan or type the key, then confirm with a code; `confirm` answers the recovery codes. */
export function AppSetup({ setup, confirm, onCancel }: Readonly<{
  setup: AppSetupAnswer;
  confirm: (code: string) => Promise<void>;
  onCancel: () => void;
}>) {
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (busy || code.length !== 6) return;
    setBusy(true);
    setError(undefined);
    confirm(code).catch((e: unknown) => { setError(why(e, "That did not work. Try again.")); setCode(""); }).finally(() => setBusy(false));
  };
  return (
    <form className="stack" onSubmit={submit}>
      <p className="subtle">Scan this with the app, then type the 6-digit code it shows.</p>
      <div className="app-setup">
        <QrCode size={setup.qr_size} path={setup.qr_path} />
        <div className="stack">
          <div><span className="subtle">Or type this key into the app</span><div className="mono app-setup__key">{setup.key}</div>
            <span className="subtle">Time-based, 6 digits, every 30 seconds</span></div>
          <CodeInput label="Code from the app" value={code} onChange={setCode} />
        </div>
      </div>
      {error && <p className="confirm__error" role="alert">{error}</p>}
      <div className="row row--end">
        <button type="button" className="link-button" onClick={onCancel}>Cancel</button>
        <button type="submit" className="button button--primary" disabled={busy || code.length !== 6}>{busy ? "Checking…" : "Confirm"}</button>
      </div>
    </form>
  );
}

/** Name a key, then follow the browser (mfa-05); `add` runs the browser's part. */
export function KeyAdd({ add, onCancel }: Readonly<{ add: (name: string) => Promise<void>; onCancel: () => void }>) {
  const [name, setName] = useState("");
  const [waiting, setWaiting] = useState(false);
  const [error, setError] = useState<string>();
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (waiting || !name.trim()) return;
    setWaiting(true);
    setError(undefined);
    add(name.trim()).catch((e: unknown) => setError(keyRefusal(e))).finally(() => setWaiting(false));
  };
  return (
    <form className="stack" onSubmit={submit}>
      <p className="subtle">Give it a name you will recognise, then follow your browser: touch the key, or confirm with your device's fingerprint, face or PIN.</p>
      <label className="field">Name<input className="input" maxLength={64} required autoFocus value={name} onChange={(e) => setName(e.target.value)} /></label>
      {waiting && <div className="key-wait" role="status"><Icon name="enrollment" size={18} /> Waiting for your key… touch it now.</div>}
      {error && <p className="confirm__error" role="alert">{error}</p>}
      <div className="row row--end">
        <button type="button" className="link-button" onClick={onCancel}>Cancel</button>
        <button type="submit" className="button button--primary" disabled={waiting || !name.trim()}>Add</button>
      </div>
    </form>
  );
}

/** The ten codes, shown once, with Copy and Download as text. */
export function RecoveryCodes({ codes, note, onDone }: Readonly<{ codes: string[]; note?: string | undefined; onDone: () => void }>) {
  const text = codes.join("\n") + "\n";
  const download = () => {
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
    const link = Object.assign(document.createElement("a"), { href: url, download: "openvibes-recovery-codes.txt" });
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  };
  return (
    <div className="stack">
      <p className="subtle">Each code signs you in once if you lose your phone or key. They are shown only now: keep them somewhere safe, away from this computer.</p>
      <ul className="recovery-codes mono">{codes.map((c) => <li key={c}>{c}</li>)}</ul>
      <div className="row">
        <button type="button" className="button" onClick={() => { void navigator.clipboard?.writeText(text); toast("Copied"); }}>Copy</button>
        <button type="button" className="button" onClick={download}>Download as text</button>
      </div>
      <div className="row row--between">
        <span className="subtle">{note && <><Icon name="check" size={14} /> {note}</>}</span>
        <button type="button" className="button button--primary" onClick={onDone}>I have saved them</button>
      </div>
    </div>
  );
}

const PATH = "/api/v1/session/two-step";

const used = (at: string | null) => (at ? `last used ${ago(at)}` : "never used");

/** The account menu's Two-step sign-in. */
export function TwoStepDialog({ onClose }: Readonly<{ onClose: () => void }>) {
  const { data } = useResource<TwoStepView>(PATH);
  const reload = () => invalidate(PATH);
  const [setup, setSetup] = useState<AppSetupAnswer>();
  const [adding, setAdding] = useState(false);
  const [codes, setCodes] = useState<{ list: string[]; note?: string | undefined }>();
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);

  const act = (run: () => Promise<void>, failed: string) => {
    setBusy(true);
    setError(undefined);
    run().catch((e: unknown) => setError(why(e, failed))).finally(() => setBusy(false));
  };
  // The first method brings the recovery codes; later ones keep them.
  const added = (list: string[], note: string) => {
    if (list.length > 0) setCodes({ list, note });
    else toast(note);
    reload();
  };
  const start = () => act(async () => setSetup(await request<AppSetupAnswer>("POST", `${PATH}/app`)), "The app could not be set up.");
  const confirm = async (code: string) => {
    const answer = await request<{ recovery_codes: string[] }>("POST", `${PATH}/app/confirm`, { code });
    setSetup(undefined);
    added(answer.recovery_codes, "The authenticator app is set up");
  };
  const addKey = async (name: string) => {
    const options = await request<{ publicKey: Record<string, unknown> }>("POST", `${PATH}/keys/start`);
    const credential = await createKey(options);
    const answer = await request<{ recovery_codes: string[] }>("POST", `${PATH}/keys`, { name, credential });
    setAdding(false);
    added(answer.recovery_codes, "The key is added");
  };
  const remove = () => act(async () => { await request("DELETE", `${PATH}/app`); toast("Authenticator app removed"); reload(); }, "The app could not be removed.");
  const removeKey = (key: KeyView) => act(async () => {
    await request("DELETE", `${PATH}/keys/${encodeURIComponent(key.key_id)}`);
    toast(`${key.name} removed`);
    reload();
  }, "The key could not be removed.");
  const newCodes = () => act(async () => {
    const answer = await request<{ recovery_codes: string[] }>("POST", `${PATH}/recovery-codes`);
    setCodes({ list: answer.recovery_codes });
    reload();
  }, "New codes could not be made.");

  const title = codes ? "Save your recovery codes" : setup ? "Set up an authenticator app" : adding ? "Add a security key or passkey" : "Two-step sign-in";
  const methods = data ? Number(data.app) + data.keys.length : 0;
  // While it is required, the last method stays.
  const removable = !data?.required || methods > 1;
  return (
    <Modal label={title} onClose={onClose}>
      <div className="bulk-dialog stack two-step">
        <DialogHead title={title} onClose={onClose} />
        {codes ? <RecoveryCodes codes={codes.list} note={codes.note} onDone={() => setCodes(undefined)} />
          : setup ? <AppSetup setup={setup} confirm={confirm} onCancel={() => setSetup(undefined)} />
            : adding ? <KeyAdd add={addKey} onCancel={() => setAdding(false)} />
              : !data ? <p className="subtle">Loading…</p>
                : !data.password_user ? <p className="subtle">You sign in with single sign-on: your identity provider asks for the second step.</p>
                  : (
                    <>
                      <p className="subtle">A second step after your password: a code from an authenticator app, or a security key or passkey. It applies to signing in with a password; single sign-on leaves it to your identity provider.</p>
                      <div className="two-step__row">
                        <div><strong>Authenticator app</strong>
                          <div className="subtle">{data.app ? `On · set up ${date(data.app_added)} · ${used(data.app_last_used)}`
                            : data.apps_allowed ? "Off · a 6-digit code from an app such as Aegis, Google Authenticator or 1Password" : "Not allowed here"}</div></div>
                        {data.app
                          ? removable && <button type="button" className="link-button" disabled={busy} onClick={remove}>Remove</button>
                          : data.apps_allowed && <button type="button" className="button button--primary" disabled={busy} onClick={start}>Set up</button>}
                      </div>
                      <div className="two-step__row">
                        <div><strong>Security keys and passkeys</strong>
                          {data.keys.length === 0 && <div className="subtle">{data.keys_need_a_name ? "Need the console opened by its name, not an IP address"
                            : !data.keys_allowed ? "Not allowed here" : !keysSupported() ? "This browser cannot use them" : "None yet"}</div>}
                          {data.keys.map((k) => (
                            <div key={k.key_id} className="subtle two-step__key">
                              <span>{k.name} · added {date(k.created_at)} · {used(k.last_used_at)}</span>
                              {removable && <button type="button" className="link-button" disabled={busy} onClick={() => removeKey(k)} aria-label={`Remove ${k.name}`}>Remove</button>}
                            </div>
                          ))}
                        </div>
                        {data.keys_allowed && keysSupported() && <button type="button" className="button" disabled={busy} onClick={() => { setError(undefined); setAdding(true); }}>Add a key</button>}
                      </div>
                      <div className="two-step__row">
                        <div><strong>Recovery codes</strong>
                          <div className="subtle">{methods > 0 ? `${data.recovery_codes_left} of 10 left` : "Made when the first step is set up"}</div></div>
                        {methods > 0 && <button type="button" className="link-button" disabled={busy} onClick={newCodes}>Make new codes</button>}
                      </div>
                      {data.required && <p className="subtle">Two-step sign-in is required for you, so your last method stays.</p>}
                      {error && <p className="confirm__error" role="alert">{error}</p>}
                      <div className="row row--end"><button type="button" className="link-button" onClick={onClose}>Close</button></div>
                    </>
                  )}
      </div>
    </Modal>
  );
}
