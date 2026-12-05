// Two-step sign-in (#691; approved screens mfa-02 to mfa-06): the account
// menu's dialog, setting an authenticator app up (QR code or typed key,
// then a confirming code) and the recovery codes, shown once. The sign-in
// page's forced set-up uses the same set-up and codes.
import { type FormEvent, useState } from "react";

import { ApiError, invalidate, request, useResource } from "../api/client";
import { Icon } from "../ui/Icon";
import { toast } from "../ui/toast";
import { DialogHead, Modal } from "../views/admin/people/NewPersonDialog";

export type AppSetupAnswer = { key: string; qr_size: number; qr_path: string };
type TwoStepView = { password_user: boolean; required: boolean; app: boolean; recovery_codes_left: number };

/** The QR code the server drew, as an inline SVG (no data: images under the page's policy). */
export function QrCode({ size, path }: Readonly<{ size: number; path: string }>) {
  return (
    <svg className="qr" viewBox={`0 0 ${size} ${size}`} shapeRendering="crispEdges" role="img" aria-label="QR code for the authenticator app">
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

/** The account menu's Two-step sign-in. */
export function TwoStepDialog({ onClose }: Readonly<{ onClose: () => void }>) {
  const { data } = useResource<TwoStepView>(PATH);
  const reload = () => invalidate(PATH);
  const [setup, setSetup] = useState<AppSetupAnswer>();
  const [codes, setCodes] = useState<{ list: string[]; note?: string | undefined }>();
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);

  const act = (run: () => Promise<void>, failed: string) => {
    setBusy(true);
    setError(undefined);
    run().catch((e: unknown) => setError(why(e, failed))).finally(() => setBusy(false));
  };
  const start = () => act(async () => setSetup(await request<AppSetupAnswer>("POST", `${PATH}/app`)), "The app could not be set up.");
  const confirm = async (code: string) => {
    const answer = await request<{ recovery_codes: string[] }>("POST", `${PATH}/app/confirm`, { code });
    setSetup(undefined);
    setCodes({ list: answer.recovery_codes, note: "The authenticator app is set up" });
    reload();
  };
  const remove = () => act(async () => { await request("DELETE", `${PATH}/app`); toast("Authenticator app removed"); reload(); }, "The app could not be removed.");
  const newCodes = () => act(async () => {
    const answer = await request<{ recovery_codes: string[] }>("POST", `${PATH}/recovery-codes`);
    setCodes({ list: answer.recovery_codes });
    reload();
  }, "New codes could not be made.");

  const title = codes ? "Save your recovery codes" : setup ? "Set up an authenticator app" : "Two-step sign-in";
  return (
    <Modal label={title} onClose={onClose}>
      <div className="bulk-dialog stack two-step">
        <DialogHead title={title} onClose={onClose} />
        {codes ? <RecoveryCodes codes={codes.list} note={codes.note} onDone={() => setCodes(undefined)} />
          : setup ? <AppSetup setup={setup} confirm={confirm} onCancel={() => setSetup(undefined)} />
            : !data ? <p className="subtle">Loading…</p>
              : !data.password_user ? <p className="subtle">You sign in with single sign-on: your identity provider asks for the second step.</p>
                : (
                  <>
                    <p className="subtle">A second step after your password: a code from an authenticator app. It applies to signing in with a password; single sign-on leaves it to your identity provider.</p>
                    <div className="two-step__row">
                      <div><strong>Authenticator app</strong>
                        <div className="subtle">{data.app ? "On" : "Off · a 6-digit code from an app such as Aegis, Google Authenticator or 1Password"}{data.required && " · required for you"}</div></div>
                      {data.app
                        ? !data.required && <button type="button" className="link-button" disabled={busy} onClick={remove}>Remove</button>
                        : <button type="button" className="button button--primary" disabled={busy} onClick={start}>Set up</button>}
                    </div>
                    <div className="two-step__row">
                      <div><strong>Recovery codes</strong>
                        <div className="subtle">{data.app ? `${data.recovery_codes_left} of 10 left` : "Made when the first step is set up"}</div></div>
                      {data.app && <button type="button" className="link-button" disabled={busy} onClick={newCodes}>Make new codes</button>}
                    </div>
                    {error && <p className="confirm__error" role="alert">{error}</p>}
                    <div className="row row--end"><button type="button" className="link-button" onClick={onClose}>Close</button></div>
                  </>
                )}
      </div>
    </Modal>
  );
}
