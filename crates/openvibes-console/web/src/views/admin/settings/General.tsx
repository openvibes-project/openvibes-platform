// Settings › General (approved screen 11) in the shared layout: "On this page"
// and Recent changes on the left, one card per section on the right. A switch
// saves when flipped, a number when it loses focus or Enter is pressed.
import { useEffect, useState } from "react";

import { ApiError, invalidate, request, useResource } from "../../../api/client";
import type { PersonRow, Role, ServiceProviderView, SettingChangeView, SettingView, SettingsView } from "../../../api/types";
import { ASSISTANT_STAGE, ASSISTANT_STAGE_NOTE } from "../../../app/assistant";
import { useSession } from "../../../app/session";
import { auditActionLabel } from "../../../ui/auditActions";
import { ErrorBox, Loading } from "../../../ui/bits";
import { ago } from "../../../ui/format";
import { Select } from "../../../ui/Select";
import { Switch } from "../../../ui/Switch";
import { link } from "../groups/groupApi";
import { Card } from "../../../ui/detail/DetailPage";
import { createRowEditor } from "./rowEditor";

const SAVED = "Saved · recorded in the audit log";
const APPROVE = "alarms.suppressions.approve";
/** What a section's "default" means, where it is not the built-in value. */
const SECTION_NOTES: Record<string, string> = {
  "Vulnerability feeds": "Until a value is changed here, the server's own setting applies. A change takes effect within a minute and restarts feed downloads that are running.",
  "Single sign-on": "Needs an application set up in your identity provider with the values under “Enter this in your identity provider”. People who are in none of the groups that match a role name cannot sign in. Sign-in is offered on the login page once the switch is on. Each time someone signs in, their roles are set again from their groups.",
  "Two-step sign-in": "A second step after the password: a code from an authenticator app. It applies to password sign-in only; people who use single sign-on get it from their identity provider. Service account tokens are not affected.",
  "Assistant": `Turns the assistant (${ASSISTANT_STAGE}: ${ASSISTANT_STAGE_NOTE.toLowerCase()}) on and names its model; what it may look up on the internet is under the Assistant tab. Until a value is changed here, the server's own setting applies. A change applies the next time the console restarts (Maintenance › Service in the admin tool). If the settings do not work together, the assistant stays off and the console logs why.`,
  "Agent connections": "Server tuning: the defaults suit most installs. A change applies the next time the service restarts (Maintenance › Service in the admin tool).",
  "Rule distribution": "Server tuning: the defaults suit most installs. A change applies the next time the service restarts (Maintenance › Service in the admin tool).",
};
/** Server tuning (#582): listed last and folded, so the page opens on what people change. */
const ADVANCED = new Set(["Agent connections", "Rule distribution"]);
const CERTIFICATES = "sso.idp_certificates";
/** Single sign-on: each protocol's own rows (#690); the other's are hidden. */
const SAML_KEYS = new Set(["sso.idp_entity_id", "sso.idp_sso_url", CERTIFICATES, "sso.group_attribute", "sso.name_attribute", "sso.email_attribute"]);
const OIDC_KEYS = new Set(["sso.oidc_issuer", "sso.oidc_client_id", "sso.oidc_client_secret", "sso.oidc_groups_claim", "sso.oidc_name_claim", "sso.oidc_email_claim"]);
/** Words for choice values that are codes. */
const CHOICE_LABELS: Record<string, string> = { saml: "SAML", oidc: "OpenID Connect", nobody: "Nobody", everyone: "Everyone", roles: "Chosen roles" };
const REQUIRED = "two_step.required";
const REQUIRED_ROLES = "two_step.required_roles";
const valueOf = (items: readonly SettingView[], key: string) => {
  const s = items.find((i) => i.key === key);
  return s?.value ?? s?.default;
};
/** Whether OpenID Connect is the chosen single sign-on protocol. */
const oidcChosen = (items: readonly SettingView[]) => {
  const p = items.find((i) => i.key === "sso.protocol");
  return (p?.value ?? p?.default) === "oidc";
};
const slug = (section: string) => `general-${section.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;

export type Saved = { ok: boolean; message: string };

/** Sends one value; the result is the words to show next to the control. `send` is the API call (a stub in tests). */
export async function saveValue(key: string, value: unknown, send: (method: string, path: string, body?: unknown) => Promise<unknown> = request): Promise<Saved> {
  try {
    await send("PATCH", `/api/v1/settings/${encodeURIComponent(key)}`, { value });
    return { ok: true, message: SAVED };
  } catch (e) {
    const field = e instanceof ApiError ? e.fieldErrors?.find((f) => f.field === "value") : undefined;
    return { ok: false, message: field?.message ?? (e instanceof Error ? e.message : "The setting could not be saved.") };
  }
}

/** A recorded value in words. */
const show = (value: unknown) => (value === "set" || value === "not set" ? String(value) : value === null || value === undefined ? "default" : value === true ? "on" : value === false ? "off" : String(value));

function Row({ setting, restartSaid }: { setting: SettingView; restartSaid: boolean }) {
  const [, tick] = useState(0);
  const [ed] = useState(() => createRowEditor(setting.key, setting.value, request, () => tick((n) => n + 1), () => invalidate("/api/v1/settings"), setting.kind));
  useEffect(() => { ed.setValue(setting.value); });
  const { can } = useSession();
  const off = !can("settings.manage");
  const { text, busy, result } = ed.state;
  return (
    <div className="row row--between general-row">
      <div className="stack general-row__text">
        <strong>{setting.label}</strong>
        <span className="subtle">{setting.help}</span>
        {setting.applies === "restart" && !restartSaid && <span className="subtle">Applies after the service restarts.</span>}
        <span className="subtle" role="status">{result?.ok ? result.message : ""}</span>
        {result?.ok === false && <span className="general-row__error" role="alert">{result.message}</span>}
      </div>
      <div className="stack general-row__control">
        {setting.kind === "bool"
          ? <Switch bare label={setting.label} checked={setting.value === true} busy={busy} disabled={off} onChange={(checked) => void ed.save(checked)} />
          : setting.kind === "choice"
          ? <Select label={setting.label} value={String(setting.value ?? setting.default ?? "")} disabled={off || busy} onChange={(word) => void ed.save(word)}
              options={(setting.options ?? []).map((word) => ({ value: word, label: CHOICE_LABELS[word] ?? word }))} />
          : setting.key === CERTIFICATES
          ? <textarea className="textarea mono general-row__wide" rows={6} aria-label={setting.label} spellCheck={false} placeholder={"-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----"}
              value={text ?? String(setting.value ?? "")} disabled={off} readOnly={busy} aria-invalid={result?.ok === false || undefined}
              onChange={(e) => { if (!busy) ed.type(e.target.value); }} onBlur={() => void ed.commit()} />
          : <input className={`input ${setting.kind === "int" ? "general-row__number" : "general-row__wide"}`}
              type={setting.kind === "int" ? "number" : setting.kind === "secret" ? "password" : "text"} aria-label={setting.label}
              autoComplete={setting.kind === "secret" ? "new-password" : undefined} spellCheck={setting.kind === "int" ? undefined : false}
              placeholder={setting.kind === "secret" ? (setting.is_set ? "Set. Type to replace" : "Not set") : undefined}
              min={setting.min ?? undefined} max={setting.max ?? undefined}
              value={text ?? (setting.kind === "secret" ? "" : String(setting.value ?? ""))} disabled={off} readOnly={busy} aria-disabled={busy || undefined} aria-invalid={result?.ok === false || undefined}
              onChange={(e) => { if (!busy) ed.type(e.target.value); }} onBlur={() => void ed.commit()} onKeyDown={(e) => { if (e.key === "Enter") void ed.commit(); }} />}
        {!off && setting.kind === "secret" && setting.is_set && <button type="button" className="button button--ghost" disabled={busy} onClick={() => void ed.reset()}>Remove</button>}
        {!off && setting.kind !== "secret" && setting.changed_at != null && <button type="button" className="button button--ghost" disabled={busy} onClick={() => void ed.reset()}>Reset to default</button>}
      </div>
    </div>
  );
}

function Recent({ lines, settings, names }: { lines: readonly SettingChangeView[]; settings: readonly SettingView[]; names: ReadonlyMap<string, string> }) {
  return (
    <Card title="Recent changes" aside={<a {...link("/audit", { q: "settings.changed" })}>Audit log</a>}>
      {lines.length === 0 ? <p className="subtle person-page__none">Nothing recorded yet.</p> : (
        <ul className="person-page__activity">
          {lines.map((c) => (
            <li key={`${c.at}|${c.key}`}>
              <span>{auditActionLabel("settings.changed")}: {settings.find((s) => s.key === c.key)?.label ?? c.key}, {show(c.old)} → {show(c.new)}</span>
              <span className="subtle">{names.get(c.actor) ?? c.actor} · {ago(c.at)}</span>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

/** The screen from what the server returned; `roles` (undefined without access to read them) names who can approve. */
/** Each pasted certificate in words, so a wrong or expiring one is seen at once. */
function Certificates({ setting }: { setting: SettingView }) {
  const list = setting.certificates ?? [];
  if (list.length === 0) return null;
  return (
    <ul className="stack general-row__certificates">
      {list.map((c) => (
        <li key={c.fingerprint} className="subtle">SHA-256 <span className="mono">{c.fingerprint}</span> · valid until {c.not_after.slice(0, 10)}</li>
      ))}
    </ul>
  );
}

/** Check the provider (#690): its configuration and keys, read now; nobody is signed in. */
function OidcCheckRow() {
  const [said, setSaid] = useState<{ ok: boolean; message: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const { can } = useSession();
  const run = async () => {
    setBusy(true);
    try {
      setSaid(await request<{ ok: boolean; message: string }>("POST", "/api/v1/sso/oidc/check"));
    } catch (e) {
      setSaid({ ok: false, message: e instanceof Error ? e.message : "The check could not run." });
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="row row--between general-row">
      <div className="stack general-row__text">
        <strong>Check the provider</strong>
        <span className="subtle">Reads its configuration and signing keys now; nobody is signed in. Single sign-on can be turned on once it passes.</span>
        {said && <span className={said.ok ? "general-row__ok" : "general-row__error"} role={said.ok ? "status" : "alert"}>{said.ok ? "✓ " : "✗ "}{said.message}</span>}
      </div>
      <div className="stack general-row__control">
        <button type="button" className="button button--primary" disabled={busy || !can("settings.manage")} onClick={() => void run()}>Check</button>
      </div>
    </div>
  );
}

/** Our side of the connection, to copy into the identity provider. */
function ServiceProvider({ oidc }: { oidc: boolean }) {
  const { data } = useResource<ServiceProviderView>("/api/v1/sso/service-provider");
  if (!data) return null;
  if (oidc) return (
    <div className="stack">
      <strong>Enter this in your identity provider</strong>
      <span className="subtle">Client type</span><span>Confidential, authorization code flow with PKCE</span>
      <span className="subtle">Redirect URI</span><span className="mono">{data.oidc_redirect_uri}</span>
      <span className="subtle">Scopes</span><span className="mono">{data.oidc_scopes}</span>
      <span className="subtle">Groups in the ID token</span><span>Add a groups claim (Keycloak: a “Group Membership” mapper; Entra ID: “groups” in the token configuration).</span>
    </div>
  );
  return (
    <div className="stack">
      <strong>Enter this in your identity provider</strong>
      <span className="subtle">Entity ID (audience)</span><span className="mono">{data.entity_id}</span>
      <span className="subtle">Reply URL (assertion consumer service, HTTP POST)</span><span className="mono">{data.acs_url}</span>
      <span className="subtle">Or import the metadata</span><a href={data.metadata_url} className="mono">{data.metadata_url}</a>
    </div>
  );
}

/** Two-step sign-in's chosen roles (#691, mfa-16): a chip per role, saved as their ids. */
function RolesRow({ setting, roles }: { setting: SettingView; roles: readonly Role[] }) {
  const { can } = useSession();
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<Saved>();
  const chosen = new Set(String(setting.value ?? "").split(",").filter(Boolean));
  const flip = (id: string) => {
    const next = new Set(chosen);
    if (next.has(id)) next.delete(id); else next.add(id);
    setBusy(true);
    void saveValue(setting.key, [...next].join(",")).then((saved) => { setResult(saved); invalidate("/api/v1/settings"); }).finally(() => setBusy(false));
  };
  return (
    <div className="row row--between general-row">
      <div className="stack general-row__text">
        <strong>{setting.label}</strong>
        <span className="subtle">{setting.help}</span>
        <span className="subtle" role="status">{result?.ok ? result.message : ""}</span>
        {result?.ok === false && <span className="general-row__error" role="alert">{result.message}</span>}
      </div>
      <div className="general-row__chips">
        {roles.map((r) => (
          <button key={r.role_id} type="button" className="chip" aria-pressed={chosen.has(r.role_id)}
            disabled={busy || !can("settings.manage")} onClick={() => flip(r.role_id)}>{chosen.has(r.role_id) && "✓ "}{r.name}</button>
        ))}
      </div>
    </div>
  );
}

/** Who must use two-step sign-in and has not set it up yet (mfa-15, mfa-16). */
export function twoStepFooter(items: readonly SettingView[], people: readonly PersonRow[]): string {
  const required = valueOf(items, REQUIRED);
  if (required !== "everyone" && required !== "roles") return "Anyone can still set it up for themselves from the account menu.";
  const chosen = String(valueOf(items, REQUIRED_ROLES) ?? "").split(",").filter(Boolean);
  const must = people.filter((p) => p.enabled && p.auth_source === "password"
    && (required === "everyone" || p.roles.some((r) => chosen.includes(r.role_id))));
  const missing = must.filter((p) => p.two_step !== "app" && p.two_step !== "keys");
  const whom = required === "roles" ? "people with these roles" : "people";
  if (missing.length === 0) return must.length === 0 ? "Nobody it applies to signs in with a password yet." : "Everyone it applies to has set it up.";
  return `${missing.length} of ${must.length} ${whom} have not set it up yet: ${missing.map((p) => p.display_name).join(", ")}. They are asked at their next sign-in.`;
}

export function GeneralBody({ settings, roles, names = new Map(), people }: { settings: SettingsView; roles?: readonly Role[] | undefined; names?: ReadonlyMap<string, string>; people?: readonly PersonRow[] | undefined }) {
  const every = [...new Set(settings.items.map((s) => s.section))];
  const sections = [...every.filter((s) => !ADVANCED.has(s)), ...every.filter((s) => ADVANCED.has(s))];
  const approvers = roles?.filter((r) => r.permissions.includes(APPROVE)).map((r) => r.name);
  const oidc = oidcChosen(settings.items);
  const byRoles = valueOf(settings.items, REQUIRED) === "roles";
  const rows = (s: string) => settings.items.filter((i) => i.section === s && !(oidc ? SAML_KEYS : OIDC_KEYS).has(i.key)
    && (i.key !== REQUIRED_ROLES || byRoles));
  const list = (s: string) => rows(s).map((item) => (
                    <div key={item.key} className="stack">
                      {item.key === REQUIRED_ROLES && roles
                        ? <RolesRow setting={item} roles={roles} />
                        : <Row setting={item} restartSaid={(SECTION_NOTES[s] ?? "").includes("applies the next time")} />}
                      {item.key === CERTIFICATES && <Certificates setting={item} />}
                      {item.key === "suppressions.require_approval" && item.value === true && approvers && (
                        <p className="subtle">Approvers: people whose role holds Approve suppressions on those hosts — {approvers.length ? approvers.join(", ") : "no role holds it yet"}</p>
                      )}
                    </div>
                  ));
  return (
    <div className="view person-page">
      <header className="person-page__head">
        <div className="stack grow person-page__title"><h2>General</h2><span className="subtle">Settings that apply to the whole console.</span></div>
      </header>
      <div className="person-page__cols">
        <div className="stack person-page__col">
          <Card title="On this page">
            <ul className="person-page__activity">
              {sections.map((s) => (
                <li key={s}>
                  <a href={`#${slug(s)}`} onClick={(e) => { e.preventDefault(); document.getElementById(slug(s))?.scrollIntoView(); }}>{s}</a>
                  <span className="subtle num">{rows(s).length}</span>
                </li>
              ))}
            </ul>
          </Card>
          <Recent lines={settings.recent} settings={settings.items} names={names} />
        </div>
        <div className="stack person-page__col">
          {sections.map((s) => (
            <div key={s} id={slug(s)}>
              <Card title={s}>
                <div className="stack">
                  {SECTION_NOTES[s] && <p className="subtle">{SECTION_NOTES[s]}</p>}
                  {ADVANCED.has(s)
                    ? <details><summary className="link-button">Show the {rows(s).length} settings</summary><div className="stack">{list(s)}</div></details>
                    : list(s)}
                  {s === "Two-step sign-in" && <p className="subtle">{twoStepFooter(settings.items, people ?? [])}</p>}
                  {s === "Single sign-on" && oidc && <OidcCheckRow />}
                  {s === "Single sign-on" && <ServiceProvider oidc={oidc} />}
                </div>
              </Card>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export function General() {
  const { can } = useSession();
  const settings = useResource<SettingsView>("/api/v1/settings");
  const roles = useResource<Role[]>(can("access.read") ? "/api/v1/roles" : null);
  const people = useResource<PersonRow[]>(can("access.read") ? "/api/v1/users" : null);
  if (settings.error) return <div className="view-pad"><ErrorBox error={settings.error} /></div>;
  if (!settings.data) return <Loading />;
  return <GeneralBody settings={settings.data} roles={roles.data} people={people.data} names={new Map((people.data ?? []).map((p) => [p.user_id, p.display_name]))} />;
}
