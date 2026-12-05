// Settings › General (approved screen 11) as markup, and its save as a pure function.
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

// nav.ts reads the location when loaded.
vi.hoisted(() => {
  Object.assign(globalThis, { window: { location: { pathname: "/", search: "" }, history: { replaceState() {} }, addEventListener() {}, removeEventListener() {} } });
});

import { ApiError } from "../../../api/client";
import type { PersonRow, Role, SettingView, SettingsView } from "../../../api/types";
import { SessionContext } from "../../../app/session";
import { GeneralBody, saveValue, twoStepFooter } from "./General";
import { type Send, createRowEditor } from "./rowEditor";

const settings: SettingsView = {
  items: [
    { key: "suppressions.require_approval", section: "Alarm suppressions", label: "Suppressions need approval", help: "A new suppression waits until someone else accepts it.", kind: "bool", applies: "live", default: false, value: true },
    { key: "sso.remove_inactive_days", section: "Single sign-on", label: "Remove inactive single sign-on users", help: "Days without a sign-in.", kind: "int", applies: "live", min: 1, max: 3650, default: 90, value: 90 },
    { key: "sso.idp_certificates", section: "Single sign-on", label: "Identity provider signing certificates", help: "Public certificates.", kind: "text", applies: "live", default: "", value: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----", certificates: [{ fingerprint: "AB:CD", not_before: "2026-01-01T00:00:00Z", not_after: "2030-01-02T00:00:00Z", expired: false }] },
    { key: "vulns.proxy_url", section: "Vulnerability feeds", label: "Proxy", help: "Where the feeds are fetched through.", kind: "text", applies: "live", default: "", value: "http://proxy.example:3128", changed_at: "2026-10-16T09:00:00Z", changed_by: "alex" },
    { key: "vulns.nvd_api_key", section: "Vulnerability feeds", label: "NVD API key", help: "Raises the rate limit.", kind: "secret", applies: "live", default: null, value: null, is_set: true },
    { key: "assistant.profile", section: "Assistant", label: "Hardware profile", help: "How much of each question is sent.", kind: "choice", applies: "restart", options: ["small", "medium", "large"], default: "small", value: "medium" },
    { key: "vulns.agent", section: "Vulnerability feeds", label: "Later", help: "Needs a restart.", kind: "int", applies: "restart", min: 1, max: 9, default: 1, value: 1 },
  ],
  recent: [{ at: "2026-10-16T09:00:00Z", actor: "alex", key: "suppressions.require_approval", old: null, new: true }],
};
const role = (name: string, permissions: string[]) => ({ role_id: name, name, permissions }) as unknown as Role;
const html = (roles: Role[] = []) => renderToStaticMarkup(
  <SessionContext.Provider value={{ session: undefined, demo: false, can: () => true, canEverywhere: () => true }}><GeneralBody settings={settings} roles={roles} /></SessionContext.Provider>,
);

describe("General, single sign-on by OpenID Connect (#690)", () => {
  const sso = (protocol: string): SettingsView => ({
    items: [
      { key: "sso.protocol", section: "Single sign-on", label: "Protocol", help: "SAML or OpenID Connect.", kind: "choice", applies: "live", options: ["saml", "oidc"], default: "saml", value: protocol },
      { key: "sso.idp_entity_id", section: "Single sign-on", label: "Identity provider entity ID", help: "Its name.", kind: "text", applies: "live", default: "", value: "" },
      { key: "sso.oidc_issuer", section: "Single sign-on", label: "Issuer", help: "The provider's address.", kind: "text", applies: "live", default: "", value: "https://id.example.com/realms/lime" },
      { key: "sso.oidc_client_secret", section: "Single sign-on", label: "Client secret", help: "Stored like the other secrets.", kind: "secret", applies: "live", default: null, value: null, is_set: true },
    ],
    recent: [],
  });
  const page = (protocol: string) => renderToStaticMarkup(
    <SessionContext.Provider value={{ session: undefined, demo: false, can: () => true, canEverywhere: () => true }}><GeneralBody settings={sso(protocol)} /></SessionContext.Provider>,
  );
  it("shows only the chosen protocol's rows, with readable names", () => {
    const oidc = page("oidc");
    expect(oidc).toContain("OpenID Connect");
    expect(oidc).toContain("Issuer");
    expect(oidc).toContain("Check the provider");
    expect(oidc).not.toContain("Identity provider entity ID");
    const saml = page("saml");
    expect(saml).toContain("Identity provider entity ID");
    expect(saml).not.toContain("Issuer");
    expect(saml).not.toContain("Check the provider");
  });
});

describe("General", () => {
  it("lists the sections with their counts", () => {
    const out = html();
    expect(out).toContain("On this page");
    expect(out).toMatch(/Alarm suppressions<\/a><span[^>]*>1</);
    expect(out).toMatch(/Single sign-on<\/a><span[^>]*>2</);
  });
  it("names the controls and shows the help", () => {
    const out = html();
    expect(out).toContain('aria-label="Suppressions need approval"');
    expect(out).toMatch(/<input[^>]*aria-label="Remove inactive single sign-on users"[^>]*>/);
    expect(out).toMatch(/min="1"/);
    expect(out).toMatch(/max="3650"/);
    expect(out).toContain("A new suppression waits until someone else accepts it.");
  });
  it("names who can approve, or says no role does", () => {
    expect(html([role("Lead", ["alarms.suppressions.approve"]), role("Viewer", [])])).toContain("Approvers: people whose role holds Approve suppressions on those hosts — Lead");
    expect(html([role("Viewer", [])])).toContain("no role holds it yet");
  });
  it("shows recent changes with a link to the audit log", () => {
    const out = html();
    expect(out).toContain("Changed a setting");
    expect(out).toContain("/audit?q=settings.changed");
  });
});

describe("General text and secret rows", () => {
  it("shows text as text, with a way back to the default when it was changed", () => {
    const out = html();
    expect(out).toMatch(/<input[^>]*type="text"[^>]*aria-label="Proxy"[^>]*value="http:\/\/proxy.example:3128"/);
    expect(out).toContain("Reset to default");
  });
  it("shows a choice as a list with the saved word selected and a way back to the default", () => {
    const out = html();
    expect(out).toContain("Hardware profile");
    expect(out).toContain(">medium<");
    expect(out).toContain("the server&#x27;s own setting applies");
  });
  it("offers the way back for any stored row, even one equal to the default, and a bool too", () => {
    const view = (item: SettingsView["items"][number]) => renderToStaticMarkup(
      <SessionContext.Provider value={{ session: undefined, demo: false, can: () => true, canEverywhere: () => true }}><GeneralBody settings={{ items: [item], recent: [] }} /></SessionContext.Provider>,
    );
    const stored = { changed_at: "2026-10-16T09:00:00Z", changed_by: "alex" };
    expect(view({ key: "a.b", section: "S", label: "A", help: "h", kind: "int", applies: "live", min: 1, max: 9, default: 1, value: 1, ...stored })).toContain("Reset to default");
    expect(view({ key: "a.c", section: "S", label: "B", help: "h", kind: "bool", applies: "live", default: false, value: false, ...stored })).toContain("Reset to default");
    expect(view({ key: "a.d", section: "S", label: "C", help: "h", kind: "int", applies: "live", min: 1, max: 9, default: 1, value: 1 })).not.toContain("Reset to default");
  });
  it("never shows a secret, only that it is set, and offers Remove", () => {
    const out = html();
    expect(out).toMatch(/<input[^>]*type="password"[^>]*aria-label="NVD API key"/);
    expect(out).toContain("Set. Type to replace");
    expect(out).toContain(">Remove<");
  });
  it("shows the certificates as a text box with each one's fingerprint and expiry", () => {
    const out = html();
    expect(out).toMatch(/<textarea[^>]*aria-label="Identity provider signing certificates"/);
    expect(out).toContain("AB:CD");
    expect(out).toContain("valid until 2030-01-02");
  });
  it("says which settings wait for a restart: on the row, unless its section already says so", () => {
    expect(html().match(/Applies after the service restarts/g)).toHaveLength(1);
    expect(html()).toContain("A change applies the next time the console restarts");
  });
  it("sends a typed address as text, and null for a reset", async () => {
    const sent: unknown[] = [];
    const send: Send = async (_m, _p, body) => { sent.push(body); return {}; };
    const text = createRowEditor("vulns.proxy_url", "", send, () => {}, () => {}, "text");
    text.type(" http://p:1 ");
    await text.commit();
    await text.reset();
    expect(sent).toEqual([{ value: "http://p:1" }, { value: null }]);
  });
  it("ignores an emptied secret box and an unchanged address", async () => {
    const sent: unknown[] = [];
    const send: Send = async (_m, _p, body) => { sent.push(body); return {}; };
    const secret = createRowEditor("vulns.nvd_api_key", null, send, () => {}, () => {}, "secret");
    secret.type("  ");
    await secret.commit();
    const text = createRowEditor("vulns.proxy_url", "http://p:1", send, () => {}, () => {}, "text");
    text.type("http://p:1");
    await text.commit();
    expect(sent).toEqual([]);
  });
});

describe("saveValue", () => {
  it("reports success", async () => {
    expect(await saveValue("k", 5, async () => ({}))).toEqual({ ok: true, message: "Saved · recorded in the audit log" });
  });
  it("turns a 422 into the server's field message", async () => {
    const refuse = async () => { throw new ApiError(422, "invalid_setting", "The setting value is invalid", [{ field: "value", code: "invalid", message: "Use a whole number from 1 to 3650" }]); };
    expect(await saveValue("k", 0, refuse)).toEqual({ ok: false, message: "Use a whole number from 1 to 3650" });
  });
});

describe("row editor", () => {
  const make = (value: unknown, send: Send) => {
    const calls: unknown[] = [];
    const ed = createRowEditor("sso.remove_inactive_days", value, async (m, p, b) => { calls.push(b); return send(m, p, b); }, () => {}, () => {});
    return { ed, calls };
  };
  const refuse = async () => { throw new ApiError(422, "invalid_setting", "t", [{ field: "value", code: "invalid", message: "Use a whole number from 1 to 3650" }]); };

  it("sends only a changed number", async () => {
    const { ed, calls } = make(90, async () => ({}));
    ed.type("90");
    await ed.commit();
    expect(calls).toEqual([]);
    expect(ed.state.text).toBeUndefined();
    ed.type("120");
    await ed.commit();
    expect(calls).toEqual([{ value: 120 }]);
    expect(ed.state.result).toEqual({ ok: true, message: "Saved · recorded in the audit log" });
  });
  it("Enter then the blur it causes saves once", async () => {
    const { ed, calls } = make(90, async () => ({}));
    ed.type("120");
    await Promise.all([ed.commit(), ed.commit()]);
    expect(calls).toHaveLength(1);
  });
  it("keeps the typed text when the server refuses", async () => {
    const { ed } = make(90, refuse);
    ed.type("0");
    await ed.commit();
    expect(ed.state).toMatchObject({ text: "0", busy: false, result: { ok: false, message: "Use a whole number from 1 to 3650" } });
  });
});

describe("two-step sign-in's line under the section (#691)", () => {
  const setting = (key: string, value: unknown) => ({ key, value, default: null }) as unknown as SettingView;
  const person = (name: string, roles: string[], twoStep: string, source = "password") =>
    ({ display_name: name, enabled: true, auth_source: source, two_step: twoStep, roles: roles.map((role_id) => ({ role_id })) }) as unknown as PersonRow;
  const people = [person("Ann", ["admin"], "app"), person("Ola Operator", ["operator"], "none"), person("Sso Sue", ["admin"], "none", "sso")];

  it("says anyone may set it up when nobody must", () => {
    expect(twoStepFooter([setting("two_step.required", "nobody")], people)).toBe("Anyone can still set it up for themselves from the account menu.");
  });

  it("names who must and has not, leaving single sign-on out", () => {
    expect(twoStepFooter([setting("two_step.required", "everyone")], people))
      .toBe("1 of 2 people have not set it up yet: Ola Operator. They are asked at their next sign-in.");
    expect(twoStepFooter([setting("two_step.required", "roles"), setting("two_step.required_roles", "admin")], people))
      .toBe("Everyone it applies to has set it up.");
  });
});
