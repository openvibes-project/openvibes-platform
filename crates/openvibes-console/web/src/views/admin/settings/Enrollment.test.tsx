// Settings › Enrollment's "Add a host" as markup (#747).
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

// nav.ts reads the location when loaded.
vi.hoisted(() => {
  Object.assign(globalThis, { window: { location: { pathname: "/", search: "" }, history: { replaceState() {} }, addEventListener() {}, removeEventListener() {} } });
});

import type { AgentCommand } from "../../../api/types";
import { AddHostBody, masked } from "./Enrollment";

// Keys as the platform makes them: the token first, here starting with a dash.
const key = `-${"aB3_".repeat(21)}x`;
const at = (address: string, windows = true) => ({
  address,
  linux: `curl -fsSL https://openvibes-project.github.io/install.sh | sudo sh -s -- ${address} ${key}`,
  windows: windows ? `& ([scriptblock]::Create((irm https://openvibes-project.github.io/install.ps1))) ${address} '${key}${key}'` : null,
});
const command: AgentCommand = { addresses: [at("192.168.1.50")], package_windows: true, agent_version: "0.3.1" };
const html = (c: AgentCommand, open = false) => renderToStaticMarkup(<AddHostBody command={c} open={open} />);

describe("Add a host", () => {
  it("is one package and one CLI install, whatever the system", () => {
    const page = html(command);
    expect(page).toMatch(/<a [^>]*href="\/api\/v1\/agent-package\?address=192\.168\.1\.50"[^>]*download/);
    expect(page.match(/<button/g)).toHaveLength(1);
    expect(page).toContain("<strong class=\"num\">192.168.1.50</strong>");
    expect(page).toContain("Both work on Linux and Windows. The package needs no internet.");
    expect(page).not.toContain("curl");
  });

  it("shows a line per system, never its key", () => {
    const page = html(command, true);
    expect(page).toContain("install.sh | sudo sh -s -- 192.168.1.50 ••••••••</code>");
    expect(page).toContain("192.168.1.50 &#x27;••••••••&#x27;</code>");
    expect(page).not.toContain("aB3_");
  });

  it("keeps what else a line names when it hides the key", () => {
    const rules = `baseline,issuer-1,${"A".repeat(43)}`;
    expect(masked(`sh -s -- 10.0.0.5 ${key} --rules ${rules}`)).toBe(`sh -s -- 10.0.0.5 •••••••• --rules ${rules}`);
  });

  it("offers a choice only when there are several addresses", () => {
    expect(html(command)).not.toContain("radiogroup");
    const page = html({ ...command, addresses: [at("192.168.1.50"), at("10.0.0.5")] });
    expect(page).toMatch(/aria-checked="true"[^>]*>192\.168\.1\.50</);
    expect(page).toMatch(/aria-checked="false"[^>]*>10\.0\.0\.5</);
  });

  it("says what is not there", () => {
    const moved = html({ ...command, addresses: [at("192.168.1.50", false)], package_windows: false }, true);
    expect(moved).toContain("Linux only: Windows agents need rule distribution port 18424.");
    expect(moved).not.toContain("PowerShell");
    const bare = html({ ...command, package_windows: false, agent_version: null });
    expect(bare).toContain("The package is for Linux, CLI install also for Windows.");
    expect(bare).not.toContain("needs no internet");
  });
});
