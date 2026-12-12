// The shipped console against a real server: production CSP, no third-party
// requests, sign-in, every view, triage, dashboards shared between two people,
// and accessibility in both themes.
import AxeBuilder from "@axe-core/playwright";
import { type Page, expect, test } from "@playwright/test";

import { PASSWORD, openFirstCheck, signIn } from "./helpers";

const origin = "https://127.0.0.1:18490";

declare global {
  interface Window { cspViolations?: string[] }
}

async function watch(page: Page) {
  const thirdParty: string[] = [];
  page.on("request", (request) => { if (!request.url().startsWith(origin) && !request.url().startsWith("data:")) thirdParty.push(request.url()); });
  await page.addInitScript(() => {
    window.cspViolations = [];
    document.addEventListener("securitypolicyviolation", (event) => window.cspViolations?.push(`${event.violatedDirective} ${event.blockedURI}`));
  });
  return {
    csp: () => page.evaluate(() => window.cspViolations ?? []),
    thirdParty,
  };
}

test("sign-in, every view, and no CSP violations or third-party requests", async ({ page }) => {
  const checks = await watch(page);
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Sign in" })).toBeVisible();
  await expect(page.getByText("Explore the demo")).toHaveCount(0);
  await expect(page.getByText("Demo data")).toHaveCount(0);
  await signIn(page, "alex");
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Alex");
  for (const view of [
    "/compliance",
    "/vulnerabilities",
    "/hosts",
    "/settings?tab=enrollment",
    "/settings?tab=rule-sets",
    "/settings?tab=people",
    "/settings?tab=service-accounts",
    "/audit"
  ]) {
    await page.goto(view);
    await expect(page.locator(".view").first()).toBeVisible();
    await expect(page.locator(".error-box")).toHaveCount(0);
  }
  expect(await checks.csp()).toEqual([]);
  expect(checks.thirdParty).toEqual([]);
});

// #260: the sign-in token is single-use and lives 5 minutes; the page took
// it once, so a typo or a page left open (after an inactivity sign-out)
// failed every later attempt as "incorrect" until a reload.
test("a mistyped password, then the right one, signs in without a reload", async ({ page }) => {
  await page.goto("/");
  await page.getByLabel("Username").fill("alex");
  await page.getByLabel("Password").fill("not-the-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toContainText("incorrect");
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.locator(".view")).toBeVisible();
});

test("a sign-in page left open past its token's lifetime still signs in", async ({ page, context }) => {
  await page.goto("/");
  await expect(page.getByRole("button", { name: "Sign in" })).toBeEnabled();
  // The token's cookies expire after 5 minutes: as if the page sat that long.
  await context.clearCookies();
  await page.getByLabel("Username").fill("alex");
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.locator(".view")).toBeVisible();
});

test("/login shows home once signed in, and /assistant is gone", async ({ page }) => {
  await signIn(page, "alex");
  await page.goto("/login");
  await expect(page).toHaveURL(`${origin}/`);
  const response = await page.request.get("/assistant");
  expect(response.status()).toBe(404);
});

test("an empty service accounts view explains the next step", async ({ page }) => {
  await signIn(page, "alex");
  await page.goto("/settings?tab=service-accounts");
  await expect(page.getByText("No service accounts")).toBeVisible();
  await expect(page.getByText("Create one for integrations that need API access.")).toBeVisible();
});

test("Most exposed hosts ranks hosts across all kinds even before any feed imported", async ({ page }) => {
  // No vulnerability feed here, but compliance findings exist: the Overview's
  // all-kinds ranking lists those hosts and claims no vulnerability scan (board #47).
  await signIn(page, "alex");
  const tile = page.locator(".tile", { hasText: "Most exposed hosts" });
  const row = tile.locator(".list__row").first();
  await expect(row).toContainText(/\d+ open$/);
  await expect(row).toHaveAttribute("href", /^\/hosts\/[^/]+$/);
  await expect(tile.getByText("No host has an open")).toHaveCount(0);
});

test("the Overview's Active alarms tile draws a line from its first value, and the Critical tile adds up and links", async ({ page }) => {
  await signIn(page, "alex");
  const tileOf = (title: RegExp) => page.locator(".tile", { has: page.locator(".tile__title", { hasText: title }) });
  // One history point so far (today's live value): a flat line, not an empty tile (#238).
  // (A flat path has a zero-height box, so count it rather than ask if it is visible.)
  await expect(tileOf(/^Active alarms$/).locator("svg .linechart__line")).toHaveCount(1);
  await expect(tileOf(/^Active alarms$/).getByText(/^(No data yet|Collecting since)/)).toHaveCount(0);
  const tile = tileOf(/^Critical$/);
  // Every number loaded before they are added up.
  await expect(tile.locator(".stat__value")).toHaveText(/^\d[\d,]*$/);
  // What it adds up sits behind the (?) beside the title; a click pins it open (#647).
  await tile.getByRole("button", { name: "What Critical counts" }).click();
  await expect(tile.locator(".tile-help__parts")).not.toContainText("…");
  const total = Number((await tile.locator(".stat__value").textContent())?.replace(/\D/g, ""));
  const parts = (await tile.locator(".tile-help__parts").textContent()) ?? "";
  const sum = [...parts.matchAll(/(\d[\d,]*) (?:alarm|vulnerabilit|compliance)/g)].reduce((n, m) => n + Number((m[1] ?? "").replace(/,/g, "")), 0);
  expect(sum).toBe(total);
  await tile.locator(".tile-help__parts").getByRole("button", { name: /alarm/ }).click();
  await expect(page).toHaveURL(/severity=critical/);
});

test("vulnerability number tiles show no zero before any feed imported", async ({ page }) => {
  // A 0 would claim nothing was found; nothing was looked for (board #47).
  await signIn(page, "alex");
  for (const title of ["Exploited", "need a reboot"]) {
    const tile = page.locator(".tile", { hasText: title });
    await expect(tile.locator(".stat__value")).toHaveText("—");
    // Read aloud as "Not set up", not "dash, Not set up".
    await expect(tile.getByRole("button")).toHaveAccessibleName("Not set up");
    const note = tile.getByText("Not set up");
    await expect(note).toBeVisible();
    // Inside the tile, not cut off by its fixed height.
    const bottom = async (l: typeof tile) => { const b = await l.boundingBox(); if (!b) throw new Error("not rendered"); return b.y + b.height; };
    expect(await bottom(note)).toBeLessThanOrEqual(await bottom(tile));
  }
});

test("an Access filter with no matches explains the empty list", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.emulateMedia({ colorScheme: "light" });
  await signIn(page, "alex");
  await page.goto("/settings?tab=people&q=no-such-person");
  await expect(page.getByText("Nothing matches these filters")).toBeVisible();
  await expect(page.getByText("Clear a filter to see more.")).toBeVisible();
});

test("an Audit filter with no matches explains the empty list", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.emulateMedia({ colorScheme: "dark" });
  await signIn(page, "alex");
  await page.goto("/audit?q=no-such-action");
  await expect(page.getByText("Nothing matches these filters")).toBeVisible();
  await expect(page.getByText("Clear a filter to see more.")).toBeVisible();
});

test("an old /findings link lands on /compliance with its filters", async ({ page }) => {
  await signIn(page, "alex");
  await page.goto("/findings?severity=high");
  await expect(page).toHaveURL(/\/compliance\?severity=high$/);
  await expect(page.locator(".view")).toBeVisible();
});

test("failing hosts of a check are mitigated in bulk from its Hosts table, with a note", async ({ page }, info) => {
  await signIn(page, "alex");
  await openFirstCheck(page);
  await page.getByRole("radiogroup", { name: "Hosts by state" }).getByRole("radio", { name: /^Failing/ }).click();
  await page.getByRole("checkbox", { name: "Select the failing hosts on screen" }).check();
  await page.getByRole("region", { name: "Bulk actions" }).getByRole("button", { name: /^Set state/ }).click();
  await page.getByRole("menuitem", { name: /^Mitigate/ }).click();
  const dialog = page.getByRole("dialog", { name: "Mitigate" });
  const confirm = dialog.getByRole("button", { name: /^Mitigate \d+ hosts?$/ });
  await confirm.click();
  await expect(dialog.getByRole("alert")).toContainText("note");
  await dialog.getByRole("textbox", { name: "Why (required)" }).fill(`e2e ${info.project.name}`);
  await confirm.click();
  await expect(page.locator(".toast")).toContainText("changed");
  await expect(page.getByRole("list", { name: "History, newest first" })).toContainText(`e2e ${info.project.name}`);
});

test("one host's risk is accepted until a date, then assigned", async ({ page }) => {
  await signIn(page, "alex");
  await openFirstCheck(page);
  await page.getByRole("radiogroup", { name: "Hosts by state" }).getByRole("radio", { name: /^Failing/ }).click();
  const table = page.getByRole("table", { name: "Hosts", exact: true });
  const host = table.locator("tbody tr").first();
  const name = (await host.locator("a").first().innerText()).trim();
  await host.getByRole("checkbox", { name: `Select ${name}` }).check();
  const bar = page.getByRole("region", { name: "Bulk actions" });
  await bar.getByRole("button", { name: /^Set state/ }).click();
  await page.getByRole("menuitem", { name: /^Accept risk/ }).click();
  const until = new Date(Date.now() + 30 * 86_400_000).toISOString().slice(0, 10);
  const dialog = page.getByRole("dialog", { name: "Accept risk" });
  await dialog.getByLabel("Accepted until").fill(until);
  await dialog.getByRole("textbox", { name: "Why (required)" }).fill("vendor fix due");
  await dialog.getByRole("button", { name: "Accept risk for 1 host" }).click();
  await expect(page.locator(".toast").last()).toContainText("1 changed");
  const row = table.locator("tbody tr").filter({ hasText: name });
  await expect(row).toContainText("Accepted risk");
  await row.getByRole("checkbox", { name: `Select ${name}` }).check();
  // Picking a person applies at once (#253): no dialog. The bar ends the Hosts card, low on the page: in view, as a
  // person sees it before picking (Chromium's scroll to the filter box would carry its button out of view, closing the list).
  await bar.evaluate((el) => el.scrollIntoView({ block: "center" }));
  await bar.getByRole("combobox", { name: /^Assign/ }).click();
  await page.getByRole("combobox", { name: /^Filter Assign/ }).fill("sam");
  await page.getByRole("option", { name: /sam/i }).first().click();
  await expect(page.locator(".toast").last()).toContainText("1 changed");
  await expect(table.locator("tbody tr").filter({ hasText: name })).toContainText(/sam/i);
});

test("a dashboard is created, saved, shared and seen read-only by an analyst", async ({ page, browser }, info) => {
  const name = `Team board ${info.project.name}`;
  const checks = await watch(page);
  await signIn(page, "alex");
  await page.getByRole("button", { name: "Dashboards" }).click();
  await page.getByRole("menuitem", { name: "New dashboard" }).click();
  await page.getByRole("button", { name: /^Number/ }).click();
  await page.getByRole("combobox", { name: "Count", exact: true }).click();
  await page.getByRole("option", { name: "Open critical compliance findings", exact: true }).click();
  await page.getByLabel("Dashboard name").fill(name);
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(name);
  await page.getByRole("button", { name: "Dashboard menu" }).click();
  await page.getByRole("menuitemcheckbox", { name: "Analyst" }).click();
  await expect(page.locator("#main").getByText("Shared with Analyst")).toBeVisible();
  const url = page.url();
  await page.reload();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(name);
  expect(await checks.csp()).toEqual([]);

  const sam = await browser.newPage();
  await signIn(sam, "sam");
  await sam.goto(url);
  await expect(sam.getByRole("heading", { level: 1 })).toHaveText(name);
  await expect(sam.getByText("Shared by Alex Admin")).toBeVisible();
  await expect(sam.getByTestId("sharing-badge")).toHaveText("Shared with Analyst");
  await expect(sam.getByRole("button", { name: "Make a copy" })).toBeVisible();
  await expect(sam.getByRole("button", { name: "Edit", exact: true })).toHaveCount(0);
  await sam.close();
});

for (const scheme of ["light", "dark"] as const) {
  test(`no accessibility violations when signed in (${scheme})`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    await signIn(page, "alex");
    for (const path of ["/", "/compliance", "/audit"]) {
      await page.goto(path);
      await expect(page.locator(".view")).toBeVisible();
      await page.waitForTimeout(500);
      const result = await new AxeBuilder({ page }).analyze();
      expect(result.violations.flatMap((v) => v.nodes.map((n) => `${path} ${v.id}: ${n.target.join(" ")}`))).toEqual([]);
    }
  });
}

test("a new user signs in with a one-time password and must set their own first (board #85)", async ({ page, browser }, info) => {
  await signIn(page, "alex");
  await page.goto("/settings?tab=people");
  await page.getByRole("button", { name: "New person" }).click();
  const username = `e2e-${info.project.name}-${Date.now().toString(36)}`;
  await page.getByLabel("Username").fill(username);
  await page.getByLabel("Display name").fill("E2E Person");
  await page.getByRole("combobox", { name: "Role" }).click();
  // A fresh install holds Administrator, plus sam's Analyst (console-e2e-server.sh).
  await page.getByRole("option", { name: /analyst/i }).click();
  await page.getByRole("button", { name: "Create person" }).click();
  const oneTime = (await page.locator(".secret .grow").innerText()).trim();
  expect(oneTime.length).toBeGreaterThanOrEqual(15);

  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const other = await context.newPage();
  await other.goto("/");
  await other.getByLabel("Username").fill(username);
  await other.getByLabel("Password").fill(oneTime);
  await other.getByRole("button", { name: "Sign in" }).click();
  await expect(other.getByRole("heading", { name: "Set your password" })).toBeVisible();
  await expect(other.locator(".rail")).toHaveCount(0);
  // A second tab of the same session (tripwire #1604).
  const secondTab = await context.newPage();
  await secondTab.goto("/");
  await expect(secondTab.getByRole("heading", { name: "Set your password" })).toBeVisible();
  // The tab that signed in does not ask for the one-time password again (#576); the second tab does.
  await expect(other.getByLabel("One-time password")).toHaveCount(0);
  await other.getByLabel("New password (at least 15 characters)").fill("e2e-a-long-new-password-2026");
  await other.getByLabel("New password again").fill("e2e-a-long-new-password-2026");
  await other.getByRole("button", { name: "Set password" }).click();
  await expect(other.locator(".view")).toBeVisible();
  // The stale tab, used with the spent one-time password, goes to the console.
  await secondTab.getByLabel("One-time password").fill(oneTime);
  await secondTab.getByLabel("New password (at least 15 characters)").fill("e2e-another-long-password-2026");
  await secondTab.getByLabel("New password again").fill("e2e-another-long-password-2026");
  await secondTab.getByRole("button", { name: "Set password" }).click();
  await expect(secondTab.locator(".view")).toBeVisible();
  await context.close();
});

test("rule-set switches: a group is added, a failed change keeps the switch and says why, an analyst changes none", async ({ page, browser }, info) => {
  await signIn(page, "alex");
  await page.goto("/settings?tab=host-groups");
  await page.getByRole("button", { name: "New group" }).click();
  // A retry after a failed attempt finds that attempt's group, so each attempt names its own.
  const group = `Lab ${info.project.name} try ${info.retry}`;
  await page.getByRole("textbox", { name: "Name" }).fill(group);
  await page.getByRole("combobox", { name: "Field of condition 1" }).click();
  await page.getByRole("option", { name: "Hostname", exact: true }).click();
  const values = page.getByRole("textbox", { name: "Values of condition 1" });
  await values.fill("lab-*");
  await values.press("Enter");
  await page.getByRole("button", { name: "Create group" }).click();
  await expect(page.getByRole("heading", { level: 1, name: group })).toBeVisible();

  await page.goto("/settings?tab=rule-sets");
  // The list waits for two requests (sets, then where they run); a cold console can take longer than the 5 s default.
  const table = page.getByRole("table", { name: "Rule sets" });
  await expect(table).toBeVisible({ timeout: 30_000 });
  const l2 = table.locator("tbody tr").filter({ hasText: "hardening-linux-l2" });
  await expect(l2).toContainText("Not published", { timeout: 30_000 });
  await l2.click();
  const inspector = page.locator(".inspector");
  await inspector.getByRole("button", { name: "+ Add group" }).click();
  await inspector.getByRole("combobox", { name: "Group" }).click();
  await page.getByRole("option", { name: group }).click();
  await inspector.getByRole("button", { name: "Add", exact: true }).click();
  await expect(page.locator(".toast").last()).toContainText(`hardening-linux-l2 is now on for ${group}`);

  // A failed change: the switch keeps its state and the error shows.
  const setPath = "**/api/v1/rule-set-assignments/hardening-linux-l2";
  await page.route(setPath, (route) => route.request().method() === "PUT"
    ? route.fulfill({ status: 503, contentType: "application/problem+json", body: JSON.stringify({ status: 503, code: "unavailable", title: "Update unavailable" }) })
    : route.continue());
  const byDefault = inspector.getByRole("switch", { name: "On for Linux hosts by default" });
  await byDefault.click();
  await expect(page.locator(".toast--bad").last()).toContainText("Update unavailable");
  await expect(byDefault).toHaveAttribute("aria-checked", "false");
  await page.unroute(setPath);

  // A group deleted meanwhile: the change answers 404.
  const groupPath = "**/api/v1/rule-set-assignments/hardening-linux-l2/groups/*";
  await page.route(groupPath, (route) => route.fulfill({ status: 404, contentType: "application/problem+json", body: JSON.stringify({ status: 404, code: "asset_group_not_found", title: "Asset group not found" }) }));
  const labSwitch = inspector.getByRole("switch", { name: `Runs for ${group}` });
  await labSwitch.click();
  await expect(page.locator(".toast--bad").last()).toContainText("Asset group not found");
  await expect(labSwitch).toHaveAttribute("aria-checked", "true");
  await page.unroute(groupPath);

  // The Analyst template reads rule sets but holds no switch (a second user, as in the dashboards test).
  const sam = await browser.newPage();
  await signIn(sam, "sam");
  // Nothing is published here and sam cannot see where sets run (the
  // unpublished L2 row comes from there): the list is empty, not refused.
  await sam.goto("/settings?tab=rule-sets");
  await expect(sam.getByRole("tab", { name: "Rule sets" })).toBeVisible();
  await expect(sam.getByRole("heading", { name: "No rule sets" })).toBeVisible();
  await expect(sam.getByText("Access is not available")).toHaveCount(0);
  await expect(sam.getByRole("switch")).toHaveCount(0);
  await sam.close();
});

// #777: the picture dialog previews the chosen file through a blob: URL,
// which the production CSP refused, so every file was "cannot show".
test("Change picture previews the chosen file under the production CSP", async ({ page }) => {
  const checks = await watch(page);
  await signIn(page, "alex");
  await page.getByRole("button", { name: "Account" }).click();
  await page.getByRole("menuitem", { name: "Change picture" }).click();
  const dialog = page.getByRole("dialog", { name: "Change picture" });
  const onePixel = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC", "base64");
  await dialog.getByLabel("Picture file").setInputFiles({ name: "me.png", mimeType: "image/png", buffer: onePixel });
  await expect(dialog.locator(".picture-crop img")).toBeVisible();
  await expect(dialog.getByText("Your browser cannot show that file")).toHaveCount(0);
  expect(await checks.csp()).toEqual([]);
});
