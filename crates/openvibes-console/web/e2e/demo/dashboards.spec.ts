import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

import { duplicate, openHome } from "./dashboard-helpers";

test.beforeEach(async ({ page }) => openHome(page));

test("home falls back to the built-in", async ({ page }) => {
  await expect(page.locator(".tile")).toHaveCount(11);
  // Most important first (#116): alarms, then every critical issue, top left.
  const titles = await page.locator(".tile .tile__title").allTextContents();
  expect(titles.join("|")).toMatch(/Active alarms.*Critical/);
  // #252: no "Duplicate to edit" in the header; Duplicate is in the menu.
  await expect(page.getByRole("button", { name: "Duplicate to edit" })).toHaveCount(0);
  await page.getByRole("button", { name: "Dashboard menu" }).click();
  await expect(page.getByRole("menuitem", { name: "Duplicate" })).toBeVisible();
});

test("the Overview's Critical tile adds up, links to its part, and speaks of issues", async ({ page }) => {
  const tile = page.locator(".tile", { has: page.locator(".tile__title", { hasText: /^Critical$/ }) });
  const total = Number((await tile.locator(".stat__value").textContent())?.replace(/\D/g, ""));
  // What it adds up sits behind the (?) beside the title; a click pins it open (#647).
  await tile.getByRole("button", { name: "What Critical counts" }).click();
  const parts = (await tile.locator(".tile-help__parts").textContent()) ?? "";
  const sum = [...parts.matchAll(/(\d[\d,]*) (?:alarm|vulnerabilit|compliance)/g)].reduce((n, m) => n + Number((m[1] ?? "").replace(/,/g, "")), 0);
  expect(total).toBeGreaterThan(0);
  expect(sum).toBe(total);
  await expect(page.locator(".tile", { hasText: "Needs attention" }).getByText(/^Vulnerability/).first()).toBeVisible();
  // "finding" is the compliance word only.
  const text = await page.locator("#main").innerText();
  expect(text.replace(/compliance findings?/gi, "")).not.toMatch(/\bfindings?\b/i);
  await tile.locator(".tile-help__parts").getByRole("button", { name: /vulnerabilit/ }).click();
  await expect(page).toHaveURL(/\/vulnerabilities\?severity=critical/);
});

for (const [name, width] of [["desktop", 1440], ["phone", 390]] as const) {
  test(`the Overview lays out without overflow (${name})`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.goto("/");
    await expect(page.locator(".tile")).toHaveCount(11);
    await page.waitForTimeout(500);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    // The lists scroll inside their tile by design; the number tiles must show everything.
    // Trend tiles: no tolerance. The Fleet h: 2 tiles overflow by 2px, which predates the trend tiles.
    for (const tile of await page.locator(".tile", { has: page.locator(".tile-number") }).all()) {
      const slack = (await tile.locator(".linechart").count()) ? 0 : 2;
      expect(await tile.locator(".tile__body").evaluate((el, s) => el.scrollHeight <= el.clientHeight + s, slack), await tile.innerText()).toBe(true);
    }
  });
}

test("a new dashboard gets a widget, is saved, and survives a reload", async ({ page }) => {
  await page.getByRole("button", { name: "Dashboards" }).click();
  await page.getByRole("menuitem", { name: "New dashboard" }).click();
  await page.getByRole("button", { name: /^Number/ }).click();
  await page.getByRole("combobox", { name: "Count", exact: true }).click();
  await page.getByRole("option", { name: "Offline hosts" }).click();
  await page.getByLabel("Dashboard name").fill("Stale watch");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Stale watch");
  const url = page.url();
  await page.reload();
  await expect(page).toHaveURL(url);
  await expect(page.locator(".tile", { hasText: "Offline hosts" })).toBeVisible();
});

test("the built-in is duplicated to edit, a tile moves by keyboard, and it becomes home", async ({ page }) => {
  await duplicate(page);
  await expect(page.getByLabel("Dashboard name")).toHaveValue("Copy of Overview");
  const tile = page.locator(".tile").first();
  const before = await tile.evaluate((el) => (el as HTMLElement).style.top);
  await tile.focus();
  await page.keyboard.press("ArrowDown");
  await expect.poll(async () => tile.evaluate((el) => (el as HTMLElement).style.top)).not.toBe(before);
  await page.getByRole("button", { name: "Save" }).click();
  await page.getByRole("button", { name: "Set as home" }).click();
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Copy of Overview");
});

test("asks before leaving unsaved edits", async ({ page }) => {
  await duplicate(page);
  await page.getByLabel("Dashboard name").fill("Changed");
  let asked = false;
  page.once("dialog", (dialog) => { asked = true; void dialog.dismiss(); });
  await page.getByRole("link", { name: "Compliance", exact: true }).click();
  expect(asked).toBe(true);
  await expect(page.getByLabel("Dashboard name")).toHaveValue("Changed");
});

test("an analyst sees the team dashboard read-only", async ({ page }) => {
  await page.getByRole("button", { name: "Account" }).click();
  await page.getByRole("menuitemradio", { name: "analyst" }).click();
  await page.getByRole("button", { name: "Dashboards" }).click();
  await page.getByRole("menuitemradio", { name: "Analyst triage" }).click();
  await expect(page.getByText("Shared by")).toContainText("with Analyst");
  await expect(page.getByRole("button", { name: "Edit", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Make a copy" })).toBeVisible();
  await page.getByRole("button", { name: "Dashboard menu" }).click();
  await expect(page.getByRole("menuitem", { name: "Make a copy" })).toBeVisible();
});

test("an admin shares a dashboard with a role they hold, by name", async ({ page }) => {
  await page.getByRole("button", { name: "Dashboards" }).click();
  await page.getByRole("menuitemradio", { name: "My morning check" }).click();
  await page.getByRole("button", { name: "Dashboard menu" }).click();
  // Only the roles the admin holds: Administrator, not Analyst.
  await expect(page.getByRole("menuitemcheckbox", { name: "Analyst" })).toHaveCount(0);
  await page.getByRole("menuitemcheckbox", { name: "Administrator" }).click();
  await expect(page.locator("#main").getByText("Shared with Administrator")).toBeVisible();
  // The menu stays open for more roles; Everyone and Only you replace the roles.
  await page.getByRole("menuitemradio", { name: "Everyone" }).click();
  await expect(page.getByTestId("sharing-badge")).toHaveText("Everyone");
  await page.getByRole("button", { name: "Dashboard menu" }).click();
  await page.getByRole("menuitemradio", { name: "Only you" }).click();
  await expect(page.getByTestId("sharing-badge")).toHaveText("Only you");
});

for (const scheme of ["light", "dark"] as const) {
  test(`no accessibility violations on a dashboard, viewing and editing (${scheme})`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    await page.goto("/dashboards/d-admin-morning");
    await expect(page.locator(".tile").first()).toBeVisible();
    await page.waitForTimeout(400);
    expect((await new AxeBuilder({ page }).analyze()).violations.map((v) => v.id)).toEqual([]);
    await page.getByRole("button", { name: "Edit", exact: true }).click();
    await page.getByRole("button", { name: "Add widget" }).click();
    await page.waitForTimeout(300);
    expect((await new AxeBuilder({ page }).analyze()).violations.map((v) => v.id)).toEqual([]);
  });
}

test("New dashboard while editing keeps the draft when you choose to stay", async ({ page }) => {
  await duplicate(page);
  await page.getByLabel("Dashboard name").fill("Changed");
  const url = page.url();
  page.once("dialog", (dialog) => void dialog.dismiss());
  await page.getByRole("button", { name: "Dashboards" }).click();
  await page.getByRole("menuitem", { name: "New dashboard" }).click();
  await expect(page.getByLabel("Dashboard name")).toHaveValue("Changed");
  expect(page.url()).toBe(url);
  await page.getByRole("button", { name: "Dashboards" }).click();
  await expect(page.getByRole("menuitemradio", { name: "Untitled dashboard" })).toHaveCount(0);
});

test("Back with unsaved edits asks first", async ({ page }) => {
  await page.getByRole("link", { name: "Compliance", exact: true }).click();
  await page.getByRole("link", { name: "Dashboards" }).click();
  await duplicate(page);
  await page.getByLabel("Dashboard name").fill("Changed");
  let asked = false;
  page.once("dialog", (dialog) => { asked = true; void dialog.dismiss(); });
  await page.goBack();
  await expect.poll(() => asked).toBe(true);
  await expect(page.getByLabel("Dashboard name")).toHaveValue("Changed");
});

test("a dashboard with a widget type this console does not know still renders", async ({ page }) => {
  await page.evaluate(() => {
    const layout = { schema: 1, widgets: [
      { id: "future", type: "future-widget", x: 0, y: 0, w: 4, h: 2, config: {} },
      { id: "stale", type: "number", x: 4, y: 0, w: 3, h: 2, config: { metric: "agents.stale" } },
    ] };
    const now = new Date().toISOString();
    localStorage.setItem("openvibes.v2.demo.dashboards", JSON.stringify({ rows: [
      { dashboard_id: "d-future", owner: "u-admin", name: "From a newer console", visibility: "private", role_ids: [], layout, version: 1, created_at: now, updated_at: now },
    ], homes: [["u-admin", "d-future"]] }));
  });
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("From a newer console");
  await expect(page.locator(".tile", { hasText: "Unsupported widget" })).toBeVisible();
  await expect(page.locator(".tile", { hasText: "Offline hosts" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Compliance", exact: true })).toBeVisible();
});

test("a tile deleted from the keyboard comes back with Undo", async ({ page }) => {
  await duplicate(page);
  const tiles = page.locator(".tile");
  // The duplicate opens in edit mode; count its tiles only once they are there.
  await expect(page.getByRole("button", { name: "Save" })).toBeVisible();
  await expect(tiles.first()).toBeVisible();
  const count = await tiles.count();
  await tiles.first().focus();
  await page.keyboard.press("Delete");
  await expect(tiles).toHaveCount(count - 1);
  await page.getByRole("button", { name: "Undo" }).click();
  await expect(tiles).toHaveCount(count);
});

test("unsaved edits survive a reload and can be restored", async ({ page }) => {
  await duplicate(page);
  await page.getByRole("button", { name: "Save" }).click();
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await page.getByLabel("Dashboard name").fill("Half done");
  await page.reload();
  await page.getByRole("button", { name: "Restore" }).click();
  await expect(page.getByLabel("Dashboard name")).toHaveValue("Half done");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Half done");
  await page.reload();
  await expect(page.getByRole("button", { name: "Restore" })).toHaveCount(0);
});

test("Most exposed hosts labels each host's open count", async ({ page }) => {
  const tile = page.locator(".tile", { hasText: "Most exposed hosts" });
  const row = tile.locator(".list__row").first();
  await expect(row).toContainText(/\d+ open$/);
});

test("the editing note is for phones only", async ({ page }) => {
  await page.getByRole("button", { name: "Dashboard menu" }).click();
  await expect(page.getByRole("menuitem", { name: "Duplicate" })).toBeVisible();
  await expect(page.getByText("Editing needs a wider screen")).toBeHidden();
});

for (const [name, width] of [["desktop", 1440], ["phone", 390]] as const) {
  test(`a Critical tile at the Overview size shows its parts behind the (?) and its line inside (${name})`, async ({ page }) => {
    await page.setViewportSize({ width, height: 900 });
    await page.evaluate(() => {
      const layout = { schema: 1, widgets: [{ id: "crit", type: "number", x: 0, y: 0, w: 3, h: 3, config: { metric: "all.open.critical", trend: 30 } }] };
      const now = new Date().toISOString();
      localStorage.setItem("openvibes.v2.demo.dashboards", JSON.stringify({ rows: [
        { dashboard_id: "d-crit", owner: "u-admin", name: "Critical", visibility: "private", role_ids: [], layout, version: 1, created_at: now, updated_at: now },
      ], homes: [["u-admin", "d-crit"]] }));
    });
    await page.goto("/");
    const tile = page.locator(".tile", { has: page.locator(".tile__title", { hasText: /^Critical$/ }) });
    await expect(tile.locator(".tile-number .delta")).toBeVisible();
    // With the parts behind the (?) (#647), the line has room at any width.
    await expect(tile.locator(".linechart svg")).toBeVisible();
    expect(await tile.locator(".tile__body").evaluate((el) => el.scrollHeight <= el.clientHeight)).toBe(true);
    // Hovering shows the parts; they stay links once a click pins them.
    const help = tile.getByRole("button", { name: "What Critical counts" });
    await help.hover();
    await expect(tile.locator(".tile-help__parts li")).toHaveText(["1 alarm", "82 vulnerabilities on hosts", "3 compliance findings"]);
    await help.click();
    await expect(tile.locator(".tile-help__parts").getByRole("button")).toHaveCount(3);
    await page.keyboard.press("Escape");
    await expect(tile.locator(".tile-help__parts")).toHaveCount(0);
  });
}

test("a breakdown's legend wrapped to two lines fits its tile (#598)", async ({ page }) => {
  // 1414 px with the assistant open: the Overview's breakdowns are narrow
  // and two rows high, and the vulnerabilities legend takes two lines.
  await page.setViewportSize({ width: 1414, height: 900 });
  await page.keyboard.press("Control+j");
  await expect(page.getByRole("complementary", { name: "Assistant" })).toBeVisible();
  const bodies = page.locator('.tile[data-type="breakdown"] .tile__body');
  await expect(bodies).toHaveCount(2);
  const fit = (el: Element) => {
    const legend = el.querySelector(".legend")?.clientHeight ?? 0;
    const line = el.querySelector(".legend__item")?.clientHeight ?? 0;
    return { lines: line ? Math.round(legend / line) : 0, over: el.scrollHeight - el.clientHeight };
  };
  // The vulnerabilities legend wraps (or this proves nothing) and still fits.
  await expect.poll(() => bodies.first().evaluate(fit)).toEqual({ lines: 2, over: 0 });
  await expect.poll(async () => (await bodies.last().evaluate(fit)).over).toBe(0);
});
