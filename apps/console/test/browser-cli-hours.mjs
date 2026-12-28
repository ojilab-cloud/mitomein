// Real Chrome against built Console assets and synthetic Broker responses only.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { chromium } from "playwright-core";

const dist = resolve("apps/console/dist");
const html = await readFile(resolve(dist, "index.html"), "utf8");
const csp = /Content-Security-Policy: (.+)/i.exec(await readFile(resolve(dist, "_headers"), "utf8"))[1];
const browser = await chromium.launch(process.env.CHROME_BIN ? { executablePath: process.env.CHROME_BIN } : { channel: "chrome" });
try {
  const page = await browser.newPage();
  const errors = [];
  page.on("pageerror", error => errors.push(error.message));
  await page.route("**/*", async route => {
    const url = new URL(route.request().url());
    if (url.origin !== "https://console.test") return route.abort();
    const path = url.pathname;
    if (path === "/") return route.fulfill({ contentType: "text/html", body: html, headers: { "Content-Security-Policy": csp } });
    if (!/^\/(assets\/[^/]+\.(js|css)|seal\.svg|manifest\.webmanifest)$/.test(path)) return route.abort();
    const contentType = path.endsWith(".js") ? "text/javascript" : path.endsWith(".css") ? "text/css" : path.endsWith(".svg") ? "image/svg+xml" : "application/manifest+json";
    return route.fulfill({ contentType, body: await readFile(resolve(dist, `.${path}`)) });
  });
  await page.addInitScript(() => {
    window.calls = [];
    window.ceiling = Number(new URL(location.href).searchParams.get("ceiling") ?? 24);
    window.fetch = async (input, init) => {
      const path = String(input); const method = init?.method ?? "GET";
      window.calls.push({ path, method, body: init?.body ? JSON.parse(init.body) : null });
      if (path.endsWith("/session")) return Response.json({ authenticated: true });
      if (path.endsWith("/decision")) return Response.json({ status: "approved" });
      if (path.includes("/cli-logins/")) return Response.json({ label: "synthetic-host", initiatorIp: null, initiatorCountry: null,
        createdAt: 100, expiresAt: 4102444800, sessionLifetimeSeconds: 21600, maxSessionHours: window.ceiling ?? 24 });
      if (path.endsWith("/delegation")) return new Response(null, { status: 503 });
      throw new Error(`Unexpected API: ${path}`);
    };
  });
  for (const [ceiling, hours] of [[24, 1], [24, 6], [24, 24], [3, 3]]) {
    await page.goto(`https://console.test/?ceiling=${ceiling}#cli-login=${"A".repeat(43)}`);
    const select = page.getByLabel("ログインの有効期間");
    await select.waitFor({ state: "visible" });
    if (ceiling !== 24) await page.waitForFunction(() => document.querySelector("select option[value='4']")?.disabled);
    assert.equal(await select.inputValue(), String(Math.min(6, ceiling)));
    assert.equal(await select.locator("option").count(), 24);
    await select.focus();
    await select.press("Home");
    assert.equal(await select.inputValue(), "1");
    await select.selectOption(String(hours));
    await page.getByLabel("CLI 確認コード").fill("ABCD-1234");
    await page.evaluate(() => { document.dispatchEvent(new Event("visibilitychange")); window.dispatchEvent(new Event("blur")); window.dispatchEvent(new Event("focus")); });
    assert.equal(await select.inputValue(), String(hours));
    await page.getByRole("button", { name: "CLI ログインを承認", exact: true }).click();
    await page.getByText("CLI ログインを承認しました。", { exact: true }).waitFor();
    const decisions = await page.evaluate(() => window.calls.filter(call => call.method === "POST"));
    assert.equal(decisions.length, 1);
    assert.deepEqual(decisions[0].body, { decision: "approve", confirmationCode: "ABCD-1234", sessionHours: hours });
    console.log(`Chrome: default bounded to ceiling ${ceiling}h, keyboard selection and ${hours}h approval passed`);
  }
  assert.deepEqual(errors, []);
} finally { await browser.close(); }
