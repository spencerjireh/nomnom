// The installable, offline-capable shell: a manifest a browser will accept,
// and a service worker that lets the app open with no network at all.
//
// Runs on the join screen (no channel), where the app makes no relay request,
// because a page controlled by a service worker is the one place Playwright's
// request blocking is not a hard guarantee.

import { test, expect } from "@playwright/test";

test.use({ serviceWorkers: "allow" });

test("the manifest names the app and its icons, and every icon is served", async ({ page, request }) => {
  await page.goto("/");
  const href = await page.locator('link[rel="manifest"]').getAttribute("href");
  const manifest = await (await request.get(href!)).json();
  expect(manifest).toMatchObject({ name: "nomnom", display: "standalone", start_url: "/" });
  expect(manifest.icons.map((i: { sizes: string }) => i.sizes)).toEqual(
    expect.arrayContaining(["192x192", "512x512"]),
  );
  for (const icon of [...manifest.icons.map((i: { src: string }) => i.src), "/apple-touch-icon.png"]) {
    const res = await request.get(icon);
    expect(res.status(), icon).toBe(200);
    expect(res.headers()["content-type"], icon).toContain("image/png");
  }
});

test("once visited, the app opens with no network", async ({ page, context }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Open your channel" })).toBeVisible();
  // Installed, and in charge of this page.
  await page.evaluate(() => navigator.serviceWorker.ready);
  await expect.poll(() => page.evaluate(() => navigator.serviceWorker.controller !== null)).toBe(true);

  await context.setOffline(true);
  await page.reload();
  await expect(page.getByRole("heading", { name: "Open your channel" })).toBeVisible();
  // Scripts and styles came from the cache too: the form works and is styled.
  await page.getByLabel("Channel password").fill("typed offline");
  await expect(page.getByRole("button", { name: "Open", exact: true })).toBeEnabled();
  expect(await page.evaluate(() => getComputedStyle(document.querySelector(".btn.primary")!).borderRadius)).not.toBe("0px");

  // A deep link is the same app.
  await page.goto("/anything/else");
  await expect(page.getByRole("heading", { name: "Open your channel" })).toBeVisible();
});

test("the service worker caches only the app's own files", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(() => navigator.serviceWorker.ready);
  const cached = await page.evaluate(async () => {
    const urls: string[] = [];
    for (const name of await caches.keys()) {
      for (const req of await (await caches.open(name)).keys()) urls.push(req.url);
    }
    return urls;
  });
  expect(cached.length).toBeGreaterThan(4);
  for (const url of cached) expect(new URL(url).origin).toBe(new URL(page.url()).origin);
  expect(cached.some((u) => u.endsWith("/index.html"))).toBe(true);
  expect(cached.some((u) => u.endsWith("/_headers") || u.endsWith("/sw.js"))).toBe(false);
});
