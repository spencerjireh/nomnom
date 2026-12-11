import { ed25519 } from "@noble/curves/ed25519";
import { test, expect, type Locator, type Page } from "@playwright/test";
import { mkdtempSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// Offline, secret-free smoke test of the nomnom-web channel and feed UI. We never
// hit the relay: every request to it is aborted (see `seed`), so the app behaves
// as it does offline, and channel state is seeded into localStorage directly
// (shapes mirror src/state/persistence.ts) and posts into IndexedDB (shapes
// mirror src/state/postStore.ts) instead of creating/joining over the network. Blocking matters: a seeded channel the real relay has never heard of
// would otherwise earn this machine's address a string of counted 401s. See playwright.config.ts for why
// interop lives elsewhere.

const MAX_PAYLOAD_BYTES = 100 * 1024 * 1024; // keep in sync with src/config.ts

// A real key pair, so this device can sign a post (the tests never send one
// anywhere: the relay is unreachable).
const SELF_SIG_PRIV = "cd".repeat(32);
const SELF_SIG_PUB = Buffer.from(ed25519.getPublicKey(Buffer.from(SELF_SIG_PRIV, "hex"))).toString("hex");
const PEER_SIG_PUB = "ef".repeat(32);
const SELF_MEMBER = "5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f";
const PEER_MEMBER = "9eef9eef9eef9eef9eef9eef9eef9eef";

const IDENTITY = JSON.stringify({
  device_id: "00112233aabbccdd",
  name: "web-guest",
  sig_priv: SELF_SIG_PRIV,
  sig_pub: SELF_SIG_PUB,
});
// The single channel = one stored Feed object under nomnom:channel.
const CHANNEL = JSON.stringify({
  name: "channel",
  feed_id: "AAAAAAAAAAAAAAAAAAAAAA", // 22 url-safe chars, as a derived id is (= FEED_ID)
  relay_url: "https://relay.spencerjireh.com",
  auth_key: "11".repeat(32),
  feed_key: "22".repeat(32),
  joined_at: 1700000000,
  member_id: SELF_MEMBER,
  members_cache: [
    { member_id: SELF_MEMBER, identity_pubkey: SELF_SIG_PUB, name: "web-guest" },
    { member_id: PEER_MEMBER, identity_pubkey: PEER_SIG_PUB, name: "test-peer" },
  ],
});
const FEED_ID = "AAAAAAAAAAAAAAAAAAAAAA";

// Posts as the cache holds them (the FeedPost shape in src/types.ts), seeded
// straight into IndexedDB the way a finished sync would have left them.
const NOW_S = Math.floor(Date.now() / 1000);
const post = (sid: string, over: Record<string, unknown>) => ({
  sid, rev: 1, seq: 1, smid: PEER_MEMBER, sik: PEER_SIG_PUB, senderName: "test-peer",
  pa: NOW_S - 600, ea: 0, text: "", att: [], pinned: false, ...over,
});
const POSTS = [
  post("slot-groceries", { seq: 1, pa: NOW_S - 300, text: "buy **oat milk** and eggs #errands" }),
  post("slot-wifi", {
    seq: 2, pa: NOW_S - 40 * 86400, pinned: true, smid: SELF_MEMBER, sik: SELF_SIG_PUB,
    senderName: "web-guest", text: "guest wifi password is on the fridge #home",
  }),
  post("slot-invoice", {
    seq: 3, pa: NOW_S - 2 * 86400, ea: NOW_S - 86400, text: "march invoice #work/billing",
    att: [{ bid: "blob-1", fn: "invoice-march.pdf", fs: 48213, ch: "aa".repeat(32), mime: "application/pdf" }],
  }),
];

interface SeedOptions {
  withChannel?: boolean;
  withPosts?: boolean;
}

/** Seed a device. `withChannel` adds the channel; `withPosts` fills the post
 * cache. */
async function seed(
  page: Page,
  { withChannel = true, withPosts = false }: SeedOptions = {},
): Promise<void> {
  await page.route(/^(https|wss):\/\/relay\.spencerjireh\.com\//, (route) => route.abort());
  await page.addInitScript(
    ([identity, channel, hasChannel]) => {
      // Seed once per browser context: a reload must find what the app left.
      if (localStorage.getItem("nomnom:schema")) return;
      localStorage.setItem("nomnom:schema", "2");
      localStorage.setItem("nomnom:identity", identity as string);
      if (hasChannel) localStorage.setItem("nomnom:channel", channel as string);
    },
    [IDENTITY, CHANNEL, withChannel] as const,
  );
  if (!withPosts) return;
  // The cache lives in IndexedDB, which an init script cannot fill before the
  // app reads it (opening a database is asynchronous). So: load the origin on
  // a page that is not the app, write the cache, and let the test's own
  // page.goto("/") start the app on top of it. Store names and keys mirror
  // src/state/postStore.ts.
  await page.goto("/favicon.svg");
  await page.evaluate(
    ([feedId, posts]) =>
      new Promise<void>((resolve, reject) => {
        const open = indexedDB.open("nomnom");
        open.onupgradeneeded = () => {
          for (const name of ["posts", "meta", "blobs"]) open.result.createObjectStore(name);
        };
        open.onerror = () => reject(open.error);
        open.onsuccess = () => {
          const tx = open.result.transaction(["posts", "meta"], "readwrite");
          for (const p of posts) tx.objectStore("posts").put(p, [feedId, p.sid]);
          tx.objectStore("meta").put({ cursor: 3 }, feedId);
          tx.oncomplete = () => {
            open.result.close();
            resolve();
          };
          tx.onerror = () => reject(tx.error);
        };
      }),
    [FEED_ID, POSTS] as const,
  );
}

/** How many posts are waiting in the outbox on disk. */
function outboxSize(page: Page): Promise<number> {
  return page.evaluate(
    () =>
      new Promise<number>((resolve, reject) => {
        const open = indexedDB.open("nomnom");
        open.onerror = () => reject(open.error);
        open.onsuccess = () => {
          const count = open.result.transaction("outbox").objectStore("outbox").count();
          count.onsuccess = () => {
            open.result.close();
            resolve(count.result);
          };
        };
      }),
  );
}

const feed = (page: Page) => page.getByRole("main", { name: "Your channel" });
const joinHeading = (page: Page) => page.getByRole("heading", { name: "Open your channel" });

/** Open a post's "more" menu and choose an item. */
async function act(card: Locator, item: string): Promise<void> {
  await card.getByRole("button", { name: /^Actions for post/ }).click();
  await card.getByRole("menuitem", { name: item }).click();
}

// Every test runs twice: on a desktop viewport and on a phone (see
// playwright.config.ts). `isMobile` marks the few steps that differ. The
// relay is never reached: `seed` aborts every request to it.
test.describe("nomnom-web UI (offline, secret-free)", () => {
  test("with no channel, joining asks for the password and a device name", async ({ page }) => {
    await seed(page, { withChannel: false });
    await page.goto("/");

    await expect(joinHeading(page)).toBeVisible();
    const password = page.getByLabel("Channel password");
    await expect(password).toHaveAttribute("type", "password");
    const open = page.getByRole("button", { name: "Open", exact: true });
    await expect(open).toBeDisabled(); // empty
    await password.fill("seven77");
    await expect(open).toBeDisabled(); // under 8 characters
    await password.fill("eight888");
    await expect(open).toBeEnabled();
    // The password can be shown while typing it.
    await page.getByRole("button", { name: "Show" }).click();
    await expect(password).toHaveAttribute("type", "text");
    // The device name starts as a guess, and joining needs one.
    const name = page.getByLabel("Name for this device");
    await expect(name).not.toHaveValue("");
    await name.fill("  ");
    await expect(open).toBeDisabled();
    // A production build has no relay field: the relay is built in.
    await expect(page.getByLabel(/Relay/)).toHaveCount(0);
  });

  test("the join form fits a phone: everything is on screen and tappable", async ({ page }) => {
    await seed(page, { withChannel: false });
    await page.goto("/");

    const viewport = page.viewportSize()!;
    for (const target of [
      page.getByLabel("Channel password"),
      page.getByLabel("Name for this device"),
      page.getByRole("button", { name: "Open", exact: true }),
      page.getByRole("button", { name: "Create one" }),
    ]) {
      await target.scrollIntoViewIfNeeded();
      const box = (await target.boundingBox())!;
      expect(box.x).toBeGreaterThanOrEqual(0);
      expect(box.x + box.width).toBeLessThanOrEqual(viewport.width);
    }
    // Nothing scrolls sideways.
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
    // The password field really takes typing (it used to sit off screen on phones).
    await page.getByLabel("Channel password").click();
    await page.keyboard.type("typed on a phone");
    await expect(page.getByLabel("Channel password")).toHaveValue("typed on a phone");
  });

  test("creating a channel needs the relay secret and the password twice", async ({ page }) => {
    await seed(page, { withChannel: false });
    await page.goto("/");
    await page.getByRole("button", { name: "Create one" }).click();

    const dialog = page.getByRole("dialog", { name: "Create a channel" });
    await expect(dialog.getByLabel("Relay address")).toHaveValue("https://relay.spencerjireh.com");
    const create = dialog.getByRole("button", { name: "Create channel" });
    await expect(create).toBeDisabled();
    await dialog.getByLabel("New channel password").fill("a long enough password");
    await dialog.getByLabel("Password again").fill("a long enough passwor");
    await expect(dialog.getByText("The two passwords do not match.")).toBeVisible();
    await dialog.getByLabel("Password again").fill("a long enough password");
    await expect(create).toBeDisabled(); // still no relay secret
    await dialog.getByLabel("Relay secret").fill("not-a-real-secret");
    await expect(create).toBeEnabled();

    // Offline, creating fails with a message; nothing typed is stored.
    await create.click();
    await expect(dialog.getByRole("alert")).toBeVisible();
    const dump = await page.evaluate(() => JSON.stringify({ ...localStorage }));
    expect(dump).not.toContain("not-a-real-secret");
    expect(dump).not.toContain("a long enough password");

    // Escape closes the dialog.
    await page.keyboard.press("Escape");
    await expect(dialog).toHaveCount(0);
  });

  test("a wrong password shows one clear error and stores nothing", async ({ page }) => {
    await seed(page, { withChannel: false });
    // Registered after seed's blanket abort, so it wins for this request: the
    // relay's single answer for "wrong password" and "no such channel".
    await page.route(/^https:\/\/relay\.spencerjireh\.com\/feeds\/[^/]+\/meta$/, (route) =>
      route.fulfill({
        status: 401,
        contentType: "application/json",
        headers: { "access-control-allow-origin": "*" },
        body: JSON.stringify({ error: "unauthorized" }),
      }),
    );
    await page.goto("/");

    await page.getByLabel("Channel password").fill("not the right one");
    await page.getByLabel("Name for this device").fill("test laptop");
    await page.getByRole("button", { name: "Open", exact: true }).click();

    await expect(page.getByRole("alert")).toContainText("No channel for that password");
    await expect(joinHeading(page)).toBeVisible();
    expect(await page.evaluate(() => localStorage.getItem("nomnom:channel"))).toBeNull();
    // The password itself is never written anywhere; the device name is kept.
    const dump = await page.evaluate(() => JSON.stringify({ ...localStorage }));
    expect(dump).not.toContain("not the right one");
    expect(dump).toContain("test laptop");
  });

  test("a seeded channel opens straight into an empty feed", async ({ page, isMobile }) => {
    await seed(page);
    await page.goto("/");

    await expect(feed(page)).toBeVisible();
    await expect(page.getByText("Nothing here yet.")).toBeVisible();

    if (isMobile) {
      // A phone has a top bar, not a sidebar.
      await expect(page.getByRole("complementary", { name: "Channel" })).toHaveCount(0);
      await expect(page.getByRole("banner").getByLabel("Search posts")).toBeVisible();
    } else {
      const sidebar = page.getByRole("complementary", { name: "Channel" });
      await expect(sidebar.getByText("Devices (2)")).toBeVisible();
      await expect(sidebar.getByText("test-peer")).toBeVisible();
      await expect(sidebar.getByText("(this device)")).toBeVisible();
    }
  });

  test("settings: a real dialog with devices, appearance, and a way to add a device", async ({ page }) => {
    await seed(page);
    await page.goto("/");
    await page.getByRole("button", { name: "Settings" }).click();

    const dialog = page.getByRole("dialog", { name: "Settings" });
    await expect(dialog).toBeVisible();
    // Focus is inside, and the page behind does not scroll.
    expect(await page.evaluate(() => document.querySelector("dialog")!.contains(document.activeElement))).toBe(true);
    expect(await page.evaluate(() => getComputedStyle(document.documentElement).overflow)).toBe("hidden");

    const devices = dialog.getByRole("region", { name: "Devices" });
    await expect(devices.getByText("test-peer")).toBeVisible();
    await expect(devices.getByText(/enter the channel password/)).toBeVisible();
    // Another device can be removed (asks first); this one cannot.
    await expect(devices.getByRole("button", { name: /^Remove/ })).toHaveCount(1);
    await devices.getByRole("button", { name: "Remove test-peer" }).click();
    await devices.getByRole("button", { name: "Keep" }).click();
    await expect(devices.getByText("test-peer")).toBeVisible();

    // Dark and light can be pinned, and the choice survives a reload.
    await dialog.getByRole("button", { name: "Dark" }).click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await page.keyboard.press("Escape");
    await expect(dialog).toHaveCount(0);
    await page.reload();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await page.getByRole("button", { name: "Settings" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "System" }).click();
    await expect(page.locator("html")).not.toHaveAttribute("data-theme");
  });

  test("the composer rejects a file over the 100 MB cap", async ({ page }) => {
    await seed(page);
    await page.goto("/");

    const post = page.getByRole("button", { name: "Post", exact: true });
    await expect(post).toBeDisabled(); // nothing written or attached yet

    // A sparse file just over the cap. The composer reads only `file.size` on
    // the reject path (no bytes touched), so this costs no real I/O.
    const dir = mkdtempSync(join(tmpdir(), "nomnom-e2e-"));
    const tooBig = join(dir, "too-big.bin");
    writeFileSync(tooBig, "");
    truncateSync(tooBig, MAX_PAYLOAD_BYTES + 1);
    await page.locator('input[type="file"]').setInputFiles(tooBig);

    await expect(page.getByText(/Too big/)).toBeVisible();
    await expect(post).toBeDisabled();

    // Text alone is enough to post; a small file stages with its size shown.
    await page.getByLabel("New post").fill("a note");
    await expect(post).toBeEnabled();
    await page.getByLabel("New post").fill("   ");
    await expect(post).toBeDisabled();
    const small = join(dir, "small.txt");
    writeFileSync(small, "hello");
    await page.locator('input[type="file"]').setInputFiles(small);
    await expect(page.getByRole("list", { name: "Files to attach" })).toContainText("small.txt");
    await expect(post).toBeEnabled();
    await page.getByRole("button", { name: "Remove small.txt" }).click();
    await expect(post).toBeDisabled();
  });

  test("a post that cannot reach the relay waits in the feed and survives a reload", async ({ page }) => {
    await seed(page);
    await page.goto("/");

    // The box is free again at once: the post is queued, not blocking.
    await page.getByLabel("New post").fill("will go out later");
    await page.getByRole("button", { name: "Post", exact: true }).click();
    await expect(page.getByLabel("New post")).toHaveValue("");
    const waiting = page.getByRole("article", { name: "Post not sent yet" });
    await expect(waiting).toContainText("will go out later");
    await expect(waiting).toContainText("Waiting to send");
    await expect(waiting).toContainText("will be sent by itself");

    // It is on disk, not just on screen.
    await page.reload();
    await expect(waiting).toContainText("will go out later");
    await expect(waiting.getByRole("button", { name: "Send now" })).toBeVisible();

    await waiting.getByRole("button", { name: "Discard" }).click();
    await expect(waiting).toHaveCount(0);
    await expect.poll(() => outboxSize(page)).toBe(0); // gone from disk, not just the screen
    await page.reload();
    await expect(feed(page)).toBeVisible();
    await expect(waiting).toHaveCount(0);
  });

  test("a half-written note is still there after a reload", async ({ page }) => {
    await seed(page);
    await page.goto("/");
    await page.getByLabel("New post").fill("not finished yet");
    await expect
      .poll(() => page.evaluate(() => localStorage.getItem("nomnom:draft")))
      .toContain("not finished yet");
    await page.reload();
    await expect(page.getByLabel("New post")).toHaveValue("not finished yet");
  });

  test("the status line says when the relay cannot be reached", async ({ page, isMobile }) => {
    await seed(page);
    await page.goto("/");
    const status = page.getByRole("status").filter({ hasText: /Reconnecting|Offline|Connecting/ });
    await expect(status).toContainText("Reconnecting");
    if (!isMobile) await expect(status).toBeVisible();

    await page.context().setOffline(true);
    await expect(status).toContainText("Offline");
    await page.getByLabel("New post").fill("typed with no network");
    await page.getByRole("button", { name: "Post", exact: true }).click();
    await expect(page.getByRole("article", { name: "Post not sent yet" })).toContainText("typed with no network");
    if (!isMobile) await expect(status).toContainText("1 post will send when connected");
    await page.context().setOffline(false);
    await expect(status).toContainText("Reconnecting");
  });

  test("a throttled network is told how long to wait", async ({ page }) => {
    await seed(page);
    await page.route(/^https:\/\/relay\.spencerjireh\.com\/feeds\/[^/]+\/meta$/, (route) =>
      route.fulfill({
        status: 429,
        contentType: "application/json",
        headers: { "access-control-allow-origin": "*" },
        body: JSON.stringify({ error: "rate-limited", retry_after: 600 }),
      }),
    );
    await page.goto("/");
    await expect(page.getByRole("alert")).toContainText("Wait about 10 minutes");
    await expect(page.getByRole("status").filter({ hasText: "Paused by the relay" })).toHaveCount(1);
  });

  test("cached posts show offline: pinned first, markdown rendered, grouped by day", async ({ page }) => {
    await seed(page, { withPosts: true });
    await page.goto("/");

    // Pinned section holds the old pinned post, written by this device.
    const pinned = page.getByRole("region", { name: "Pinned posts" });
    await expect(pinned.getByRole("article", { name: "Post by You" })).toContainText("guest wifi password");
    // Today's post renders its markdown, and is not in the pinned section.
    const today = page.getByRole("region", { name: "Posts from Today" });
    await expect(today.locator("strong")).toHaveText("oat milk");
    await expect(today.getByText("test-peer")).toBeVisible();
    await expect(pinned.getByText("oat milk")).toHaveCount(0);
    // The edited post says so and lists its file with a size.
    const invoice = page.getByRole("article").filter({ hasText: "march invoice" });
    await expect(invoice.getByText("edited")).toBeVisible();
    await expect(invoice.getByText("invoice-march.pdf")).toBeVisible();
    await expect(invoice.getByRole("button", { name: "Download" })).toBeVisible();
    await expect(page.getByRole("article")).toHaveCount(3);
  });

  test("search narrows the cached feed", async ({ page }) => {
    await seed(page, { withPosts: true });
    await page.goto("/");
    await expect(page.getByRole("article")).toHaveCount(3);

    // Search covers text and attachment names; every word must match.
    const search = page.getByLabel("Search posts");
    await search.fill("INVOICE pdf");
    await expect(page.getByRole("article")).toHaveCount(1);
    await expect(page.getByText("1 of 3 posts")).toBeVisible();
    await search.fill("nothing like this");
    await expect(page.getByText("No posts match.")).toBeVisible();
    await page.getByRole("button", { name: "Clear search" }).click();
    await expect(search).toHaveValue("");
    await expect(page.getByRole("article")).toHaveCount(3);

    // `#word` is plain text: it is searched like anything else.
    await search.fill("#errands");
    await expect(page.getByRole("article")).toHaveCount(1);
  });

  test("a post's actions live in a menu; editing offline fails with a message", async ({ page }) => {
    await seed(page, { withPosts: true });
    await page.goto("/");

    const card = page.getByRole("article").filter({ hasText: "oat milk" });
    // The menu opens, lists the actions, and Escape closes it.
    await card.getByRole("button", { name: /^Actions for post/ }).click();
    const menu = card.getByRole("menu");
    await expect(menu.getByRole("menuitem")).toHaveText(["Copy text", "Edit", "Pin", "Delete"]);
    await page.keyboard.press("Escape");
    await expect(menu).toHaveCount(0);

    await act(card, "Edit");
    const box = card.getByLabel("Edit post");
    await expect(box).toHaveValue("buy **oat milk** and eggs #errands");
    await expect(card.getByRole("button", { name: "Save" })).toBeDisabled(); // unchanged
    await box.fill("buy oat milk only");
    await card.getByRole("button", { name: "Save" }).click();
    await expect(card.getByRole("alert")).toBeVisible();
    await box.press("Escape");
    await expect(card.locator("strong")).toHaveText("oat milk");

    // Delete asks first, and "Keep" backs out.
    await act(card, "Delete");
    await expect(card.getByText("Delete from every device?")).toBeVisible();
    await card.getByRole("button", { name: "Keep" }).click();
    await expect(card.getByRole("button", { name: /^Actions for post/ })).toBeVisible();
  });

  test("a long post starts folded and opens on request", async ({ page }) => {
    await seed(page, { withPosts: true });
    await page.goto("/favicon.svg");
    await page.evaluate(
      ([feedId, sid]) =>
        new Promise<void>((resolve, reject) => {
          const open = indexedDB.open("nomnom");
          open.onerror = () => reject(open.error);
          open.onsuccess = () => {
            const tx = open.result.transaction("posts", "readwrite");
            const store = tx.objectStore("posts");
            const get = store.get([feedId, sid]);
            get.onsuccess = () => {
              store.put({ ...get.result, text: Array.from({ length: 60 }, (_, i) => `line ${i}`).join("\n\n") }, [feedId, sid]);
            };
            tx.oncomplete = () => {
              open.result.close();
              resolve();
            };
          };
        }),
      [FEED_ID, "slot-groceries"] as const,
    );
    await page.goto("/");

    const card = page.getByRole("article").filter({ hasText: "line 0" });
    const toggle = card.getByRole("button", { name: "Show more" });
    await expect(toggle).toHaveAttribute("aria-expanded", "false");
    const folded = (await card.boundingBox())!.height;
    await toggle.click();
    await expect(card.getByRole("button", { name: "Show less" })).toBeVisible();
    expect((await card.boundingBox())!.height).toBeGreaterThan(folded * 2);
  });

  test("resetting wipes the channel and the post cache, back to the join screen", async ({ page }) => {
    await seed(page, { withPosts: true });
    await page.goto("/");
    await expect(page.getByRole("article")).toHaveCount(3);

    await page.getByRole("button", { name: "Settings" }).click();
    const dialog = page.getByRole("dialog", { name: "Settings" });
    await dialog.getByRole("button", { name: "Reset this device" }).click();
    await dialog.getByRole("button", { name: "Wipe everything" }).click();
    await expect(joinHeading(page)).toBeVisible();
    await expect(page.getByRole("dialog")).toHaveCount(0);

    const left = await page.evaluate(
      () =>
        new Promise<number>((resolve, reject) => {
          const open = indexedDB.open("nomnom");
          open.onerror = () => reject(open.error);
          open.onsuccess = () => {
            const count = open.result.transaction("posts").objectStore("posts").count();
            count.onsuccess = () => resolve(count.result);
          };
        }),
    );
    expect(left).toBe(0);
    expect(await page.evaluate(() => localStorage.getItem("nomnom:channel"))).toBeNull();
  });

  test("the channel is still there after a reload", async ({ page }) => {
    await seed(page, { withPosts: true });
    await page.goto("/");
    await expect(page.getByRole("article")).toHaveCount(3);

    await page.reload();
    await expect(feed(page)).toBeVisible();
    await expect(page.getByRole("article")).toHaveCount(3);
  });
});
