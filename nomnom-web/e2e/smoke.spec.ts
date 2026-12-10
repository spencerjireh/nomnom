import { test, expect, type Page } from "@playwright/test";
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

const SELF_SIG_PUB = "ab".repeat(32); // 64 hex = one Ed25519 pubkey
const PEER_SIG_PUB = "ef".repeat(32);
const SELF_MEMBER = "5e1f5e1f5e1f5e1f5e1f5e1f5e1f5e1f";
const PEER_MEMBER = "9eef9eef9eef9eef9eef9eef9eef9eef";

const IDENTITY = JSON.stringify({
  device_id: "00112233aabbccdd",
  name: "web-guest",
  sig_priv: "cd".repeat(32),
  sig_pub: SELF_SIG_PUB,
});
const RELAY = JSON.stringify({
  url: "https://relay.spencerjireh.com",
  secret: "not-a-real-secret",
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
  withRelay?: boolean;
  withPosts?: boolean;
}

/** Seed a device. `withChannel` adds the channel; `withRelay` adds a relay;
 * `withPosts` fills the post cache. */
async function seed(
  page: Page,
  { withChannel = true, withRelay = false, withPosts = false }: SeedOptions = {},
): Promise<void> {
  await page.route(/^(https|wss):\/\/relay\.spencerjireh\.com\//, (route) => route.abort());
  await page.addInitScript(
    ([identity, channel, relay, hasChannel, hasRelay]) => {
      localStorage.setItem("nomnom:schema", "2");
      localStorage.setItem("nomnom:identity", identity as string);
      if (hasChannel) localStorage.setItem("nomnom:channel", channel as string);
      if (hasRelay) localStorage.setItem("nomnom:relay", relay as string);
    },
    [IDENTITY, CHANNEL, RELAY, withChannel, withRelay] as const,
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
        const open = indexedDB.open("nomnom", 1);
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

test.describe("nomnom-web single-channel UI smoke (offline, secret-free)", () => {
  test("with no channel and no relay, the bootstrap pane asks only for the password", async ({ page }) => {
    await seed(page, { withChannel: false });
    await page.goto("/");

    await expect(page.getByRole("heading", { name: "open your channel" })).toBeVisible();
    // One masked password field + open button are the whole primary path.
    const password = page.getByLabel("channel password", { exact: true });
    await expect(password).toBeVisible();
    await expect(password).toHaveAttribute("type", "password");
    const open = page.getByRole("button", { name: "open", exact: true });
    await expect(open).toBeDisabled(); // empty
    await password.fill("seven77");
    await expect(open).toBeDisabled(); // under 8 characters
    await password.fill("eight888");
    await expect(open).toBeEnabled();
    // The relay address is tucked away, defaulting to the built-in relay.
    await page.getByText("advanced").click();
    await expect(page.getByLabel("relay")).toHaveAttribute(
      "placeholder",
      "https://relay.spencerjireh.com",
    );
    // Without a relay, creating a channel is gated.
    await expect(page.getByText(/creating a channel needs a relay/)).toBeVisible();
    // The rail shows there's no channel yet.
    await expect(page.getByText("no channel yet.")).toBeVisible();
  });

  test("with a relay configured, creating a channel needs the password twice", async ({ page }) => {
    await seed(page, { withChannel: false, withRelay: true });
    await page.goto("/");

    const create = page.getByRole("button", { name: /create a channel/ });
    await expect(create).toBeDisabled();
    await page.getByLabel("new channel password").fill("a long enough password");
    await expect(create).toBeDisabled(); // not confirmed yet
    await page.getByLabel("again, to confirm").fill("a long enough passwor");
    await expect(page.getByText("the two passwords do not match.")).toBeVisible();
    await expect(create).toBeDisabled();
    await page.getByLabel("again, to confirm").fill("a long enough password");
    await expect(create).toBeEnabled();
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

    await page.getByLabel("channel password", { exact: true }).fill("not the right one");
    await page.getByRole("button", { name: "open", exact: true }).click();

    await expect(page.getByRole("alert")).toContainText("no channel for that password");
    await expect(page.getByRole("heading", { name: "open your channel" })).toBeVisible();
    expect(await page.evaluate(() => localStorage.getItem("nomnom:channel"))).toBeNull();
    // The password itself is never written anywhere.
    const dump = await page.evaluate(() => JSON.stringify({ ...localStorage }));
    expect(dump).not.toContain("not the right one");
  });

  test("a seeded channel auto-opens into an empty feed", async ({ page }) => {
    await seed(page);
    await page.goto("/");

    // No selection step — the one channel shows immediately.
    await expect(page.getByRole("heading", { name: "your channel" })).toBeVisible();
    await expect(page.getByText("nothing here yet.")).toBeVisible();
    // Other-device count rendered.
    await expect(page.getByText("1 other device")).toBeVisible();

    // Devices footer collapses by default; expanding lists devices.
    await page.getByText(/devices \(2\)/).click();
    await expect(page.getByText("test-peer")).toBeVisible();
    // No secret to copy any more: adding a device is just the password.
    await expect(page.getByText(/enter your channel password/)).toBeVisible();
    await expect(page.getByRole("button", { name: /copy secret/ })).toHaveCount(0);
  });

  test("the composer rejects a file over the 100 MB cap", async ({ page }) => {
    await seed(page);
    await page.goto("/");

    await expect(page.getByRole("heading", { name: "your channel" })).toBeVisible();
    const sendBtn = page.getByRole("button", { name: "post", exact: true });
    await expect(sendBtn).toBeDisabled(); // nothing written or attached yet

    // A sparse file just over the cap. The composer reads only `file.size` on
    // the reject path (no bytes touched), so this costs no real I/O.
    const dir = mkdtempSync(join(tmpdir(), "nomnom-e2e-"));
    const tooBig = join(dir, "too-big.bin");
    writeFileSync(tooBig, "");
    truncateSync(tooBig, MAX_PAYLOAD_BYTES + 1);
    await page.locator('input[type="file"]').setInputFiles(tooBig);

    await expect(page.getByText(/too big/)).toBeVisible();
    await expect(sendBtn).toBeDisabled();

    // Text alone is enough to post; a small file stages with its size shown.
    await page.getByLabel("new post").fill("a note");
    await expect(sendBtn).toBeEnabled();
    await page.getByLabel("new post").fill("   ");
    await expect(sendBtn).toBeDisabled();
    const small = join(dir, "small.txt");
    writeFileSync(small, "hello");
    await page.locator('input[type="file"]').setInputFiles(small);
    await expect(page.getByRole("list", { name: "files to attach" })).toContainText("small.txt");
    await expect(sendBtn).toBeEnabled();
    await page.getByRole("button", { name: "remove small.txt" }).click();
    await expect(sendBtn).toBeDisabled();
  });

  test("a post that cannot reach the relay keeps the draft and says so", async ({ page }) => {
    await seed(page);
    await page.goto("/");

    await page.getByLabel("new post").fill("will not make it");
    await page.getByRole("button", { name: "post", exact: true }).click();

    await expect(page.getByText("not posted")).toBeVisible();
    await expect(page.getByLabel("new post")).toHaveValue("will not make it");
    await page
      .getByRole("article", { name: "post being published" })
      .getByRole("button", { name: "dismiss" })
      .click();
    await expect(page.getByText("not posted")).toHaveCount(0);
  });

  test("cached posts show offline: pinned first, markdown rendered, grouped by day", async ({ page }) => {
    await seed(page, { withPosts: true });
    await page.goto("/");

    // Pinned section holds the old pinned post, written by this device.
    const pinned = page.getByRole("region", { name: "pinned posts" });
    await expect(pinned.getByRole("article", { name: "post by you" })).toContainText("guest wifi password");
    // Today's post renders its markdown, and is not in the pinned section.
    const today = page.getByRole("region", { name: "posts from today" });
    await expect(today.locator("strong")).toHaveText("oat milk");
    await expect(today.getByText("test-peer")).toBeVisible();
    await expect(pinned.getByText("oat milk")).toHaveCount(0);
    // The edited post says so and lists its file with a size.
    const invoice = page.getByRole("article").filter({ hasText: "march invoice" });
    await expect(invoice.getByText("edited")).toBeVisible();
    await expect(invoice.getByText("invoice-march.pdf")).toBeVisible();
    await expect(invoice.getByRole("button", { name: "download" })).toBeVisible();
    await expect(page.getByRole("article")).toHaveCount(3);
  });

  test("search and tags narrow the cached feed", async ({ page }) => {
    await seed(page, { withPosts: true });
    await page.goto("/");
    await expect(page.getByRole("article")).toHaveCount(3);

    // Search covers text and attachment names; every word must match.
    const search = page.getByLabel("search posts");
    await search.fill("INVOICE pdf");
    await expect(page.getByRole("article")).toHaveCount(1);
    await expect(page.getByText("1 of 3 posts")).toBeVisible();
    await search.fill("nothing like this");
    await expect(page.getByText("no posts match.")).toBeVisible();
    await page.getByRole("button", { name: "clear" }).click();
    await expect(page.getByRole("article")).toHaveCount(3);

    // A tag in the filter bar toggles; a tag on a post selects it too.
    const tags = page.getByLabel("tags");
    await tags.getByRole("button", { name: /#home/ }).click();
    await expect(page.getByRole("article")).toHaveCount(1);
    await expect(page.getByRole("article")).toContainText("guest wifi");
    await tags.getByRole("button", { name: /#home/ }).click();
    await expect(page.getByRole("article")).toHaveCount(3);
    await page.getByRole("article").filter({ hasText: "oat milk" }).getByRole("button", { name: "#errands" }).click();
    await expect(page.getByRole("article")).toHaveCount(1);
  });

  test("editing offline fails with a message and leaves the post as it was", async ({ page }) => {
    await seed(page, { withPosts: true });
    await page.goto("/");

    const card = page.getByRole("article").filter({ hasText: "oat milk" });
    await card.getByRole("button", { name: "edit" }).click();
    const box = card.getByLabel("edit post");
    await expect(box).toHaveValue("buy **oat milk** and eggs #errands");
    await expect(card.getByRole("button", { name: "save" })).toBeDisabled(); // unchanged
    await box.fill("buy oat milk only");
    await card.getByRole("button", { name: "save" }).click();
    await expect(card.getByRole("alert")).toBeVisible();
    await box.press("Escape");
    await expect(card.locator("strong")).toHaveText("oat milk");

    // Delete asks first, and "keep" backs out.
    await card.getByRole("button", { name: "delete" }).click();
    await expect(card.getByText("delete from every device?")).toBeVisible();
    await card.getByRole("button", { name: "keep" }).click();
    await expect(card.getByRole("button", { name: "edit" })).toBeVisible();
  });

  test("factory reset also empties the post cache", async ({ page }) => {
    await seed(page, { withPosts: true });
    await page.goto("/");
    await expect(page.getByRole("article")).toHaveCount(3);

    await page.getByRole("button", { name: "settings" }).click();
    await page.getByRole("button", { name: "reset this device" }).click();
    await page.getByRole("button", { name: "wipe everything" }).click();
    await expect(page.getByRole("heading", { name: "open your channel" })).toBeVisible();

    const left = await page.evaluate(
      () =>
        new Promise<number>((resolve, reject) => {
          const open = indexedDB.open("nomnom", 1);
          open.onerror = () => reject(open.error);
          open.onsuccess = () => {
            const count = open.result.transaction("posts").objectStore("posts").count();
            count.onsuccess = () => resolve(count.result);
          };
        }),
    );
    expect(left).toBe(0);
  });

  test("the rail collapses, persists across reload, and expands again", async ({ page }) => {
    await seed(page);
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "your channel" })).toBeVisible();

    const rail = page.getByRole("complementary", { name: "channel" });
    await expect(rail).toBeVisible();

    await page.getByRole("button", { name: "hide sidebar" }).click();
    await expect(rail).toBeHidden();
    await expect(page.getByRole("button", { name: "show sidebar" })).toBeVisible();

    // The preference survives a reload.
    await page.reload();
    await expect(page.getByRole("heading", { name: "your channel" })).toBeVisible();
    await expect(rail).toBeHidden();

    await page.getByRole("button", { name: "show sidebar" }).click();
    await expect(rail).toBeVisible();
  });

  test("factory reset wipes the seeded channel back to the bootstrap pane", async ({ page }) => {
    await seed(page);
    await page.goto("/");

    await page.getByRole("button", { name: "settings" }).click();
    await page.getByRole("button", { name: "reset this device" }).click();
    await page.getByRole("button", { name: "wipe everything" }).click();

    await expect(page.getByRole("heading", { name: "open your channel" })).toBeVisible();
    await expect(page.getByText("no channel yet.")).toBeVisible();
  });

  test("the channel restores the feed view after a reload", async ({ page }) => {
    await seed(page);
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "your channel" })).toBeVisible();

    await page.reload();
    await expect(page.getByRole("heading", { name: "your channel" })).toBeVisible();
  });
});
