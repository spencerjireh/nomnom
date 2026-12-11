// The real thing, end to end: the built app against a relay running on this
// machine (`wrangler dev`, started by playwright.config.ts with a throwaway
// secret and an empty data directory). Two browser contexts stand in for two
// devices. Nothing here touches the production relay.

import { test, expect, type Browser, type Locator, type Page } from "@playwright/test";

const RELAY_SECRET = process.env.NOMNOM_E2E_RELAY_SECRET!;
const PASSWORD = process.env.NOMNOM_E2E_PASSWORD!;

test.describe.configure({ mode: "serial" });

const feed = (page: Page) => page.getByRole("main", { name: "Your channel" });
const upToDate = (page: Page) => page.getByRole("status").filter({ hasText: "Up to date" });
const posts = (page: Page) => page.getByRole("article").filter({ hasNot: page.getByText("Waiting to send") });

async function act(card: Locator, item: string): Promise<void> {
  await card.getByRole("button", { name: /^Actions for post/ }).click();
  await card.getByRole("menuitem", { name: item }).click();
}

/** A new device: its own storage, joined to the channel by password alone. */
async function join(browser: Browser, name: string): Promise<Page> {
  const context = await browser.newContext();
  const page = await context.newPage();
  await page.goto("/");
  await page.getByLabel("Channel password").fill(PASSWORD);
  await page.getByLabel("Name for this device").fill(name);
  await page.getByRole("button", { name: "Open", exact: true }).click();
  await expect(feed(page)).toBeVisible({ timeout: 30_000 });
  await expect(upToDate(page)).toHaveCount(1);
  return page;
}

let first: Page;
let second: Page;

test("create a channel, then join it from a second device with only the password", async ({ browser }) => {
  const context = await browser.newContext();
  first = await context.newPage();
  await first.goto("/");
  await first.getByLabel("Name for this device").fill("first device");
  await first.getByRole("button", { name: "Create one" }).click();
  const dialog = first.getByRole("dialog", { name: "Create a channel" });
  await dialog.getByLabel("Relay secret").fill(RELAY_SECRET);
  await dialog.getByLabel("New channel password").fill(PASSWORD);
  await dialog.getByLabel("Password again").fill(PASSWORD);
  await dialog.getByRole("button", { name: "Create channel" }).click();
  await expect(feed(first)).toBeVisible({ timeout: 30_000 });
  await expect(upToDate(first)).toHaveCount(1);
  await expect(first.getByText("Nothing here yet.")).toBeVisible();

  second = await join(browser, "second device");
  for (const page of [first, second]) {
    const devices = page.getByRole("complementary", { name: "Channel" }).getByRole("region", { name: "Devices" });
    await expect(devices).toContainText("first device");
    await expect(devices).toContainText("second device");
  }
});

test("a post, an edit, a pin and a delete each reach the other device live", async () => {
  await first.getByLabel("New post").fill("milk and **eggs**");
  await first.getByRole("button", { name: "Post", exact: true }).click();
  await expect(first.getByRole("article", { name: "Post not sent yet" })).toHaveCount(0);
  const mine = first.getByRole("article", { name: "Post by You" });
  await expect(mine.locator("strong")).toHaveText("eggs");

  const theirs = second.getByRole("article", { name: "Post by first device" });
  await expect(theirs.locator("strong")).toHaveText("eggs");

  await act(mine, "Edit");
  await mine.getByLabel("Edit post").fill("milk, eggs and bread");
  await mine.getByRole("button", { name: "Save" }).click();
  await expect(theirs).toContainText("milk, eggs and bread");
  await expect(theirs).toContainText("edited");

  await act(theirs, "Pin");
  await expect(first.getByRole("region", { name: "Pinned posts" })).toContainText("milk, eggs and bread");

  await act(mine, "Delete");
  await mine.getByRole("button", { name: "Delete", exact: true }).click();
  await expect(first.getByRole("article")).toHaveCount(0);
  await expect(second.getByRole("article")).toHaveCount(0);
});

test("a file posted on one device opens on the other", async () => {
  await second.locator('input[type="file"]').setInputFiles({
    name: "hello.txt",
    mimeType: "text/plain",
    buffer: Buffer.from("the contents of the file"),
  });
  await second.getByLabel("New post").fill("with a file");
  await second.getByRole("button", { name: "Post", exact: true }).click();

  const got = first.getByRole("article", { name: "Post by second device" });
  await expect(got).toContainText("with a file");
  await expect(got).toContainText("hello.txt");
  // Viewing it means: downloaded, decrypted and checked against the size and
  // hash the author signed.
  await got.getByRole("button", { name: "View" }).click();
  await expect(first.getByText("the contents of the file")).toBeVisible({ timeout: 15_000 });
});

test("a post written while the relay is unreachable waits, survives a reload, then sends", async () => {
  // Every request this device makes to the relay now fails.
  await second.route(/\/feeds\//, (route) => route.abort());

  await second.getByLabel("New post").fill("written with no relay");
  await second.getByRole("button", { name: "Post", exact: true }).click();
  const waiting = second.getByRole("article", { name: "Post not sent yet" });
  await expect(waiting).toContainText("Waiting to send");
  await second.reload();
  await expect(waiting).toContainText("written with no relay");
  await expect(first.getByText("written with no relay")).toHaveCount(0);

  // Back in touch: it goes out without being asked, exactly once.
  await second.unrouteAll({ behavior: "wait" });
  await second.reload();
  await expect(upToDate(second)).toHaveCount(1);
  await expect(waiting).toHaveCount(0);
  await expect(posts(second).filter({ hasText: "written with no relay" })).toHaveCount(1);
  await expect(first.getByRole("article").filter({ hasText: "written with no relay" })).toHaveCount(1);
});

test("a wrong password is refused with one clear message", async ({ browser }) => {
  const context = await browser.newContext();
  const page = await context.newPage();
  await page.goto("/");
  await page.getByLabel("Channel password").fill(PASSWORD + " but wrong");
  await page.getByRole("button", { name: "Open", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText("No channel for that password", { timeout: 30_000 });
  await expect(page.getByRole("heading", { name: "Open your channel" })).toBeVisible();
  await context.close();
});
