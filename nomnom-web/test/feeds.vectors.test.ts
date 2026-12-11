// Cross-language feed crypto interop tests. Every vector in feeds-vectors.json is
// produced by nomnom.py (tools/gen_feeds_fixtures.py via `npm run gen:fixtures`);
// these assert the TS port reproduces the exact bytes, decrypts a Python-sealed
// post, and re-seals to identical bytes. If nomnom.py's feed crypto changes,
// regenerate the fixture and these tests re-validate the port.

import { describe, it, expect } from "vitest";
import v from "./fixtures/feeds-vectors.json";

import {
  hexToBytes,
  bytesToHexDigest,
  hkdf,
  ed25519PubFromSeed,
  ed25519Sign,
  ed25519Verify,
  canonicalRelayHost,
  deriveChannelKeys,
  deriveChannelKeysSync,
  normalizePassword,
  feedSubkeys,
  feedSeal,
  feedOpen,
  feedPackHeader,
  feedUnpackHeader,
  blobSeal,
  blobOpen,
  postTags,
  streamXorInPlace,
  hmacSha256,
  FEED_MAGIC,
  feedHeaders,
  bodyHashHex,
  requestMac,
} from "../src/crypto";

const hex = (b: Uint8Array) => bytesToHexDigest(b);
const enc = new TextEncoder();

describe("HKDF (RFC 5869)", () => {
  for (const [i, h] of v.hkdf.entries()) {
    it(`vector ${i}: reproduces ${h.length}-byte output`, () => {
      const out = hkdf(hexToBytes(h.saltHex), hexToBytes(h.ikmHex), enc.encode(h.infoUtf8), h.length);
      expect(hex(out)).toBe(h.outHex);
    });
  }
});

describe("Ed25519", () => {
  for (const [i, e] of v.ed25519.entries()) {
    it(`vector ${i}: pub + signature match the CLI`, () => {
      const seed = hexToBytes(e.seedHex);
      expect(hex(ed25519PubFromSeed(seed))).toBe(e.pubHex);
      expect(hex(ed25519Sign(hexToBytes(e.msgHex), seed))).toBe(e.sigHex);
      expect(ed25519Verify(hexToBytes(e.msgHex), hexToBytes(e.sigHex), hexToBytes(e.pubHex))).toBe(true);
    });
  }
  it("rejects a tampered signature", () => {
    const e = v.ed25519[1];
    const sig = hexToBytes(e.sigHex);
    sig[0] ^= 0xff;
    expect(ed25519Verify(hexToBytes(e.msgHex), sig, hexToBytes(e.pubHex))).toBe(false);
  });
});

describe("Ed25519 adversarial verify (cross-impl agreement)", () => {
  // Each vector records the CLI's verdict for a crafted input (valid, corrupt R,
  // corrupt S, wrong msg/pub, non-canonical S >= L, zero sig). @noble/curves must
  // return the SAME verdict, or the two implementations have diverged on
  // malleability/canonicality — exactly what the hand-rolled CLI impl risks.
  for (const [i, x] of v.verify.entries()) {
    it(`vector ${i} (${x.label}): TS verify agrees with the CLI (${x.valid})`, () => {
      expect(
        ed25519Verify(hexToBytes(x.msgHex), hexToBytes(x.sigHex), hexToBytes(x.pubHex)),
      ).toBe(x.valid);
    });
  }
});

describe("channel password -> keys", () => {
  // Real scrypt parameters in pure JS: about a second per vector.
  for (const [i, c] of v.channel.entries()) {
    it(`vector ${i} (${c.relayHost}): matches the CLI`, { timeout: 60_000 }, () => {
      expect(canonicalRelayHost(c.relayUrl)).toBe(c.relayHost);
      const k = deriveChannelKeysSync(c.password, c.relayUrl);
      expect(k.feedId).toBe(c.feedId);
      expect(hex(k.authKey)).toBe(c.authKeyHex);
      expect(hex(k.feedKey)).toBe(c.feedKeyHex);
    });
  }

  it("the async (worker) path agrees with the sync one", { timeout: 60_000 }, async () => {
    const c = v.channel[0];
    const seen: number[] = [];
    const k = await deriveChannelKeys(c.password, c.relayUrl, (f) => seen.push(f));
    expect(k.feedId).toBe(c.feedId);
    expect(hex(k.authKey)).toBe(c.authKeyHex);
    expect(hex(k.feedKey)).toBe(c.feedKeyHex);
    expect(seen.at(-1)).toBe(1);
  });

  it("the three outputs are distinct, and the feed id is 22 url-safe chars", () => {
    for (const c of v.channel) {
      expect(c.feedId).toMatch(/^[A-Za-z0-9_-]{22}$/);
      expect(c.authKeyHex).not.toBe(c.feedKeyHex);
    }
  });

  it("counts password length in code points after NFKC, and never trims", () => {
    expect(() => normalizePassword("seven77")).toThrow("at least 8");
    expect(normalizePassword("\u{1f511}".repeat(8))).toHaveLength(16);
    expect(normalizePassword(" padded ")).toBe(" padded ");
    expect(normalizePassword("ｆｕｌｌｗｉｄｔｈ")).toBe("fullwidth");
  });

  it("rejects a relay address that is not http(s)", () => {
    expect(() => canonicalRelayHost("ftp://relay.example.com")).toThrow("http(s)");
    expect(() => canonicalRelayHost("not a url")).toThrow("invalid relay address");
  });
});

describe("feed key derivation", () => {
  it("derives enc/mac subkeys", () => {
    const { encKey, macKey } = feedSubkeys(hexToBytes(v.feedKeyHex));
    expect(hex(encKey)).toBe(v.subkeys.encKeyHex);
    expect(hex(macKey)).toBe(v.subkeys.macKeyHex);
  });
});

describe("feed post (seal/open)", () => {
  const feedKey = hexToBytes(v.feedKeyHex);

  for (const s of v.posts) {
    it(`${s.name}: opens the Python post`, async () => {
      const post = await feedOpen({
        feedKey,
        feedId: v.feedId,
        blob: hexToBytes(s.blobHex),
        expectPostId: s.post.sid,
        expectRev: s.post.rev,
      });
      expect(post).toEqual(s.post);
      expect(post.smid).toBe(v.senderMemberId);
      expect(post.sik).toBe(v.senderSigPubHex);
    });

    it(`${s.name}: reseals to identical bytes`, async () => {
      const out = await feedSeal({
        feedKey,
        feedId: v.feedId,
        postId: s.post.sid,
        senderMemberId: v.senderMemberId,
        senderSigPrivHex: v.senderSigPrivHex,
        senderSigPubHex: v.senderSigPubHex,
        text: s.post.text,
        attachments: s.post.att,
        rev: s.post.rev,
        postedAt: s.post.pa,
        editedAt: s.post.ea,
        nonce: hexToBytes(v.nonceHex),
      });
      expect(hex(out)).toBe(s.blobHex);
    });
  }

  const first = v.posts[0];

  it("rejects a tampered post, and leaves the caller's bytes alone", async () => {
    const blob = hexToBytes(first.blobHex);
    const before = hex(blob);
    await feedOpen({ feedKey, feedId: v.feedId, blob });
    expect(hex(blob)).toBe(before);
    blob[blob.length - 1] ^= 0xff;
    await expect(feedOpen({ feedKey, feedId: v.feedId, blob })).rejects.toThrow(
      "feed post authentication failed",
    );
  });

  it("rejects a post that is not the slot or revision asked for", async () => {
    const blob = hexToBytes(first.blobHex);
    await expect(
      feedOpen({ feedKey, feedId: v.feedId, blob, expectPostId: "another-slot" }),
    ).rejects.toThrow("id mismatch");
    await expect(
      feedOpen({ feedKey, feedId: v.feedId, blob, expectRev: 2 }),
    ).rejects.toThrow("not the revision asked for");
    await expect(feedOpen({ feedKey, feedId: "some-other-feed", blob })).rejects.toThrow(
      "different feed",
    );
  });

  // Re-encrypt a post after editing its header, with a valid outer MAC, the
  // way someone holding the password (but not the sender's signing key) could.
  async function forge(blobHex: string, edit: (h: Record<string, unknown>) => void): Promise<Uint8Array> {
    const blob = hexToBytes(blobHex);
    const { encKey, macKey } = feedSubkeys(feedKey);
    const nonce = blob.slice(5, 17);
    const plain = blob.slice(49);
    await streamXorInPlace(encKey, nonce, plain);
    const { header, body } = feedUnpackHeader(plain);
    edit(header);
    const packed = feedPackHeader(header);
    const ct = new Uint8Array(packed.length + body.length);
    ct.set(packed);
    ct.set(body, packed.length);
    await streamXorInPlace(encKey, nonce, ct);
    const mac = hmacSha256(macKey, new Uint8Array([...FEED_MAGIC, ...nonce, ...ct]));
    return new Uint8Array([...FEED_MAGIC, ...nonce, ...mac, ...ct]);
  }

  it("the signature covers the slot, revision, times and every attachment field", async () => {
    const withFiles = v.posts.find((p) => p.post.att.length > 1)!;
    const edits: Array<[string, (h: Record<string, unknown>) => void]> = [
      ["sid", (h) => (h.sid = "moved")],
      ["rev", (h) => (h.rev = 9)],
      ["pa", (h) => (h.pa = (h.pa as number) + 1)],
      ["ea", (h) => (h.ea = 12345)],
      ["smid", (h) => (h.smid = "f".repeat(32))],
      ["att dropped", (h) => (h.att as unknown[]).pop()],
      ["att reordered", (h) => (h.att as unknown[]).reverse()],
      ["att renamed", (h) => ((h.att as Array<Record<string, unknown>>)[0].fn = "evil.sh")],
      ["att hash", (h) => ((h.att as Array<Record<string, unknown>>)[0].ch = "0".repeat(64))],
      ["att size", (h) => ((h.att as Array<Record<string, unknown>>)[0].fs = 1)],
      ["att mime", (h) => ((h.att as Array<Record<string, unknown>>)[0].mime = "text/html")],
      ["att id", (h) => ((h.att as Array<Record<string, unknown>>)[0].bid = "other")],
    ];
    for (const [what, edit] of edits) {
      const forged = await forge(withFiles.blobHex, edit);
      await expect(feedOpen({ feedKey, feedId: v.feedId, blob: forged }), what).rejects.toThrow(
        "feed sender signature failed",
      );
    }
  });

  it("refuses unsafe attachment names and malformed headers", async () => {
    const withFiles = v.posts.find((p) => p.post.att.length > 1)!;
    const att0 = (h: Record<string, unknown>) => (h.att as Array<Record<string, unknown>>)[0];
    for (const fn of ["../x", "a/b", "a\\b", "..", "", "x\0y", "n".repeat(256)]) {
      const forged = await forge(withFiles.blobHex, (h) => (att0(h).fn = fn));
      await expect(feedOpen({ feedKey, feedId: v.feedId, blob: forged }), fn).rejects.toThrow(
        "unsafe filename",
      );
    }
    const cases: Array<[string, (h: Record<string, unknown>) => void]> = [
      ["unsupported feed post version", (h) => (h.v = 1)],
      ["wrong field types", (h) => (h.rev = 0)],
      ["wrong field types", (h) => (h.pa = 1.5)],
      ["wrong field types", (h) => delete h.att],
      ["bad id", (h) => (att0(h).bid = "has space")],
      ["repeats an attachment id", (h) => (att0(h).bid = "b-2")],
      ["bad size", (h) => (att0(h).fs = -1)],
      ["bad content hash", (h) => (att0(h).ch = "ABC")],
      ["too many attachments", (h) => (h.att = Array.from({ length: 33 }, (_, i) => ({ ...att0(h), bid: `b${i}` })))],
    ];
    for (const [message, edit] of cases) {
      const forged = await forge(withFiles.blobHex, edit);
      await expect(feedOpen({ feedKey, feedId: v.feedId, blob: forged }), message).rejects.toThrow(message);
    }
  });

  it("refuses to seal with a mismatched key pair, a bad post id or duplicate attachments", async () => {
    const base = {
      feedKey,
      feedId: v.feedId,
      postId: "s1",
      senderMemberId: v.senderMemberId,
      senderSigPrivHex: v.senderSigPrivHex,
      senderSigPubHex: v.senderSigPubHex,
      text: "x",
    };
    await expect(feedSeal({ ...base, senderSigPubHex: "11".repeat(32) })).rejects.toThrow("does not match");
    await expect(feedSeal({ ...base, postId: "no/slash" })).rejects.toThrow("bad post id");
    const a = v.blobs[0].attachment;
    await expect(feedSeal({ ...base, attachments: [a, a] })).rejects.toThrow("repeats an attachment id");
  });
});

describe("attachment blob (seal/open)", () => {
  const feedKey = hexToBytes(v.feedKeyHex);

  for (const b of v.blobs) {
    it(`${b.attachment.fn}: opens the Python blob and reseals to identical bytes`, async () => {
      const data = await blobOpen({ feedKey, blob: hexToBytes(b.blobHex), attachment: b.attachment });
      expect(hex(data)).toBe(b.dataHex);
      const sealed = await blobSeal({ feedKey, data: hexToBytes(b.dataHex), nonce: hexToBytes(v.nonceHex) });
      expect(hex(sealed.blob)).toBe(b.blobHex);
      expect({ fs: sealed.fs, ch: sealed.ch }).toEqual({ fs: b.attachment.fs, ch: b.attachment.ch });
    });
  }

  it("rejects a blob that is not the file the post promised", async () => {
    const [, short, blocks] = v.blobs;
    await expect(
      blobOpen({ feedKey, blob: hexToBytes(short.blobHex), attachment: blocks.attachment }),
    ).rejects.toThrow("size mismatch");
    await expect(
      blobOpen({
        feedKey,
        blob: hexToBytes(short.blobHex),
        attachment: { ...short.attachment, ch: "0".repeat(64) },
      }),
    ).rejects.toThrow("content hash mismatch");
    const tampered = hexToBytes(short.blobHex);
    tampered[tampered.length - 1] ^= 1;
    await expect(
      blobOpen({ feedKey, blob: tampered, attachment: short.attachment }),
    ).rejects.toThrow("feed attachment authentication failed");
  });

  it("a post is not a blob and a blob is not a post", async () => {
    await expect(
      blobOpen({ feedKey, blob: hexToBytes(v.posts[0].blobHex), attachment: v.blobs[0].attachment }),
    ).rejects.toThrow("bad magic");
    await expect(
      feedOpen({ feedKey, feedId: v.feedId, blob: hexToBytes(v.blobs[1].blobHex) }),
    ).rejects.toThrow("bad magic");
  });
});

describe("tags", () => {
  for (const t of v.tags) {
    it(`matches the CLI on ${JSON.stringify(t.text.slice(0, 40))}`, () => {
      expect(postTags(t.text)).toEqual(t.tags);
    });
  }
});

describe("request signing", () => {
  for (const r of v.requests) {
    it(`matches the CLI on ${r.method} ${r.path.replace(v.feedId, ":id")}${r.bodyHex === null ? "" : " with a body"}`, async () => {
      const hash = r.bodyHex === null ? "" : await bodyHashHex(hexToBytes(r.bodyHex));
      expect(requestMac(hexToBytes(v.authKeyHex), r.method, r.path, r.ts, hash)).toBe(r.mac);
    });
  }
  it("covers the body: the headers carry its hash and the MAC changes with it", async () => {
    const key = hexToBytes(v.authKeyHex);
    const a = await feedHeaders(key, "PUT", "/feeds/x/posts/p", "one");
    const b = await feedHeaders(key, "PUT", "/feeds/x/posts/p", "two");
    expect(a["X-Nomnom-Sha256"]).toMatch(/^[0-9a-f]{64}$/);
    expect(a["X-Nomnom-Sha256"]).not.toBe(b["X-Nomnom-Sha256"]);
    expect((await feedHeaders(key, "GET", "/feeds/x/meta"))["X-Nomnom-Sha256"]).toBeUndefined();
  });
});
