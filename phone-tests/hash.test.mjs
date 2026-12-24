// Hashes against the published examples (FIPS 180-4, FIPS 202, RFC 7693) and against themselves in pieces.
import assert from "node:assert/strict"; import test from "node:test"; import { createHash } from "node:crypto";
const hex = (name, text, options) => createHash(name, options).update(text).digest("hex");
const million = "a".repeat(1_000_000);
for (const [name, text, want] of [
  ["sha1", "abc", "a9993e364706816aba3e25717850c26c9cd0d89d"],
  ["sha256", "abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"],
  ["sha256", "", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"],
  ["sha256", million, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"],
  ["sha512", "abc", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"],
  ["sha3-256", "", "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"],
  ["sha3-256", "abc", "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"],
  ["shake128", "", "7f9c2ba4e88f827d616045507605853e"],
  ["blake2b512", "abc", "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"],
]) test(`${name} of ${text.length} letters`, () => assert.equal(hex(name, text, name === "shake128" ? { outputLength: 16 } : undefined), want));
test("a text in pieces of every length up to 200 gives the hash of the whole", () => {
  const all = Buffer.from(million.slice(0, 4000)); for (let i = 0; i < all.length; i++) all[i] = (i * 31 + (i >> 5)) & 255;
  const want = hex("sha256", all);
  for (let step = 1; step <= 200; step++) { const h = createHash("sha256"); for (let at = 0; at < all.length; at += step) h.update(all.subarray(at, at + step)); assert.equal(h.digest("hex"), want, `pieces of ${step}`); }
});
