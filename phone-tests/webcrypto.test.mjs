// The web's own names for the same work: crypto.subtle beside node:crypto.
import assert from "node:assert/strict"; import test from "node:test"; import { createHash, createHmac } from "node:crypto";
const { subtle } = globalThis.crypto, text = new TextEncoder().encode("one text for both");
test("digest and HMAC agree with node:crypto", async () => {
  for (const [web, node] of [["SHA-1", "sha1"], ["SHA-256", "sha256"], ["SHA-384", "sha384"], ["SHA-512", "sha512"]]) assert.equal(Buffer.from(await subtle.digest(web, text)).toString("hex"), createHash(node).update(text).digest("hex"), web);
  const raw = Buffer.alloc(32, 5), key = await subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]); assert.equal(Buffer.from(await subtle.sign("HMAC", key, text)).toString("hex"), createHmac("sha256", raw).update(text).digest("hex"));
});
test("AES-GCM and Ed25519: there and back; a changed bit is refused", async () => {
  const key = await subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]), iv = new Uint8Array(12), sealed = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv }, key, text));
  assert.deepEqual(new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv }, key, sealed)), text); sealed[0] ^= 1; await assert.rejects(subtle.decrypt({ name: "AES-GCM", iv }, key, sealed));
  const pair = await subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]), s = new Uint8Array(await subtle.sign("Ed25519", pair.privateKey, text)); assert.equal(await subtle.verify("Ed25519", pair.publicKey, s, text), true); s[3] ^= 1; assert.equal(await subtle.verify("Ed25519", pair.publicKey, s, text), false);
});
test("random bytes: no two of 2,000 ids are equal, and each value of a byte appears", () => {
  assert.equal(new Set(Array.from({ length: 2000 }, () => crypto.randomUUID())).size, 2000); const b = crypto.getRandomValues(new Uint8Array(65536)); assert.equal(new Set(b).size, 256);
});
