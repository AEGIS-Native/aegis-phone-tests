// Ed25519 against RFC 8032 section 7.1, tests 1 to 3, and signatures that must be refused.
import assert from "node:assert/strict"; import test from "node:test"; import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
const secret = (seed) => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(seed, "hex")]), format: "der", type: "pkcs8" });
for (const [seed, pub, text, want] of [
  ["9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "", "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"],
  ["4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72", "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"],
  ["c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7", "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82", "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"],
]) test(`RFC 8032, a text of ${text.length / 2} bytes`, () => {
  const key = secret(seed), open = createPublicKey(key), body = Buffer.from(text, "hex");
  assert.equal(open.export({ format: "der", type: "spki" }).subarray(-32).toString("hex"), pub);
  assert.equal(sign(null, body, key).toString("hex"), want); assert.ok(verify(null, body, open, Buffer.from(want, "hex")));
});
test("200 new texts: right ones pass, one changed bit of text or signature does not", () => {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  for (let n = 1; n <= 200; n++) { const text = Buffer.alloc(n, n), s = sign(null, text, privateKey); assert.ok(verify(null, text, publicKey, s)); text[n >> 1] ^= 1; assert.ok(!verify(null, text, publicKey, s)); text[n >> 1] ^= 1; s[n % 64] ^= 1; assert.ok(!verify(null, text, publicKey, s)); }
});
