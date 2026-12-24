// Key exchange: X25519 against RFC 7748 section 6.1, P-256 and ECDSA the way there and back.
import assert from "node:assert/strict"; import test from "node:test"; import { createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync, sign, verify } from "node:crypto";
const priv = (h) => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b656e04220420", "hex"), Buffer.from(h, "hex")]), format: "der", type: "pkcs8" });
test("X25519, RFC 7748", () => {
  const a = priv("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"), b = priv("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"), want = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742";
  assert.equal(diffieHellman({ privateKey: a, publicKey: createPublicKey(b) }).toString("hex"), want); assert.equal(diffieHellman({ privateKey: b, publicKey: createPublicKey(a) }).toString("hex"), want);
});
for (const [kind, options] of [["x25519", {}], ["ec", { namedCurve: "P-256" }], ["ec", { namedCurve: "P-384" }]]) test(`${kind} ${options.namedCurve ?? ""}: both sides get the same secret, 25 times`, () => {
  for (let i = 0; i < 25; i++) { const a = generateKeyPairSync(kind, options), b = generateKeyPairSync(kind, options); assert.ok(diffieHellman({ privateKey: a.privateKey, publicKey: b.publicKey }).equals(diffieHellman({ privateKey: b.privateKey, publicKey: a.publicKey }))); }
});
test("ECDSA P-256: right passes, a changed text does not, 40 times", () => {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  for (let i = 0; i < 40; i++) { const text = Buffer.alloc(50, i), s = sign("sha256", text, privateKey); assert.ok(verify("sha256", text, publicKey, s)); text[i] ^= 1; assert.ok(!verify("sha256", text, publicKey, s)); }
});
