// ML-DSA and ML-KEM of this Node.js: sizes of FIPS 203 and 204, the way there and back, and what must be refused.
import assert from "node:assert/strict"; import test from "node:test"; import * as crypto from "node:crypto";
const { generateKeyPairSync, sign, verify } = crypto;
for (const [name, bytes] of [["ml-dsa-44", 2420], ["ml-dsa-65", 3309], ["ml-dsa-87", 4627]]) test(`${name}: a signature of ${bytes} bytes; a changed bit is refused`, () => {
  const { privateKey, publicKey } = generateKeyPairSync(name);
  for (let i = 0; i < 12; i++) { const text = Buffer.alloc(100, i), s = sign(null, text, privateKey); assert.equal(s.length, bytes); assert.ok(verify(null, text, publicKey, s)); s[(i * 197) % bytes] ^= 1; assert.ok(!verify(null, text, publicKey, s)); }
});
for (const [name, bytes] of [["ml-kem-512", 768], ["ml-kem-768", 1088], ["ml-kem-1024", 1568]]) test(`${name}: a ciphertext of ${bytes} bytes; both sides get the same secret; a changed one gives another secret, not an error`, () => {
  const { privateKey, publicKey } = generateKeyPairSync(name);
  for (let i = 0; i < 20; i++) { const { sharedKey, ciphertext } = crypto.encapsulate(publicKey); assert.deepEqual([sharedKey.length, ciphertext.length], [32, bytes]); assert.ok(crypto.decapsulate(privateKey, ciphertext).equals(sharedKey)); ciphertext[(i * 53) % bytes] ^= 1; const other = crypto.decapsulate(privateKey, ciphertext); assert.equal(other.length, 32); assert.ok(!other.equals(sharedKey)); }
});
