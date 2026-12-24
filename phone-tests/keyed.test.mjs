// Keyed functions against RFC 4231 (HMAC), RFC 5869 (HKDF), RFC 7914 (scrypt, PBKDF2).
import assert from "node:assert/strict"; import test from "node:test"; import { createHmac, hkdfSync, pbkdf2Sync, scryptSync, timingSafeEqual } from "node:crypto";
const x = (s) => Buffer.from(s, "hex");
test("HMAC, RFC 4231 cases 1, 2 and 6", () => {
  const mac = (k, t, n = "sha256") => createHmac(n, k).update(t).digest("hex");
  assert.equal(mac(Buffer.alloc(20, 0x0b), "Hi There"), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
  assert.equal(mac("Jefe", "what do ya want for nothing?"), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
  assert.equal(mac(Buffer.alloc(131, 0xaa), "Test Using Larger Than Block-Size Key - Hash Key First"), "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
});
test("HKDF, RFC 5869 case 1", () => assert.equal(Buffer.from(hkdfSync("sha256", Buffer.alloc(22, 0x0b), x("000102030405060708090a0b0c"), x("f0f1f2f3f4f5f6f7f8f9"), 42)).toString("hex"), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"));
test("PBKDF2 and scrypt, RFC 7914", () => {
  assert.equal(pbkdf2Sync("passwd", "salt", 1, 64, "sha256").toString("hex"), "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783");
  assert.equal(scryptSync("", "", 64, { N: 16, r: 1, p: 1 }).toString("hex"), "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906");
});
test("two equal secrets are equal, one bit apart they are not", () => { const a = Buffer.alloc(32, 7), b = Buffer.from(a); assert.ok(timingSafeEqual(a, b)); b[31] ^= 1; assert.ok(!timingSafeEqual(a, b)); });
