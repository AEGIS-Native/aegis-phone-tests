// HMAC over SHA-384 and SHA-512 (block of 128 bytes, not 64) against RFC 4231.
import assert from "node:assert/strict"; import test from "node:test"; import { createHmac } from "node:crypto";
const mac = (hash, key, text) => createHmac(hash, key).update(text).digest("hex");
const long = Buffer.alloc(131, 0xaa), larger = "Test Using Larger Than Block-Size Key - Hash Key First";

test("HMAC-SHA-384, RFC 4231 cases 2 and 6", () => {
  assert.equal(mac("sha384", "Jefe", "what do ya want for nothing?"), // RFC 4231 section 4.3
    "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649");
  assert.equal(mac("sha384", long, larger), // RFC 4231 section 4.7
    "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952");
});

test("HMAC-SHA-512, RFC 4231 cases 2 and 6", () => {
  assert.equal(mac("sha512", "Jefe", "what do ya want for nothing?"), // RFC 4231 section 4.3
    "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737");
  assert.equal(mac("sha512", long, larger), // RFC 4231 section 4.7
    "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598");
});
