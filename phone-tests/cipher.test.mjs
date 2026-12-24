// AES-GCM and ChaCha20-Poly1305: a published case, the way back, and one changed bit that must be refused.
import assert from "node:assert/strict"; import test from "node:test"; import { createCipheriv, createDecipheriv, createHash } from "node:crypto";
const seal = (name, key, iv, text, more) => { const c = createCipheriv(name, key, iv, { authTagLength: 16 }); if (more) c.setAAD(more); return [Buffer.concat([c.update(text), c.final()]), c.getAuthTag()]; };
const open = (name, key, iv, text, tag, more) => { const d = createDecipheriv(name, key, iv, { authTagLength: 16 }); if (more) d.setAAD(more); d.setAuthTag(tag); return Buffer.concat([d.update(text), d.final()]); };
test("AES-128-GCM and AES-256-GCM with an empty key and a block of zeros (the examples of the GCM paper)", () => {
  const [c, t] = seal("aes-128-gcm", Buffer.alloc(16), Buffer.alloc(12), Buffer.alloc(16)); assert.deepEqual([c.toString("hex"), t.toString("hex")], ["0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bddf"]);
  const [d, u] = seal("aes-256-gcm", Buffer.alloc(32), Buffer.alloc(12), Buffer.alloc(16)); assert.deepEqual([d.toString("hex"), u.toString("hex")], ["cea7403d4d606b6e074ec5d3baf39d18", "d0d1c8a799996bf0265b98b5d48ab919"]);
});
for (const name of ["aes-256-gcm", "chacha20-poly1305"]) test(`${name}: every length up to 300 comes back, and a changed bit is refused`, () => {
  const key = createHash("sha256").update(name).digest(), more = Buffer.from("beside");
  for (let n = 0; n <= 300; n++) {
    const text = Buffer.alloc(n, n & 255), iv = Buffer.alloc(12, n & 255), [c, tag] = seal(name, key, iv, text, more);
    assert.ok(open(name, key, iv, c, tag, more).equals(text), String(n));
    const bad = Buffer.from(tag); bad[n % 16] ^= 1 << n % 8; assert.throws(() => open(name, key, iv, c, bad, more));
    if (n) { const wrong = Buffer.from(c); wrong[n - 1] ^= 1; assert.throws(() => open(name, key, iv, wrong, tag, more)); }
  }
});
