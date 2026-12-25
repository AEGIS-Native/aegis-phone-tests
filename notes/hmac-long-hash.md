# HMAC over SHA-384 and SHA-512 was not looked at

Wrong answer let through: a build that pads an HMAC key to 64 bytes for every hash. SHA-384 and SHA-512 work on blocks of 128 bytes, so all their HMAC values would be wrong.

How this is known: keyed.test.mjs is nearest. Its RFC 4231 cases 1, 2 and 6 use SHA-256 only, and webcrypto.test.mjs uses HMAC with SHA-256 only. No file calls HMAC with SHA-384 or SHA-512.

Expected values: RFC 4231, sections 4.3 and 4.7.

Shown to fail: with `mac` replaced by a hand-made HMAC that uses a 64-byte block, both tests fail; with a 128-byte block for these two hashes, both pass.
