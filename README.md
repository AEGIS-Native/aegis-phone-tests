# Tests for a phone

These files ask one question: does the Node.js that we build for Android compute rightly on a real phone?

AEGIS Node can run them on the phone of somebody who agreed to it. They run in a closed box on the phone: no network, no files of the phone, no other app. The answers are a hint for us and nothing else.

What they check: hashes, signatures and key exchange against published examples (FIPS, RFC), the new signatures and keys ML-DSA and ML-KEM, compression, large numbers, text, patterns, files, streams and the language itself. Every file stands alone and needs nothing but Node.js:

    node --test

Every file here was written for this purpose. There is nothing secret in it.

Made by AEGIS Labs.
