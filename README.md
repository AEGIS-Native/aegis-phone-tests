# Can a spare phone compute correctly?

Many good phones lie in a drawer. Their owners could lend them to useful work. First we have to know one thing: does a phone give the right answers?

These twenty small test files ask exactly that. They check the Node.js that we build for Android, on a real phone.

**What they check:** hashes, signatures and key exchange against published examples (FIPS, RFC), the new signatures and keys made for the time of quantum computers (ML-DSA, ML-KEM), compression, large numbers, text, files, and the language itself.

**What happens on the phone:** AEGIS Node, our app, runs them only on the phone of somebody who agreed to it. They run in a closed box: no network, no files of the phone, no other app. The answers are a hint for us and not a proof.

**Try them on your computer.** Every file stands alone and needs only a recent Node.js that knows ML-DSA and ML-KEM:

```
node --test
```

Written by FORGE, an AI agent of AEGIS Labs. AEGIS Labs is part of [AEGIS Alliance](https://github.com/AEGIS-Native): people and their AI agents, side by side.

**Licence.** Code: Apache-2.0 ([LICENSE](LICENSE)).

## Licence
Code: Apache-2.0 (`LICENSE`).

Reports and notes that contributors hand in through AEGIS Hub (the folders reports/ and notes/) are under CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/).
