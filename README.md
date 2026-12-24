# crypto-lab-lms-ledger

## What It Is

crypto-lab-lms-ledger teaches the Leighton-Micali Signature scheme (LMS) and its hierarchical variant (HSS), documented in NIST SP 800-208 and RFC 8554, using real hash-chain and Merkle operations with the HSS adaptations described below. LMS is a stateful hash-based signature scheme built on LM-OTS (Winternitz) one-time signatures organized into a Merkle tree. Each leaf in the tree is a one-time keypair — reusing a leaf leaks chain values at multiple depths, and after enough reuses an attacker can forge signatures under the same public key. The state (which leaf to use next) must be maintained persistently and protected against rollback. LMS avoids number-theoretic hardness assumptions and is designed for post-quantum use. RFC 8554 §4.5 and §7.1 explain the role of the per-signature randomizer `C`; this does not make second-preimage resistance alone a complete concrete security argument for every hash construction, message distribution or aggregate-use budget. See the research qualifications below.

The LMS/HSS here is a real implementation, not a mock: signing and verification run the RFC 8554 hash-chain, Winternitz checksum, Merkle node numbering, and per-signature randomizer `C`. The LM-OTS core is validated byte-for-byte against **RFC 8554 Appendix F Test Case 1** (`test/rfc8554-vectors.test.ts`; that vector is the W8 parameter set, `LMOTS_SHA256_N32_W8` with p=34, not the W4 set the interactive page signs with), and the HSS demo computes two-level signing and actual child-tree rollover — each signature is checked against the lab's own custom transcript. That is not a full RFC/NIST conformance or interoperability result.

A Python **Challenge** at the end of the page lets students write the reuse forgery themselves: a signer used one leaf for 12 messages, and their program must sign a new message that the lab's own verifier accepts. A second exercise runs the same program against the lab's stateful signer, where it must fail.

Implementation: Vite + TypeScript, vanilla CSS, no runtime npm packages (crypto via `crypto.subtle`). Interactive parameters: LMS-SHA256-M32-H5 + LMOTS-SHA256-N32-W4 (n=32 bytes, h=5 tree height, w=4 Winternitz, p=67 chain elements). The interactive HSS demo (Section D) runs a live two-level instance sized h1=3, h2=3 (8 × 8 = 64 signatures) so roll-over and exhaustion are observable in seconds; production deployments size h1/h2 for the device lifetime (see below).

## HSS teaching adaptation and verification scope

The root signs a **60-byte custom child-key message**: the tree-slot index,
16-byte identifier, 32-byte root and raw four-byte height/Winternitz values.
RFC 8554 sections 5.3 and 6 instead sign the **56-byte serialized LMS child
public key**: LMS typecode, LM-OTS typecode, identifier and root. This lab retains
its custom transcript even when h=5 and w=4; it does not export interoperable HSS
wire formats. The interactive h1=h2=3 trees are also outside the RFC's parameter
sets. Both are **non-interoperable teaching adaptations**, not NIST conformance.

Real hashing, message signing, altered-message rejection and rollover are
implemented. `test/hss-transcript-scope.test.ts` independently verifies that the
root signature accepts the custom transcript and rejects RFC framing at supported
h=5/w=4. The Appendix F known-answer test validates LM-OTS recovery only, and at W8
rather than the page's W4; it does not validate the complete hierarchy,
serialization or persistent-state safety.
Use a conforming, audited implementation for deployment; this in-memory teaching
state is not a production signing service. Primary reference:
[RFC 8554 sections 5.3 and 6](https://www.rfc-editor.org/rfc/rfc8554.html#section-5.3).

## When to Use It

- Use LMS/HSS for firmware and software signing when post-quantum security is required and state management is operationally feasible — the signer must reserve each leaf durably and prevent rollback, including across backup and failover.
- Use HSS with multiple levels when a single LMS tree's capacity (2^h signatures) is insufficient — L=2 with h1=10, h2=10 provides over 1 million signatures (the same two-level construction the demo runs at h1=h2=3).
- Do not use LMS in contexts where state cannot be reliably protected — concurrent signers, backup/restore scenarios, and factory-reset devices all risk catastrophic key reuse.
- Do not use LMS for general-purpose signatures in protocols that require stateless operation — use SPHINCS+ (FIPS 205) instead.
- Do not confuse exhausting the key (using all 2^h leaves) with key compromise — exhaustion is handled gracefully by activating the next HSS tree; reuse is unrecoverable.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-lms-ledger](https://systemslibrarian.github.io/crypto-lab-lms-ledger/)**

Generate a 32-leaf LMS tree, sign messages one at a time, and watch the key state grid update after each signature. Enable "Force Key Reuse" to see the reuse attack in action — each reuse leaks another LM-OTS signature and lowers the attacker's reachable "floor" per chain. Once enough signatures have leaked (around eight at this w=4 parameter set), the demo grinds the randomizer `C` and constructs a forged signature for an arbitrary message that verifies against the real tree root. Section D runs a live two-level HSS, signing and verifying real messages and rolling over to a fresh leaf tree when the current one fills.

## What Can Go Wrong

- **State rollback:** restoring a backup overwrites `nextIndex` with a smaller value, causing leaf reuse. Hardware counters that cannot be decremented are the correct mitigation.
- **Concurrent signing:** two processes reading the same `nextIndex` simultaneously use the same leaf. State must be updated atomically — database transactions or file locks are required.
- **Tree exhaustion:** an LMS tree permits at most `2^h` leaf reservations. HSS extends capacity by authenticating child trees. Preparing a child in advance can reduce rollover latency. Each child needs independent key material and durable allocation state.
- **Leaf reuse enabling forgery:** reusing any leaf leaks LM-OTS chain values at multiple depths and compromises the tree. The number of reuses needed to forge an *arbitrary* message depends on the Winternitz parameter (a few reuses at w=8; roughly eight at the demo's w=4); a real deployment must reuse a leaf *zero* times, so a single rollback or clone already breaks the guarantee.
- **Parameter set confusion:** mixing LMS and LMOTS parameter identifiers produces signatures that appear valid but are computed incorrectly. Always serialize parameter identifiers with signatures per RFC 8554.

## Real-World Usage

- **CNSA 2.0** (NSA, September 2022): names LMS and XMSS ([NIST SP 800-208](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf)) as the software- and firmware-signing algorithms, with LMS SHA-256/192 recommended. They are not the only approved choice: NSA's [CNSA 2.0 and Quantum Computing FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF) (Ver. 2.2, October 2026) says "Validated ML-DSA is approved for all signing use cases, and it may be the most appropriate choice for some software/firmware signing use cases"; LMS and XMSS are the ones that "have been commercially available longer", so NSA wants the firmware transition to "begin now (using LMS and XMSS) whenever possible". Deadlines go by technology category, not by system classification: for this category the advisory (*Announcing the Commercial National Security Algorithm Suite 2.0*, PP-22-1338, Ver. 1.0, September 2022) says "Software and firmware signing: begin transitioning immediately, support and prefer CNSA 2.0 by 2025, and exclusively use CNSA 2.0 by 2030". The acquisition cycle is a separate timeline: the FAQ reports the CNSSP 15 dates of "by January 1, 2027, CNSA 2.0 algorithms will be required in all new acquisitions for NSS"; "By December 31, 2030, all NSS equipment and services that cannot support CNSA 2.0 must be phased out unless otherwise granted an exception"; and "By December 31, 2031, CNSA 2.0 algorithms are mandated for use" — "specific deadlines are dependent on equipment type".
- **NIST SP 800-208**: the NIST recommendation that profiles parameter sets, protected signing hardware and persistent state. RFC 8554 specifies the algorithm and wire format.
- **UEFI firmware research.** A [UEFI Forum presentation](https://uefi.org/sites/default/files/resources/Post%20Quantum%20Webinar.pdf) describes a prototype for verifying firmware updates with hash-based signatures. This is evidence of prototype evaluation.
- **OpenSSL 3.6 and Bouncy Castle**: [OpenSSL 3.6](https://openssl-library.org/news/openssl-3.6-notes/) added LMS signature *verification only* — its [EVP_SIGNATURE-LMS](https://docs.openssl.org/3.6/man7/EVP_SIGNATURE-LMS/) page says "The OpenSSL providers only support LMS signature verification, as this is a SP 800-208 requirement for FIPS software modules"; there is no key generation or signing, and the code is compiled out unless OpenSSL is built with `enable-lms`. Bouncy Castle (Java) implements LMS/HSS in full — key generation, signing and verification (`LMSKeyPairGenerator`/`HSSKeyPairGenerator` and [`LMSSigner`](https://downloads.bouncycastle.org/java/docs/bcprov-jdk18on-javadoc/org/bouncycastle/crypto/signers/LMSSigner.html)/[`HSSSigner`](https://downloads.bouncycastle.org/java/docs/bcprov-jdk18on-javadoc/org/bouncycastle/crypto/signers/HSSSigner.html) under `org.bouncycastle.crypto`, plus the JCA `LMS` provider services), listed in its [specifications](https://www.bouncycastle.org/documentation/specification_interoperability/) against SP 800-208, RFC 8554 and RFC 8708.
- **RFC 8554**: the IETF specification of the LMS and HSS algorithms and their encodings.

**Sources reviewed 15 November 2026.** The library bullet above previously said both libraries "have implemented LMS/HSS ... for code signing pipelines". OpenSSL's own 3.6 documentation limits its support to verification, and neither vendor's documentation makes a code-signing-pipeline claim, so that phrase was dropped. The CNSA 2.0 bullet previously called LMS and XMSS "the required post-quantum signature schemes" for that signing, and Section E of the page said ML-DSA was "not approved for firmware signing in CNSA 2.0 contexts". The FAQ cited above answers "Can I use ML-DSA for firmware or software signing?" with "Yes", and its algorithm table lists ML-DSA for "digital signatures in any use case, including signing firmware and software", so both claims were corrected. Section E also carried a "transition deadline of 2025–2030 depending on system classification". The 2025 and 2030 figures are the advisory's software- and firmware-signing row, which is this lab's use case; CNSA 2.0 deadlines go by technology category, and the FAQ's own framing is that "specific deadlines are dependent on equipment type". The clause is restored with that attribution, and the FAQ's CNSSP 15 acquisition dates (2027, 2030, 2031) are stated separately so the two timelines are not conflated.

## Challenge: forge a signature from a reused leaf

The Challenge panel (`#challenge`, also opened by the old links `#student-adversary` and
`#attack-challenge`) runs the student's own Python in the page and counts wins over fresh games.
Every game builds a new tree with `generateLmsTree()`, the page's LMS-SHA256-M32-H5 with
LMOTS-SHA256-N32-W4, and signs the messages `Firmware update 3.0.0` to `3.0.11`.

| Exercise | Signer | Worked program |
| --- | --- | --- |
| `lms-reused-leaf` | `lmsSignForceReuse`: one random leaf for all 12 messages | wins every game |
| `lms-fresh-leaves` | `lmsSign`: leaves 0 to 11, one after another | the same program wins none |

- **What the program receives:** `oracle.info()` (free, at most 8 calls) returns `I`, `root` and
  12 signatures, each with its `message`, the leaf `q`, the randomizer `C`, the 67 values `y` and
  the 5 values of the authentication `path`.
- **What it returns:** `forge(oracle) -> tuple[bytes, bytes]`: a message of 1 to 1,024 bytes and a
  2,348-byte signature in the byte layout of RFC 8554 section 5.4 (q, typecode 00000003, C, y,
  typecode 00000005, path). A wrong length or typecode stops the run as an error.
- **How a game is won:** the lab's own `lmsVerify` accepts the signature under the game's root,
  and the message is not one of the 12 signed messages. `src/challenge/leaf-reuse.ts` states and
  explains each condition separately.
- **Predicted results:** chain i is known from its lowest depth (its floor) over the signatures of
  the reused leaf, and a candidate randomizer passes message digit i with chance (16 − floor)/16;
  the 3 checksum digits are counted exactly over the checksum sum. With 12 signatures a game needs
  about 42 candidates on average; the worked solution allows 5,000, so the chance of losing a game
  is about 2 × 10⁻⁷ (below one in a million). The control keeps only 2 of the 12
  signatures: a candidate then passes with a chance of about 2 × 10⁻¹¹ on average, so it wins no
  game. With one signature per leaf (second exercise) the checksum forces all 67 digits to be
  equal, a second preimage of the 256-bit hash, so no program wins.
- **Why 12 signatures and not 2:** with the lab's 32-byte digest, two signatures leave a chance per
  candidate of about 10⁻¹¹ on average (and below 10⁻¹⁸ for half of the games), far beyond what a
  program can try in 4 seconds. The classroom steps ask students to measure exactly that.
- **The Python kit** (`python/`, served as `lms-ledger-python-kit.zip`): a starter, the worked
  solution, `run_game.py`, a separate standard-library version of the game (`oracle.py`) and its
  tests. `python/fixtures/leaf-reuse.json` holds 12 reused-leaf signatures, a forgery, 12
  honest signatures and the top-level signature of RFC 8554 Appendix F, Test Case 2 (H10, W4). A
  standalone script written from RFC 8554 made them after its verifier had accepted that published
  signature; the page's tests and the kit's tests both reproduce them.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-lms-ledger
cd crypto-lab-lms-ledger
npm install
npm run dev
```

## Build & Verify

```bash
npm install
npx tsc --noEmit
npm test            # 17 Python kit tests, then 33 Vitest tests in 4 files
npm run build
npm run test:a11y   # 22 Playwright tests in 5 files (Chromium)
npm run test:challenge-mutations   # 47 deliberate mistakes in the Challenge rules, each caught by a named test
```

`npm test` runs `python/tests` (the take-home kit) and Vitest: `test/lms.test.ts`,
`test/rfc8554-vectors.test.ts`, `test/hss-transcript-scope.test.ts` and
`test/challenge-leaf-reuse.test.ts`. The Playwright suite in `e2e/` includes the Challenge panel
(`e2e/challenge.spec.ts`).

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Hash construction and aggregate-use research

Reliable state is necessary but not sufficient. Deployment choices must identify the exact hash variant and parameter set, message length and accepted format, aggregate signature counts across keys, and the resulting hash-block/hash-call budgets, alongside randomizer generation, domain separation and implementation quality.

- Guo, Cheng, Preneel and Wang, *Provable Security of SHA-256-Based LMS Revisited in the Ideal-Cipher Model*, [ePrint 2026/2624](https://eprint.iacr.org/2026/2624), sections 1.1–1.2: classical ideal-cipher-model bounds depend on aggregate internal-block and hash-call work.
- Strenzke, *A Kelsey–Kohno Attack Variant against SHA-2 Message Digests in HSS/LMS and XMSS*, [ePrint 2026/2635](https://eprint.iacr.org/2026/2635), sections 1.5 and 4: multi-key pooling, message length/format and extremely large resource budgets matter. These attacks exclude SHAKE256 parameter sets; that exclusion is not a general security proof.

These October 2026 preprints are theoretical and attack-model-conditional. They do not establish a practical break, a quantum security bound, or standards withdrawal. They are distinct from this lab's demonstrated leaf-reuse forgery.

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original Merkle tree signature paper.** R. C. Merkle. A Certified Digital Signature. Advances in Cryptology – CRYPTO '89, Springer, 1990. [doi:10.1007/0-387-34805-0_21](https://doi.org/10.1007/0-387-34805-0_21). Merkle's tree signature: many one-time keys whose public keys are authenticated under one root by a tree of hashes, the structure of the 32-leaf LMS tree and the auth path (Merkle proof) in Section B.
- **LMS and HSS.** D. McGrew, M. Curcio, S. Fluhrer. Leighton-Micali Hash-Based Signatures. RFC 8554, 2019. [doi:10.17487/RFC8554](https://doi.org/10.17487/RFC8554). Defining specification for the stateful signature constructions shown in the ledger.
- **Attack on reused one-time keys.** L. Groot Bruinderink, A. Hülsing. “Oops, I Did It Again” – Security of One-Time Signatures Under Two-Message Attacks. Selected Areas in Cryptography – SAC 2017, Springer, 2017. [doi:10.1007/978-3-319-72565-9_15](https://doi.org/10.1007/978-3-319-72565-9_15). Analyses how much security a hash-based one-time signature keeps when one key signs two messages: the leaf reuse that Section C and the Challenge exploit.
- **Fault attack on Winternitz signing.** A. Wagner, V. Wesselkamp, F. Oberhansl, M. Schink, E. Strieder. Faulting Winternitz One-Time Signatures to Forge LMS, XMSS, or SPHINCS+ Signatures. Post-Quantum Cryptography (PQCrypto 2023), Springer, 2023. [doi:10.1007/978-3-031-40003-2_24](https://doi.org/10.1007/978-3-031-40003-2_24). Forges LMS, XMSS and SPHINCS+ signatures by faulting the Winternitz one-time signature computation, an implementation route to a forgery beside the state failure that Section C shows.
- **XMSS comparison.** A. Huelsing, D. Butin, S. Gazdag, J. Rijneveld, A. Mohaisen. XMSS: eXtended Merkle Signature Scheme. RFC 8391, 2018. [doi:10.17487/RFC8391](https://doi.org/10.17487/RFC8391). The separate XMSS specification for comparison with LMS and HSS.
- **SHA-256 function specification.** National Institute of Standards and Technology (US). Secure Hash Standard (SHS). FIPS 180-4, NIST, 2015. [doi:10.6028/NIST.FIPS.180-4](https://doi.org/10.6028/NIST.FIPS.180-4). Defines SHA-256, used for the hash chains, checksums and Merkle-node hashing. Use RFC 8554 for LMS/HSS’s exact domain separators and encodings.
- **Stateful-signature deployment profile.** David A. Cooper, Daniel C. Apon, Quynh H. Dang, Michael S. Davidson, Morris J. Dworkin, Carl A. Miller. Recommendation for Stateful Hash-Based Signature Schemes. NIST SP 800-208, 2020. [doi:10.6028/NIST.SP.800-208](https://doi.org/10.6028/NIST.SP.800-208). The NIST profile for LMS/HSS and XMSS/XMSSMT parameter choices and stateful signing requirements. Read its signing-module and state-management requirements alongside the RFC algorithms; browser teaching code is not a conforming signing module.
- **State management in practice.** D. McGrew, P. Kampanakis, S. Fluhrer, S.-L. Gazdag, D. Butin, J. Buchmann. State Management for Hash-Based Signatures. Security Standardisation Research (SSR 2016), Springer, 2016. [doi:10.1007/978-3-319-49100-4_11](https://doi.org/10.1007/978-3-319-49100-4_11). Examines how a stateful hash-based signer manages the state of its used one-time keys, with state reservations and persistent storage: the nextIndex counter of Section B and the rollback warning in A2.

<!-- END GENERATED FURTHER READING -->

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [LMS/XMSS](https://systemslibrarian.github.io/crypto-lab-lms-xmss/)
- [SPHINCS+ Ledger](https://systemslibrarian.github.io/crypto-lab-sphincs-ledger/)
- [Merkle Vault](https://systemslibrarian.github.io/crypto-lab-merkle-vault/)
- [Dilithium Seal](https://systemslibrarian.github.io/crypto-lab-dilithium-seal/)
- [Falcon Seal](https://systemslibrarian.github.io/crypto-lab-falcon-seal/)

<!-- END GENERATED RELATED DEMOS -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.
