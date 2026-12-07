# Supplemental security proofs: stronger VCVio-style games

These are supplemental Lean results, not replacements for the paper exports in `FrodoPaperTheorems.lean`. The [annotated paper](FrodoKEM-annotated-claims.pdf) puts them alongside the printed claims and gives the scope of the Theorem 2 → Theorems 3–4 composition.

## Two-phase KEM anonymity

**Result:** `Frodo.Security.Section73.Anonymity.TwoPhase.saltedFO_ano_cca_two_phase`, in `FrodoSecurity/SecurityProofs/Additional/AnonymityTwoPhase.lean`.

The adversary now has a genuine pre-challenge phase with both public keys, classical public-oracle access, and decapsulation under either key. That phase cannot see the recipient bit, the challenge ciphertext, or the shared key. After the challenge it sees both ciphertext and shared key and keeps decapsulation access under both keys, with the challenge ciphertext refused under **either** key. The same fixed random-oracle tables and fallback secrets are used throughout. This is the phase structure of VCVio's `KEMScheme.ANO_CCA_Game` ([source at `1a771a60`](https://github.com/Verified-zkEVM/VCVio/blob/1a771a60/VCVio/CryptoFoundations/KeyEncapMech/ANO.lean)), specialized to Frodo's existing classical typed `saltedFO` ROM. It is not a theorem about every upstream `KEMScheme`, nor a migration of the redesigned `OracleComp` runtime. The earlier challenge-up-front experiment embeds by taking an empty first phase (`game_fromUpfront` proves equality of the full Boolean laws).

Let `q_pre` be the number of allowed pre-challenge decapsulation queries, and let `M` and `S` be the message and salt spaces. Apply the existing `saltedFO_ano_cca` bound with the sum of the pre- and post-phase query caps for each oracle. The extra term in normalized anonymity advantage is

```
2 · min(q_pre / |S|, δ₁ + q_pre / (|M| · |S|)).
```

Here `δ₁` is the **existing** expected worst-message base-PKE decryption-error bound. The weaker `2 · q_pre / |S|` bound does not require a correctness premise for the phase transfer. For no pre-challenge decapsulation the loss is zero. For a singleton salt space the second bound is `2 · (δ₁ + q_pre / |M|)` before taking the minimum; the proof does not rely on a nonempty salt string. The claims are concrete bounds with the original base-PKE anonymity and IND distinguishers and the original collision, spread, and error premises, not unconditional FrodoKEM anonymity or a bound for a real instantiated hash outside the ROM.

### Proof

1. Compile the two-phase adversary by running its first phase without using the challenge, then passing its state and the challenge to its second phase. `compile_within` sums the two pathwise budgets. In the fixed-table semantics the challenge coins are independent of first-phase execution, so they may be moved before it. This does not let the first phase see them.
2. Until the first pre-phase decapsulation of the eventual challenge ciphertext, the genuinely unmasked prefix and the compiled (masked) prefix receive the same replies. The exact interpreter comparison reuses the previous post-phase definition by a checked equality. Failure-to-`false` remains the old total PMF convention (it is a `false` *guess*, not automatically a loss); none of the new inequalities drops a failed path.
3. At every pre-phase decapsulation, conditional on the fixed setup, guessing the fresh salt succeeds with probability `1/|S|`. Alternatively, on honest challenge decryption success, a matching ciphertext must have the sampled salt and decrypt under the challenge recipient's secret key to the sampled message. For a fixed candidate ciphertext and recipient bit, this gives one possible message and salt pair, of probability `1/(|M|·|S|)`. The adaptive prefix is run without either value, so a pathwise query budget gives the union bound. Charge the honest decryption-error event once, not once per query. `wrong_world` shows that averaging this event over the ideal derivation table gives fresh uniform base-PKE coins; `honestFailure_le` bounds it by the same `δ₁` premise used by the old theorem.
4. Combine the better of the two observation bounds with the old anonymity theorem. The factor of two comes from the paper's `2·|Pr[win]−1/2|` normalization.

## Adaptive multi-user OW-PCA with validity queries

The merged game in `FrodoSecurity/SecurityProofs/Additional/OWPCVABridge.lean` retains Frodo's per-user challenge cap, adaptive challenge scheduling, and plaintext-checking queries, and adds a ciphertext-validity oracle. It returns `false` for any already-issued challenge ciphertext under the queried user; otherwise it runs decryption and tests for `some`. Plaintext checking is still allowed on challenge ciphertexts. The win is a guess of one of the sampled challenge messages under the output user, not a guess of what a faulty decoder returns.

- `Frodo.Security.OWPCVABridge.merged_explicit_eq` and `merged_eq_total` give an **exact program equality** with `Games.owPCA` after compiling out the validity requests. With pure, total decryption on the typed ciphertext space, every unexcluded ciphertext is valid; the simulator answers locally from that fact and its own challenge history. It preserves the original budgets (`compile_public_budget`) and needs no perfect-correctness assumption. The equality holds before closing the ROM, so it also holds after closing the same shared ROM. This does not cover malformed wire strings outside the ciphertext type or total decryption that still has observable oracle effects.
- `merged_st_eq_candidate` is a conditional result for the rejecting salted transform. If there is a public candidate covering every possible accepting plaintext, exactly one plaintext check simulates an unexcluded validity query, including the existing decryption effects. `compile_candidate_budget` accounts for the added check. The public derivation table and an encryption witness alone do not imply that condition (`st_public_coins_do_not_determine_validity`). `Obstruction.card_le_budget` (under `Frodo.Security.OWPCVABridge`) proves that, with only black-box equality checks against a fixed unknown `Option M` decoder output, exact validity needs at least `|M|` queries on the all-negative path. That is an oracle-model obstruction, not a computational lower bound for FrodoST. There is no new unconditional OW-PCVA bound for rejecting FrodoST.
- The one-user, one-challenge-up-front specialization matches the original sampled-message experiment structure (`Front.merged_eq_experiment`). `Extras/VCVio-1a771a60/vcvio.patch` separately checks `owPCVA_eq_frontMerged` starting from **the actual** upstream `OW_PCVA_Experiment` at `1a771a6008ff3e7f0b919d30fc8841e0311bf6ea`, with a checked budget translation. This is not VCVio's HHK17 `OW_PCVA_PcoExperiment`, which scores the result of decrypting the challenge instead. The two proofs use their own oracle runtimes; they do not assert equality of modern measure and legacy PMF semantics or derive adaptive multi-user security from the single-user assumption.

### Replay the modern VCVio supplement

Use the upstream commit above in a **separate** checkout from this archive, with the matching Lean and Mathlib `v4.36.0` pins. Set `PATCHDIR` to the absolute path of the included `Extras/VCVio-1a771a60` directory and run from the upstream checkout:

```sh
git apply "$PATCHDIR/vcvio.patch"
lake exe cache get
lake build +VCVio.CryptoFoundations.FujisakiOkamoto.Defs:olean \
  +VCVio.OracleComp.QueryTracking.QueryBound.Weighted:olean
local_oleans=$(mktemp -d)
lake env lean -o "$local_oleans/OWPCVABridgeModern.olean" OWPCVABridgeModern.lean
LEAN_PATH="$local_oleans" lake env lean "$PATCHDIR/AuditModern.lean"
lake env lean VCVioTest/CryptoFoundations/FujisakiOkamotoOneWay.lean
```

## Verification

The [build and audit commands](BUILD.md) include the supplemental Frodo modules. The modern VCVio supplement also passes its separate transitive axiom audit and the upstream `FujisakiOkamotoOneWay` checks at the stated pin. The two Lake environments are separate.
