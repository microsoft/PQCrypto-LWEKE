# FrodoKEM security claims

The [annotated published paper](../FrodoKEM-annotated-claims.pdf) is the statement-by-statement guide. Each highlighted statement links to a concise note with its status, any change in the checked statement, and the Lean declarations. The original paper text and links are unchanged. [Notes source and rebuild instructions](../VerificationNotes/README.md). The notes open with the [Theorems 1 and 2 matrix](../FrodoKEM-annotated-claims.pdf#page=56), organized by scheme, users, and targets.

## Lean entry points

The [paper exports](FrodoPaperTheorems.lean) are under `Frodo.Security.Paper`. The table identifies the main results to inspect; consult the PDF notes for exact formulations and their differences from the printed statements.

| Printed location | Checked statements and scope |
|---|---|
| §4.1 and §5, Tables 1–5 | `Decoding.lemma1`, `PKECorrectness.noise_cancellation`, `WorstMessage.multi_user`, `FailureBounds.every_profile_strict`, `HonestKEM.kem_failure_le` and `rom_failure_le`. The failure comparison is an inequality. The sampler and numerical failure bounds use independent ideal expansion; concrete security estimates take heuristic cost inputs. |
| §7.1.1, Theorem 1 | `Theorem1.one` / `many` and finite-coin variants for classical Figure 5; `Theorem1.tight_frodo_cca_eq3_matrix_lwe` and `tight_frodo_cca_profile_uniform_secret` for the separate key-tagged transform. The concrete Figure 5 multi-user slot proof retains an outer slot factor. |
| §7.1.2, Theorem 2 and Remark 2 | `Theorem2.one_to_lwe` / `multi_ext_to_lwe` for the measured-decapsulation coherent-oracle Figure 5 model, with a slot factor in the multi-user reduction. `Theorem2.multi_parallel_cpa_salted_eq4` is the depth-sensitive tight multi-user **CPA** result. Tight depth-sensitive multi-user **CCA** and quantum simulator gate complexity are not proved. For the key-tagged scheme, `QuantumTagged.CPA.theoremtwo_cpa` and `QuantumTagged.CPA.Matrix.theoremtwo_matrix` give the joint front-loaded quantum CPA reductions to PKE and uniform-design matrix LWE. `Tagged.Adaptive.game_gap_by_honestHit` still uses the secret decoder and is not a CCA-to-LWE theorem. The independent-coefficient spread exponents do not apply to fixed short-seed encryption. |
| Appendix C.1, Lemmas 2–4 and Corollary 1 | `Lemma2.owPCA_le`, `exists_paper_bound_salted` and `exists_paper_bound_unrestricted` account for plaintext checks. `Renyi.lemma3` and `NoiseTape.experiment_substitution` count all fresh samples in the modeled experiment. `Lemma4.exists_multiuser_owPCA` treats the untagged Figure 8; `Lemma4Tight.tight_multiuser_owPCA` treats key-tagged `U`. |
| Appendix C.1.4, Theorems 3–4 | `Theorem3.ordinary_bound` uses the general normalized `16+16` hybrid for Frodo's dimensions. `Theorem3.adaptive_matrix_bound` and `adaptive_frodo_uniform_secret` give adaptive multi-user variants with explicit losses. `Theorem4.counted_theorem4` and `circuit_theorem4` state the two sample/loss and cost-model tradeoffs. |
| Appendix C.1.5, Theorem 5 and Remarks 3–4 | `Theorem5.full_radius` and `certified_bit_time_decoder` cover decoding with the stated variable-width DGS interface. `theorem5_remark3_fixed_width_dgs` bounds the law change for a bounded adaptive DGS controller. See also `Remark3.remark3_adaptive_8eps` and `Remark4.radius_fraction`. These do not establish the attack-cost extrapolation, a finite-bit implementation of continuous coset shifts, or the cited external worst-case quantum reductions. |
| §7.3 | `Section73.frodoPKE_ano_cpa_*`, `saltedFO_ano_cca`, `scfr_cca_bound` and the binding bounds and counterexamples are tracked separately by notion in the PDF. See [stronger games](../STRONGER-GAMES.md) for the two-phase ANO-CCA and OW-PCVA supplements. These supplements do not change the exported paper statements. |
| §8 and wire formats | `Frodo.KEM.Profile.wire_sizes` and `CRefINDCCA.indCCA_eq` concern the scalar reference code's functional outputs under the stated ABI and entropy assumptions. SIMD, constant-time and fault resistance, benchmarks, and concrete-to-ideal primitive substitutions are separate. |

Unless a name is qualified by `Theorem1`–`Theorem5`, `Remark3`–`Remark4`, or `Section73` from the paper export, the short declaration names above are generally relative to `Frodo.Security`. The notes identify the source for each use.

The [adaptive Figure 5 CCA supplement](../DEPTH-SENSITIVE-CCA.md) gives a joint reduction to the adaptive game with framed $G_2$ issuance and a collectively programmed final hash, with explicit birthday costs. It also checks all-state simulator alignment, a mixed mark-blind address clock, and a shared-expansion bridge for fixed-Gen seeded-design LWE. The components do not yet provide the full tight adaptive CCA-to-LWE comparison.

## GHS25 in Lean

The [GHS25 guide](../GHS25/README.md) compares the [printed and verified bounds](../GHS25/GHS25.pdf) for the salted transform of Glabush, Hövelmanns and Stebila. The [generic reductions](SecurityProofs/Claims/GHS.lean) address Theorems 5–8. The [quantum FrodoPKE results](SecurityProofs/GHSFrodo/Frodo.lean) use explicit rejection, uniform public matrices and either fresh noise or shared ideal seed expansion. The seeded bound requires a separate [one-pass query hypothesis](SecurityProofs/GHSFrodo/SeedMonitor.lean). These results leave the Figure 5 statements above unchanged.

## Verification

The [claims build](FrodoSecurityClaims.lean) checks transitive axioms of security theorems. The [library-wide audit](Tests/AuditAllDeclarations.lean) checks private and generated declarations as well. See [audit coverage](../LEAN-AUDIT.md) and [build and replay instructions](../BUILD.md).
