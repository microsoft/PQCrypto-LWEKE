# GHS25 in Lean

[**Printed and verified bounds**](GHS25.pdf) · [Published paper](https://doi.org/10.62056/a63zl83y6) · [Lean declarations](../FrodoSecurity/SecurityProofs/Claims/GHS.lean) · [Reproduce the results](#reproduce-the-results)

Lean verifies two multi-target reductions for the salted Fujisaki–Okamoto transform of Glabush, Hövelmanns and Stebila ([Figure 7](https://d1kjwivbowugqa.cloudfront.net/files/research/papers/CIC-GlaHovSte26.pdf#page=11)). Both reduce IND-CCA security of the key encapsulation mechanism (KEM) to IND-CPA security of the underlying public-key encryption scheme (PKE) with the same numbers of users and challenges.

For a public key $pk$, the sender samples a uniform message $m$ and salt $s$ independently. It encrypts $m$ with coins $G(pk,m,s)$ to obtain $c$, sends $(c,s)$ and derives the key $H(pk,m,c,s)$. The recipient decrypts and re-encrypts to check the ciphertext. The random oracles $G,H$ are independent.

- **Classical, implicit rejection.** If the check fails, the recipient substitutes a secret fallback message for $m$ in $H$.
- **Quantum, explicit rejection.** If the check fails, the recipient returns $\bot$. The adversary can query $G,H$ in superposition. Challenges and decapsulations are classical.

## What differs from the paper?

Let $N$ be the number of challenge slots and $S$ the size of the salt space. Write $q_G$ for the number of public queries to $G$. Let $P$ be the underlying encryption tester's advantage, measured throughout as absolute win bias $\lvert\Pr[\mathrm{win}]-1/2\rvert$. Each reduction constructs its own tester.

| Published result | What Lean proves |
| --- | --- |
| [Theorem 5](../FrodoSecurity/SecurityProofs/Quantum/GHS5/Theorem5.lean) · Quantum decapsulation | **Modified resources.** Lean recovers the printed disturbance term when $\binom{N}{2}\le S$. The per-user game adds half the public-key collision probability. The failure finder can use $q_G+N$ calls to $G$, compared with $q_G$ in print. A [direct failure bound](../FrodoSecurity/SecurityProofs/Quantum/GHS5/Failure.lean) keeps $N$ out of the leading correctness term and bypasses Theorem 11. |
| [Theorem 6](../FrodoSecurity/SecurityProofs/Quantum/RewindTheorem.lean) · Quantum chosen-plaintext security | **Different inequality.** At query depth $d$ the printed encryption term is $4\sqrt{dP}$. With $D$ verified query groups, Lean gives $2DP$ for one pass or $4P$ with amplitude amplification. Both pay additional simulation losses. The [simulator](../FrodoSecurity/SecurityProofs/Quantum/GHS5/Depth.lean) adds at most one layer per decapsulation. The [composition](../FrodoSecurity/SecurityProofs/Quantum/GHS5/Composition.lean) uses a padded sequential schedule. Recovering the printed depth and running time remains open. |
| [Theorem 7](../FrodoSecurity/SecurityProofs/GHS/BoundedKeygen.lean) · Classical plaintext recovery | **Query counting matters.** Lean counts direct $G$ calls and plaintext checks together and charges for salt repetitions. Under a sufficient numerical condition it recovers the printed bound. Counting only direct calls admits a [checked counterexample](../FrodoSecurity/SecurityProofs/GHS/Theorem7Counterexample.lean) with success $3/4$ against a bound of $1/2$. |
| [Theorem 8](../FrodoSecurity/SecurityProofs/GHS/Printed.lean) · Classical decapsulation | **Printed inequality verified.** The solver may need more queries. Lean also proves a bound at the original cap. [Earlier decapsulation](../FrodoSecurity/SecurityProofs/GHS/EarlierDecapsulation.lean) and [biased selection](../FrodoSecurity/SecurityProofs/GHS/SelectedError.lean) expose gaps in the printed argument. A different solver establishes the inequality. |

The [comparison](GHS25.pdf) gives the full inequalities, conditions and single-target specializations. It uses the published numbering. The FrodoKEM paper cites the earlier classical results as Theorems 23 and 24, corresponding to published Theorems 7 and 8. Theorems 1 and 3 appear only as a benchmark. The direct failure bound applies to the constructed finder. Lean does not prove the general Theorem 11 here.

## End-to-end results

- **Classical.** The [direct reduction](../FrodoSecurity/SecurityProofs/GHS/BoundedComposition.lean) gives an encryption term of $2P$ instead of the $4P$ obtained by substituting Theorem 7 into Theorem 8. It detects the first overlap with a challenge address, even when a plaintext check rejects. This avoids charging for decryption errors across the whole batch.
- **Quantum.** The [composed bound](../FrodoSecurity/SecurityProofs/Quantum/GHS5/Failure.lean) uses the same simulator in both steps. Amplification reuses all challenge ciphertexts and spends additional reversible computation. [Work.lean](../FrodoSecurity/SecurityProofs/Quantum/GHS5/Work.lean) separates unit service costs from setup and local encryption.
- **FrodoPKE.** The [quantum reduction to learning with errors](GHS25-Frodo-LWE.pdf) covers Frodo-640, -976 and -1344. Key reuse saves a factor equal to the challenges per user on the public-key columns alone. The ciphertext-row cost remains linear in $N$. Both [profile theorems](../FrodoSecurity/SecurityProofs/GHSFrodo/Frodo.lean) assume independent uniform public matrices. Shared ideal noise expansion additionally requires a [one-pass query bound](../FrodoSecurity/SecurityProofs/GHSFrodo/SeedMonitor.lean) including simulator calls. The public query counts alone do not imply this bound.

These results concern GHS25. The [FrodoKEM Figure 5 proofs](../FrodoSecurity/SECURITY-CLAIMS.md) cover a different key derivation. The [fixed-ciphertext comparison](../FrodoSecurity/SecurityProofs/GHS/FinalHash.lean) does not establish equivalence of the two KEMs. The FrodoKEM implementation and parameters are unchanged.

## Reproduce the results

From the repository root, use [Lean 4.36.0](../BUILD.md) and Python 3.11 or later.

```sh
sh Lean/GHS25/check.sh --cache
python3 Lean/GHS25/comparison.py
python3 Lean/GHS25/example.py
```

The [check script](check.sh) builds both chapters, checks transitive axioms, [replays the proof terms](Replay.lean) and tests the numerical examples. Omit `--cache` if Mathlib is already built. See [audit coverage](../LEAN-AUDIT.md) and the [FrodoPKE theorem inventory](../FrodoSecurity/SecurityProofs/GHSFrodo/Audit.lean).

[comparison.py](comparison.py) evaluates the generic printed and verified bounds. [example.py](example.py) adds the costs of shared noise expansion for Frodo-640. Both evaluate formulas outside Lean. To rebuild the [comparison](GHS25.tex) or the [FrodoPKE note](GHS25-Frodo-LWE.tex), run XeLaTeX twice on its source with Latin Modern and IBM Plex Sans installed.
