# VCVioCore (Lean 4.36.0 / Mathlib v4.36.0 Port)

The original 24-module oracle-computation slice was extracted from
[Verified-zkEVM/VCVio](https://github.com/Verified-zkEVM/VCVio) at commit
`14ed781543483774b7c5772b361f0ee26a977132` and ported to Lean and Mathlib
`v4.36.0`. It retains the legacy `OracleSpec` and `OptionT PMF` interface.
The port restores the finite uniform and Bernoulli probability laws used by
Frodo's proofs and omits unused unproved upstream scratch lemmas and dependent
helpers. The package is Apache-2.0; see `LICENSE` and the individual source
headers.

## Added `CryptoFoundations` imports

| Vendored path under `VCVio/` | Upstream revision | Compatibility edits |
|---|---|---|
| `CryptoFoundations/SecExp.lean` | [`14ed7815`](https://github.com/Verified-zkEVM/VCVio/blob/14ed781543483774b7c5772b361f0ee26a977132/VCVio/CryptoFoundations/SecExp.lean) | Keep `ProbComp.advantage'` and `advantage₂'` unchanged; reduce imports to those needed for probabilities. |
| `CryptoFoundations/AsymmEncAlg/Defs.lean` | [`1a771a60`](https://github.com/Verified-zkEVM/VCVio/blob/1a771a60/VCVio/CryptoFoundations/AsymmEncAlg/Defs.lean) | Keep `AsymmEncAlg`, `ExplicitCoins` and `PKE_Alg`; trim the module header, imports and runtime-specific operations. Record declarations are unchanged. |
| `CryptoFoundations/HardnessAssumptions/NoisyLearning.lean` | [`1a771a60`](https://github.com/Verified-zkEVM/VCVio/blob/1a771a60/VCVio/CryptoFoundations/HardnessAssumptions/NoisyLearning.lean) | Keep the problem record and sampler/branch definitions. Generalize their sampling type from the redesigned `ProbComp` to a monad so that Frodo can supply exact total `PMF`s. Omit the runtime-specific scoring, search games, and stock constructors. |
| `CryptoFoundations/PRG.lean` | [`1a771a60`](https://github.com/Verified-zkEVM/VCVio/blob/1a771a60/VCVio/CryptoFoundations/PRG.lean) | Keep `PRGScheme` and the two branch bodies. Pass the uniform samplers explicitly and generalize their monad. Omit the measure-specific score. |

These excerpts retain the upstream copyright and license; they do not switch
the project to the redesigned VCVio runtime. See `../VCVIO-REUSE.md` for the
Frodo specializations, exact equality lemmas, and remaining mismatches.
