# Auditing the FrodoKEM Lean library

The [annotated paper](FrodoKEM-annotated-claims.pdf) gives the current verified statements and their limitations. See [BUILD.md](BUILD.md) for the pinned toolchain and replay commands.

## Declaration and dependency checks

The [claims build](FrodoSecurity/FrodoSecurityClaims.lean) checks transitive axioms for 12,257 theorems in the `Frodo.Security` namespace. The [library-wide audit](FrodoSecurity/Tests/AuditAllDeclarations.lean) checks 36,342 declarations across 1,218 modules in all three sibling packages, including private and generated declarations. Both allow only `propext`, `Classical.choice` and `Quot.sound`.

### GHS25 checks

The following counts are from the [GHS25 replay](GHS25/check.sh) on Lean 4.36.0. The checks overlap and their counts should be read separately.

| Check | Scope |
| --- | --- |
| [Generic reductions](FrodoSecurity/SecurityProofs/Claims/GHS.lean) | 5,041 declarations, including 2,978 theorems. The audit requires 124 named results. |
| [FrodoPKE reductions](FrodoSecurity/SecurityProofs/GHSFrodo/Audit.lean) | 561 declarations, including 378 theorems, plus 3,130 supporting declarations. The audit requires 124 public and 95 private theorem names in 48 modules. |
| [Kernel replay](GHS25/Replay.lean) | 5,541 distinct declarations, including 3,368 theorems, across [the 236 modules](GHS25/modules.txt). The replay excludes 75 unsafe or partial declarations, including zero theorems. |

The replay uses the same Lean kernel as the build. The [GHS25 guide](GHS25/README.md) explains the hypotheses of the reductions, including the one-pass query bound for seeded expansion.

### Dependency graph

The dependency exporter reads the constants used by each elaborated type and value. This includes proofs selected by typeclass inference and automation. A source check complements that graph: a tactic may mention a lemma that does not survive in a proof term, and an inferred instance may be used without a written reference. From `FrodoSecurity`, after the build:

```sh
FRODO_AUDIT_DEPS_OUT=/tmp/frodo-declarations.tsv lake env lean Tests/DeclarationDependencies.lean
python3 Tests/review_dependencies.py /tmp/frodo-declarations.tsv
```

The Python output lists conservative private-deletion candidates, not edit instructions. Check `open private`, attributes, fixtures, and generated declarations before removing one. Private lattice instances such as `test_probability`, `haarProb`, and `wrappedFinite` can be live without explicit call sites. Public theorem names, C and IETF entry points, and attested proof boundaries are not dead because they have no internal callers. Same-type fingerprints help find duplicates but do not prove semantic equivalence.

## Shared libraries and compatibility

- `Shared/ProbCompLaws.lean` and `Shared/PMFLaws.lean` collect output-mass congruence, total-prefix elimination, independent products, and transport along equivalences. `DeferredSampling` relates its explicit finite mean to Mathlib `Finset.expect`. See [VCVIO-REUSE.md](VCVIO-REUSE.md) for the reused oracle, probability, and hardness interfaces and the differences that keep other games local.
- `FactoredFrodo` shares row-major arithmetic and uses Lean's vector, quotient-remainder, and `Fin` results. The C extraction and IETF specifications remain independent. Its Lean package has no external library dependencies.
- Lattice proofs share finite-block ranking, the quotient/product/remainder split, and the accepted-fiber equivalence. `Tests/LatticeBlockCompatibility.lean` checks rank order and both accept and reject branches by definitional equality. Shared measure-preserving, independence, and Fourier results come from Mathlib. `Tests/ModelCompatibility.lean` checks the noisy-learning adapters using the same secret and exact laws.
- Quantum proofs share the finite \(\ell^2\) lift and commutator estimates. Measured and coherent query interfaces still have separate definitions; the shared algebra does not change their query budgets or adversary models.
- Native evidence replay checks the pinned archive and applies its Lean compatibility overlay in staging. The reference C, historical evidence tarball, and solver claims are not replaced by that overlay. See the [native evidence README](FactoredFrodo/CRef_to_Lean/native-evidence/README.md) for scope and replay.
