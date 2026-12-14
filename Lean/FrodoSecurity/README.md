# FrodoKEM security proofs

Start with the [annotated published paper](../FrodoKEM-annotated-claims.pdf). Select a highlighted statement to open its verification note, which identifies the checked result, any change of scope, and the corresponding Lean declarations. [SECURITY-CLAIMS.md](SECURITY-CLAIMS.md) indexes the corresponding Lean declarations; [VerificationNotes](../VerificationNotes/README.md) contains the typesetting source and PDF rebuild instructions.

[GHS25 in Lean](../GHS25/README.md) compares the [published and verified bounds](../GHS25/GHS25.pdf) for Theorems 5–8. The [FrodoPKE application](../GHS25/GHS25-Frodo-LWE.pdf) specializes the quantum reduction to the three Frodo profiles.

[FrodoPaperTheorems.lean](FrodoPaperTheorems.lean) exports the five main theorems under `Frodo.Security.Paper`. To inspect the classical and quantum multi-user Figure 5 statements:

```lean
import FrodoPaperTheorems

#check Frodo.Security.Paper.Theorem1.many
#check Frodo.Security.Paper.Theorem2.multi_ext_to_lwe
```

The [chapter imports](SecurityProofs/Claims) collect the proofs and the [claims target](FrodoSecurityClaims.lean) checks the transitive axioms of the security theorems. The library-wide audit includes private and generated declarations. Both allow only `propext`, `Classical.choice`, and `Quot.sound`. Cryptographic assumptions and oracle promises appear in the statements, not as Lean axioms.

## Build

Extract the three directories into the same parent directory. See [BUILD.md](../BUILD.md) for exact pins and C replay prerequisites. `FrodoSecurity` imports the sibling [FactoredFrodo](../FactoredFrodo/README.md) package for the algorithms, byte formats and C refinements, and [VCVioCore](../VCVioCore/ATTRIBUTION.md) for the oracle model. The `lean-toolchain` files pin Lean 4.36.0. The [manifest](lake-manifest.json) pins Mathlib v4.36.0 and its dependencies.

```sh
cd FactoredFrodo
sh check.sh
cd ../FrodoSecurity
lake exe cache get
lake build FrodoSecurityClaims
lake env lean Tests/AuditAllDeclarations.lean
```

To reproduce the numerical tables and the one-key failure bounds, run these commands in `FrodoSecurity`:

```sh
python3 Numerics/CheckedNumerics.py
python3 Numerics/FailureBounds.py --python
```
