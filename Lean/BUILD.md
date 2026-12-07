# FrodoKEM verification: toolchain and replay

- Lean `leanprover/lean4:v4.36.0`, commit `611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9`.
- Mathlib `v4.36.0`, commit `fc4f59e577feb1a4956671bc04ac18aaaf8cd842`.
- `VCVioCore` vendors the needed legacy runtime and selected compatible definitions. See [upstream attribution](VCVioCore/ATTRIBUTION.md) and the [reuse map](VCVIO-REUSE.md) for the exact pins and interfaces.

Keep `FactoredFrodo`, `FrodoSecurity`, and `VCVioCore` as siblings. With Lean 4.36.0 active:

```sh
(cd FactoredFrodo && sh check.sh)
cd FrodoSecurity
lake exe cache get
lake build FrodoSecurityClaims
lake env lean Tests/AuditAllDeclarations.lean
lake env lean Tests/LatticeBlockCompatibility.lean
lake env lean Tests/ModelCompatibility.lean
python3 Numerics/CheckedNumerics.py
python3 Numerics/FailureBounds.py --python
```

The claims target checks 10,160 security theorems. The broader audit checks 30,745 declarations in 982 library modules. Both allow only `propext`, `Classical.choice`, and `Quot.sound`. The two numerical scripts use arithmetic checks for the stated inputs, not cryptographic attack-cost lower bounds.

C extraction replay also needs Python, `pycparser`, Git, and a C preprocessor. The checked setup used `pycparser==2.23` and a wrapper around `zig cc` 0.15.2 on x86-64 Linux. For native scalar tests with a system compiler, see [FactoredFrodo/README.md](FactoredFrodo/README.md). The [native evidence replay](FactoredFrodo/CRef_to_Lean/native-evidence/README.md) has separate prerequisites for its Lean checks and external solvers. The archive contains source and evidence, not `.lake` outputs or Python caches.

For the actual hypotheses and game bounds, start with the [annotated paper](FrodoKEM-annotated-claims.pdf) or the [Lean claim index](FrodoSecurity/SECURITY-CLAIMS.md). To regenerate the PDF, see [VerificationNotes](VerificationNotes/README.md).
