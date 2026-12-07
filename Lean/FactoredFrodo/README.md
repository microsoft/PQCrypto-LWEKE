# FrodoKEM from scalar C to the algebraic scheme

This Lean 4.36.0 package proves two refinements for all twelve profiles, covering dimensions 640, 976 and 1344, standard and ephemeral operation, and AES and SHAKE matrix generation. Its byte-level target is the June 22, 2026 Internet-Draft. [draft-longa-cfrg-frodokem-03](https://datatracker.ietf.org/doc/draft-longa-cfrg-frodokem/03/)

| Layer | Definition or proof |
|---|---|
| Algebraic FrodoKEM | Ring-valued matrices, PKE and KEM equations, with typed operations for sampling, matrix generation, encoding and hashes. [AlgebraicFrodoKEM.lean](AlgebraicFrodoKEM.lean) |
| IETF algorithms | Fixed-length byte strings, §6 helpers and §7 key generation, encapsulation and decapsulation. [IetfFrodoKEM.lean](IetfFrodoKEM.lean) |
| IETF refines algebraic FrodoKEM | `Frodo.AlgebraicIetf.keygen_refines`, `encaps_refines` and `decaps_refines` interpret the bytes and instantiate the algebraic operations. [AlgebraicIetfRefinement.lean](AlgebraicIetfRefinement.lean) |
| Patched scalar C | One copy of the patched source, the reversible portability patch, the extractor, its emitted instructions, their interpreter, and helper semantics. [Source and extraction](CRef_to_Lean/SOURCE.md) · [Caller contracts](CRef_to_Lean/ReferenceAPI.lean) |
| C refines IETF | `Frodo.CRefIetfRefinement.keygen`, `encaps` and `decaps` compare status and output buffers with the draft byte for byte. [CRefIetfRefinement.lean](CRefIetfRefinement.lean) |
| Composed result | `Frodo.EndToEnd.keygen`, `encaps` and `decaps` relate the extracted program to the algebraic algorithms. [FactoredFrodo.lean](FactoredFrodo.lean) |

Key generation and encapsulation compare runs on the same successful entropy draws. Encapsulation accepts every public key of the prescribed size. Decapsulation accepts independently supplied ciphertext and secret-key bytes and covers the fallback branch. The audit also checks entropy failures and the combined ephemeral key-generation and encapsulation call. All stored secret bytes are checked by the C-to-IETF proof. Interpreting a secret coefficient modulo $q$ discards its high bit in the 640 profiles. Public keys and ciphertexts round-trip exactly.

The algebraic correctness proof gives the noise identity $C-B'S=\operatorname{Encode}(\mu)+S'E+E''-E'S$ and honest KEM agreement when decoding recovers the message. [Algebraic correctness](Proofs/AlgebraicCorrectness.lean)

## Replay

The Lean package has no external Lean dependencies. Run the proof audit, byte fixtures, import audit, source reconstruction, and extraction checks with Python 3.9+, pycparser, Git and a C preprocessor:

```sh
sh check.sh
```

For the native regression on x86-64 Linux, run:

```sh
python3 CRef_to_Lean/kat/compare.py --all --cc gcc --check-alignment
```

The native test uses the first upstream vector for each profile. The Lean theorem covers the extracted scalar callers with concrete helper semantics. The extraction frontend, native-helper correspondence, ABI, and buffer assumptions define its connection to the upstream C code. Whole-compiler correctness and timing are outside its scope. [Proof boundary](CRef_to_Lean/SOURCE.md) · [Native helper evidence](CRef_to_Lean/native-evidence/README.md)
