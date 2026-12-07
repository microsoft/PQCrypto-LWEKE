# Which C program does the proof cover?

The target is the scalar `_REFERENCE_` build of [microsoft/PQCrypto-LWEKE, commit e1edeb3af1fae0d5727683bd2f5465280ec2437a](https://github.com/microsoft/PQCrypto-LWEKE/commit/e1edeb3af1fae0d5727683bd2f5465280ec2437a), plus the [portability patch](FrodoKEM-portability.patch). The patched C tree, its MIT license, the reversible patch and both SHA-256 inventories are included here. The patch changes nine of the 48 files; its SHA-256 is `d54f315048fee3c189dd705cee5af1d020cfe599115f86e96cf91fbe77453a30`. [PORTABILITY.md](PORTABILITY.md) explains the individual changes.

## Reproduce the source-to-model check

Run from the **top of the Lean package**, with Python 3, pycparser, Git, and a C preprocessor (`cc`, or set `CC`):

```sh
python3 CRef_to_Lean/check-source.py
python3 CRef_to_Lean/caller-heap/extract.py
python3 CRef_to_Lean/api-c/wrapper.py
```

The first command verifies the shipped tree, reverses the patch in a temporary directory, checks every reconstructed upstream byte against its manifest, and reapplies the patch. The pinned revision supplies the upstream provenance. The second preprocesses all twelve translation-unit configurations and reflects the three C caller bodies into byte-object instructions. Key generation and encapsulation each have success and entropy-failure paths; decapsulation has one caller path whose helper operations implement selection. The script compares the full generated text for these 60 paths against [CallerHeapPrograms.lean](CallerHeapPrograms.lean). The third command compares all six ephemeral combined-entry-point wrappers against [WrapperCode.lean](WrapperCode.lean). Neither extraction command writes Lean source unless passed `--write`.

All 48 reconstructed files match the Git blob IDs at the pinned upstream commit. To repeat that independent comparison, copy `reference/` to a temporary directory, run `git apply --reverse` there with the bundled patch, and compare the Git blob IDs of the reconstructed files to that commit.

## Run the compiled scalar C against test vectors

On x86-64 Linux with GCC, run this from the top of the Lean package:

```sh
python3 CRef_to_Lean/kat/compare.py --all --cc gcc --check-alignment
```

This compiles the patched source with its bundled AES and SHAKE, then tests the first upstream known-answer record for each of the twelve profiles with both aligned and odd-address buffers. It checks the public and secret keys, ciphertext, and shared secret against recorded upstream digests. It also checks valid decapsulation, the shared secret returned for a modified ciphertext, and error status when either entropy draw fails. For level 640 it toggles the redundant high bit of every stored secret coefficient and checks that valid decapsulation is unchanged. These native tests are finite regression checks; the Lean refinement theorems quantify over all fixed-length inputs.

The [vector manifest](kat/count0.json) includes the upstream response paths, seeds, deterministic entropy draws, and expected SHA-256 digests. With a full checkout of the pinned upstream commit, run `python3 CRef_to_Lean/kat/extract.py /path/to/PQCrypto-LWEKE` and compare its output with the manifest to check its provenance independently.

## Where the proof starts and ends

[CallerHeap.lean](CallerHeap.lean) defines `execute` and the semantics of addressed reads, copies, writes, zeroing, and helper calls. [CallerHeapProof.lean](CallerHeapProof.lean) proves `source_heap_execution`, replaying those instructions; [CallerHeapBounds.lean](CallerHeapBounds.lean) proves that checked execution succeeds for each extracted path and every object keeps its size. Both theorems concern the Lean interpreter.

[ReferenceAPI.lean](ReferenceAPI.lean) supplies a concrete interpretation of the reached helper operations and proves output-byte equations, status codes, and the effect of entropy failure on the public buffers. The proof works for arbitrary initial contents and independently supplied keys and ciphertexts of the specified byte lengths. A successful random draw is an explicit input. [ReferenceWrapper.lean](ReferenceWrapper.lean) treats the combined ephemeral API, including failure of either draw. The functions in [KEM.lean](KEM.lean) are intermediate byte expressions used by these implementation proofs. The public statement of draft-03 is [IetfFrodoKEM.lean](../IetfFrodoKEM.lean); [CRefIetfRefinement.lean](../CRefIetfRefinement.lean) is the bridge to that statement. The C model does not import the IETF or algebraic specification.

The Python frontend is a reviewed translation of a restricted C subset, not a verified full-C semantics. It records helper names and byte ranges; it does not translate complete AES, SHAKE, sampling, matrix, or codec function bodies into caller instructions. Relating the Lean helper summaries to those native bodies also uses separate C-body analyses and circuit certificates. The [supplemental native evidence](native-evidence/README.md) contains their replay drivers and records which were rerun for this package. The three source-to-model commands above do not rerun these analyses.

For execution as C, the assumed target is little-endian x86-64 Linux with the selected scalar ABI and its signed conversion and shift rules. Public buffers are valid, have the specified lengths and are disjoint; stack space must suffice for the scalar matrices, and the bundled AES implementation must run sequentially. The proof establishes functional output agreement for the extracted program. It does not verify a compiler, machine-code execution, entropy quality, timing behavior, or a cryptographic security or failure-probability bound.
