# Replay the native helper analyses

The public Lean refinements run the extracted caller with concrete helper semantics. This companion replays independent checks connecting those helpers to the patched C bodies. No second project or C checkout is needed. From the **Lean package root**:

```sh
python3 CRef_to_Lean/native-evidence/replay.py source
python3 CRef_to_Lean/native-evidence/replay.py aes
python3 CRef_to_Lean/native-evidence/replay.py solvers
```

| Mode | Scope | Prerequisites in addition to Python 3 and Git |
| --- | --- | --- |
| `source` | Compares preprocessed C bodies across profiles; checks the sampler and CDF tables, scalar product loops, coefficient addressing, normalization, message and packing bit maps, and the generated SHAKE register/sponge/scheduling module; checks three intentional SHAKE mutations are rejected. | C11 compiler and preprocessor, pycparser, pinned Lean 4.36.0 |
| `aes` | Lowers the patched C AES-128 key schedule and two-block ECB into a byte circuit, in-place and in disjoint storage, and checks the resulting certificate against the Lean AES plan for arbitrary key/input bytes. Tests two mutations. | C11 compiler and preprocessor, pycparser, pinned Lean/Lake 4.36.0 |
| `solvers` | Runs the native matrix generator and multiplication checks, AES layers and ECB traversal, SHAKE permutation/sponge checks, decapsulation suffix, matrix and codec calculations, complete Pack/Unpack loops and round trips, and linked sampling/storage checks including negative controls. | x86-64 Linux, GCC/G++, pycparser, Lean/Lake, CBMC/goto-cc/goto-instrument 6.11.0, Frama-C 33.0 with WP and Why3 configured for Z3 4.13.3 and Alt-Ergo 2.6.5 (original environment: Lean 4.19.0) |
 
Use `all` to run the three modes in sequence. The original all-profile sampling run used the `z3` binary from `z3-solver==5.4.1.0`; set `FRODO_NOISE_Z3_BIN_DIR` to its directory to select that binary for just the noise checks. The helper READMEs record individual tool settings and commands.

**Rechecked for this distribution:** the source bindings and three SHAKE mutation controls passed. The AES run checked 4,294 joint circuit instructions, two byte tables and 64 output coordinates, and rejected both mutations. CBMC, its goto tools, Frama-C, Z3 and Alt-Ergo were unavailable here, so the `solvers` run was not repeated. The original drivers' `results.txt` files are historical logs, not fresh solver results.

## Source and inspection

[artifacts.tar.gz](artifacts.tar.gz) holds 112 original analysis scripts, harnesses, certificate ingredients, support files and historical reports from the FrodoVerifyV3 project. The [SHA-256 inventory](v3.sha256) identifies each unmodified file. The helper archive contains no second copy of the KEM specifications or the reference C trees. [replay.py](replay.py) verifies every payload hash, temporarily restores the historical `Frodo.*` import paths on local implementation and common modules, and uses the patched `../reference/` tree. It rechecks source identity before each mode. The generated AES certificate is checked by Lean; the C lowerer itself is outside the kernel.

To inspect the exact original inputs and driver instructions, or run one expensive check separately:

```sh
python3 CRef_to_Lean/native-evidence/replay.py prepare --out /tmp/frodo-helper-replay
cd /tmp/frodo-helper-replay
cat linked-matrix-c/README.md
python3 linked-matrix-c/check.py 640
```

The archive contains the original Lean 4.19.0 evidence. With this distribution's pinned Lean 4.36.0, `prepare` verifies every archived file first and then applies `native-evidence-lean436.patch` **only to the temporary staging tree**. The overlay ports the reachable-contract and matrix proofs and brings the linked AES, SHAKE and scalar-noise proof templates in sync with Lean 4.36.0; the archive and its checksum inventory are unchanged. The Lean-only checks on the staged project can be replayed without the native solvers:

```sh
lake build Frodo.KEM Frodo.LinkedMatrixExtract Frodo.ReachableContracts
lake env lean gen-c/Word.lean
lake env lean genmul-c/Contract.lean
python3 sponge-c/profiles.py check-lean
```

The output directory in `prepare` must not already exist. Staging alone does not execute native analyses. Read [SOURCE.md](../SOURCE.md) for the pin, patch, ABI assumptions and the scope of the functional theorem.
