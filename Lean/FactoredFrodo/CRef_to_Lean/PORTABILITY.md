# The source changes

The shipped scalar source is in `reference/`. Running `python3 check-source.py` here verifies all 48 files, reconstructs the original upstream tree by reversing the patch, checks its SHA-256 inventory and reapplies the patch.

| Source | Change and rationale |
| --- | --- |
| Both `src/frodo_macrify_reference.c` files | The scalar SHAKE matrix generator now writes the row's low eight bits to byte 0 and its next eight bits to byte 1. This gives the input `LE16(row) || seedA` for every legal row without forming a word pointer into the byte array. |
| Both `src/frodo_macrify.c` files | The optimized SHAKE variants use the same explicit byte encoding for each parallel row. The optimized generator initializes its output from the error matrix with a byte copy between separate arrays. This removes a second type-punning access that copied pairs of 16-bit coefficients via 32-bit pointers. |
| Standard `src/kem.c` and ephemeral `src/ekem.c` | Decapsulation keeps the stored-secret pointer byte-typed and assembles each unsigned 16-bit coefficient as `lo \| ((uint32_t)hi << 8)`. The read works for a secret key starting at any byte address. |
| Both `src/frodo_macrify.h` files, their scalar and optimized implementations, and the two API callers | `frodo_key_encode` accepts a byte input and `frodo_key_decode` accepts a byte output. Coefficient arrays retain their 16-bit type. The public KEM ABI and wire formats are preserved. |
| `common/aes/aes_c.c` | The AES-128 and AES-256 per-block wrappers skip the initial 16-byte copy when input and output pointers are identical. Distinct blocks passed to this backend must have disjoint extents. The Frodo scalar matrix generator uses identical input and output. The matrix generator uses AES-128. The [separate AES circuit certificate](native-evidence/README.md) covers AES-128. |

The reference proofs target the scalar `_REFERENCE_` build on little-endian x86-64 Linux, with 8-bit bytes, 16-bit short, 32-bit int, and the target's signed conversion and shift rules. Public buffers are valid, have their documented lengths and occupy separate storage. The entropy tape models both successful and failed draws. The proof assumes sufficient stack for the scalar matrices and a single thread for the bundled AES implementation's file-static state pointer. The largest A array alone occupies 3,612,672 bytes. The optimized generators also change in the patch, but they are outside this scalar refinement.

[C11 draft N1570](https://www.open-std.org/jtc1/sc22/wg14/www/docs/n1570.pdf) describes pointer alignment in §6.3.2.3, effective types and character accesses in §6.5, and memcpy in §7.24.2.1.
