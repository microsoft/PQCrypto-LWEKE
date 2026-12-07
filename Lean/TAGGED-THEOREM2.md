# Theorem 2 for the key-tagged modification

This supplement concerns `Lemma4Tight.uTagged`, the GHS25 tagged implicit-rejection construction used in the modified Theorem 1 in §7.1.1, not the printed Figure 5 or the IETF transform. It uses a shared, untagged `G(m,salt)` for encryption coins and `F(pk,m,(c,salt))` for the final key. Failed checked decryption uses the user's secret fallback **message**, not a derived prekey. `QuantumTagged.actual_encapsulation` and `QuantumTagged.actual_decapsulation` give the fixed-table laws of the existing algorithms.

## Joint depth-sensitive QROM CPA

`QuantumTagged.CPA.theoremtwo_cpa` bounds the absolute real-versus-random acceptance gap by

\[
2\sqrt{D\left(\epsilon_{\rm CPA}+\frac{4Q\eta}{|\mathcal M|}+\frac{\binom{N}{\eta+1}}{|\mathcal S|^\eta}\right)}
+\frac{\binom{N}{2}}{|\mathcal M|\,|\mathcal S|},\qquad N=n_u\,n_c.
\]

The initial CPA formulation gives the attacker all challenge replies before its first public layer, with no decapsulation. The hidden branch bit is shared across all users and slots. The public interface is a coherent sum of the G and F ports; F accepts all public keys as addresses, not only registered keys. Classical measurement outcomes may determine later gates and batches. `D` is the number of public oracle layers, and `Q` the total number of active lanes at **either** port along a path, not circuit running time. `epsilon_CPA` is one multi-instance left-right PKE event gap, not a sum over user or slot guesses. Its verifier submits a pair `(m_i, dummy)` at each slot and uses no secret key. The notation is an event gap throughout; if expressing the same total IND game as advantage over random guessing, the normalized quantity is twice that advantage.

Whole-table swaps agree exactly off the prospective challenge coordinates. Both programmed branches compare to one ordinary reference on the union of marks, enlarged to every typed address with a matching `(m,salt)`. If all prospective pairs are distinct, so are the F addresses, including when registered public keys coincide. Repeated pairs are charged once for the branch gap. In the ideal PKE branch only the salts, not the messages, influence the controller's inputs, so a salt bucket of size at most `eta` supplies at most `eta` possible marks at an address. This is why the blinding term has no user or target multiplier. `theoremtwo_salted_eq4` takes `eta = 5` and `N² ≤ |S|`, giving `20Q/|M| + 1/|S|²` inside the square root. The general theorem also permits a singleton salt type with its explicit collision/occupancy terms; the salted cap specializes to at most one slot in that case.

`QuantumTagged.CPA.Matrix.theoremtwo_matrix` replaces `epsilon_CPA` under the square root by one column-matrix and one row-matrix LWE advantage, each with coefficient one. It uses independent uniform public designs and exact Table 3 noise in the algebraic Frodo PKE. Uniform LWE rows mask every encoded message in the ideal monitor distribution. This is not a fixed-Gen/seeded-matrix transition, a claim about shared seeded expansion, or a claim about concrete AES/SHAKE. These are finite probability/quantum-controller theorems, not a certification of gate count or reduction time. They specialize to one user/one target, one user/many targets, and many users/many targets.

## Adaptive CCA components and remaining gap

`Tagged.Adaptive.game` samples actual base key pairs and independent fallback messages; it includes adaptive classical issuance and decapsulation interleaved with coherent G/F layers and coarse measurements. An over-cap challenge aborts; a decap request is refused only if the requested context was already issued **for that receiver**. Duplicate keys and legitimate pre-issuance requests remain in the game.

`mean_taped_eq_fresh`, `source_eq_raw`, `mean_final_program`, and `mean_joint_program` verify the tape and table laws without assuming silence before issuance. `no_replay_after_record` rules out a decapsulation read of an issued final F address when the requester is its issuing receiver or has a different public key. It does not rule out earlier requests, duplicate public keys, or cross-user reads of an untagged G row. `Tagged.SimReply.legalNode_score` verifies that the local compressed simulator branches pass only the key to the continuation, charging one decapsulation, and retains the possibility of an installed G cell matching under another receiver's encryption key.

`Tagged.Adaptive.game_gap_by_honestHit` proves a genuine adaptive CCA gap of at most `2√((D+q_D) E[honestHit])` plus the same **single** prospective birthday term. It compiles one honest reference controller, uses one cost per public batch and per permitted decapsulation, and verifies exact score equality in both worlds. Its private stop marks account for both the actual secret-decoded G address and the selected reference F address; the continuation receives only a key. The hit is still evaluated with honest secret keys, so this theorem is **not** an adaptive CCA-to-CPA or LWE reduction.

An end-to-end adaptive CCA-to-CPA/LWE bound still needs the whole-controller real-to-extracted simulation, its correctness and extraction losses, and a blind secret-key-free bound on the resulting joint reference hit. No such full reduction or unchanged Eq. (5) is claimed. The Figure 5 Lean exports and the original journal pages are unchanged. The [theorem comparison matrix](FrodoKEM-annotated-claims.pdf#page=56) puts the tagged and Figure 5 proofs side by side.

## Replay

Use the sibling packages and their existing Lean and Mathlib 4.36.0 pins. From `FrodoSecurity/`:

```sh
lake build FrodoSecurityClaims
lake env lean Tests/AuditAllDeclarations.lean
```

The claims target requires the new endpoint theorems by name and checks transitive axioms; the exhaustive audit includes all new Tagged modules, including their private definitions and theorems. The allowlist is `propext`, `Classical.choice`, `Quot.sound`.
