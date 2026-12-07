import FactoredFrodo
import CRef_to_Lean.ReferenceWrapper
import Proofs.AlgebraicCorrectness
import Lean.Util.CollectAxioms
import Lean.Elab.Command

/-! Audit the six refinement theorems, their three compositions, conditional algebraic
agreement, the entropy-failure behavior, and the combined ephemeral wrapper. Reject all other axioms transitively,
including `sorryAx`. Quoted declarations must resolve, so renaming or removing a
theorem cannot silently weaken the audit. -/
run_cmd do
  let allowed := #[``propext, ``Classical.choice, ``Quot.sound]
  let claims := #[``Frodo.AlgebraicIetf.keygen_refines,
    ``Frodo.AlgebraicIetf.encaps_refines, ``Frodo.AlgebraicIetf.decaps_refines,
    ``Frodo.CRefIetfRefinement.keygen, ``Frodo.CRefIetfRefinement.encaps,
    ``Frodo.CRefIetfRefinement.decaps, ``Frodo.EndToEnd.keygen,
    ``Frodo.EndToEnd.encaps, ``Frodo.EndToEnd.decaps, ``Frodo.Algebraic.honest_agreement,
    ``Frodo.KEM.Caller.Heap.reference_failure, ``Frodo.KEM.Caller.Heap.reference_keypair_enc]
  for claim in claims do
    unless (← Lean.getConstInfo claim).isTheorem do
      throwError "{claim} is not a theorem"
    let actual ← Lean.collectAxioms claim
    for ax in actual do
      unless allowed.contains ax do throwError "{claim} depends on forbidden axiom {ax}"
    Lean.logInfo m!"{claim}: {actual.toList}"
