import SecurityProofs.Quantum.Tagged.CPAFoundation
import SecurityProofs.Quantum.Tagged.AdaptiveTape
import SecurityProofs.AppendixC.Lemma4Tight

/-! Exact fixed-table interpretation of the pre-existing tagged KEM. This
uses its `encaps` and `decaps` implementations, rather than relating the
quantum games to Figure 5 or to a tag on a different final-hash input. -/
namespace Frodo.Security.QuantumTagged
open Games OracleComp OracleSpec QROM
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 5500
set_option maxHeartbeats 700000

open private Lemma4Tight.tagEval Lemma4Tight.tagHandler Lemma4Tight.tagEval_coin
  Lemma4Tight.gCall Lemma4Tight.fCall Lemma4Tight.liftCoins Lemma4Tight.tag_dec_eval
  from SecurityProofs.AppendixC.Lemma4Tight

variable {PK SK C M S R K : Type}
variable [Fintype PK] [Fintype SK] [Fintype C] [SelectableType R] [SelectableType K] [Fintype R] [Nonempty R] [Fintype K] [Nonempty K] [DecidableEq C] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]

variable [∀ j, SelectableType ((Lemma4Tight.TagOracles PK M S C R K).range j)]
  [∀ j, SelectableType ((STU.Oracles M S C R K).range j)]

/-- The fixed-table encapsulation law feeding both quantum source games. -/
theorem actual_encapsulation (P : STU.Base PK SK C M R) (pk : PK) (g : M × S → R)
    (f : CPA.Final PK M S C → K) :
    Lemma4Tight.tagEval (fun m s => g (m,s)) f ((Lemma4Tight.uTagged P).encaps pk) =
    (do let m ← STU.draw M
        let s ← STU.draw S
        let c := P.enc pk m (g (m,s))
        pure ((c,s),f (pk,m,c,s))) := by
  let G := fun (m : M) (s : S) => g (m,s)
  change Lemma4Tight.tagEval G f _ = _
  have hg (m : M) (s : S) : simulateQ (idOracle ++ₛₒ Lemma4Tight.tagHandler G f : QueryImpl _ ProbComp)
      (Lemma4Tight.gCall (PK:=PK) (C:=C) (K:=K) m s) = pure (G m s) := by
    unfold Lemma4Tight.gCall
    exact simulateQ_query (idOracle ++ₛₒ Lemma4Tight.tagHandler G f : QueryImpl _ ProbComp)
      (query (spec:=PublicOracles (Lemma4Tight.TagOracles PK M S C R K)) (Sum.inr (Sum.inl ())) (m,s))
  have hf (m : M) (ct : C×S) : simulateQ (idOracle ++ₛₒ Lemma4Tight.tagHandler G f : QueryImpl _ ProbComp)
      (Lemma4Tight.fCall pk m ct) = pure (f (pk,m,ct)) := by
    unfold Lemma4Tight.fCall
    exact simulateQ_query (idOracle ++ₛₒ Lemma4Tight.tagHandler G f : QueryImpl _ ProbComp)
      (query (spec:=PublicOracles (Lemma4Tight.TagOracles PK M S C R K)) (Sum.inr (Sum.inr ())) (pk,m,ct))
  have hc1 := Lemma4Tight.tagEval_coin G f (STU.draw M)
  have hc2 := Lemma4Tight.tagEval_coin G f (STU.draw S)
  unfold Lemma4Tight.tagEval at hc1 hc2 ⊢
  unfold Lemma4Tight.uTagged Lemma4Tight.stTagged
  simp only [PKE.enc,simulateQ_bind,simulateQ_pure,hc1,hc2,hg,hf,bind_assoc,pure_bind,Function.comp_def,G]

/-- The adaptive source computes the actual selected key, including use of
its uniform secret fallback message. Refusal is handled by its receiver-local
history layer and is not part of the base KEM. -/
theorem actual_decapsulation (P : STU.Base PK SK C M R) (key : Tagged.Adaptive.Key PK SK M)
    (g : M × S → R) (f : CPA.Final PK M S C → K) (ct : C × S) :
    Lemma4Tight.tagEval (fun m s => g (m,s)) f
      ((Lemma4Tight.uTagged P).decaps ((key.sk,key.pk),key.fallback) ct) =
      pure (f (Tagged.Adaptive.decapAddr P g key ct)) :=
  Lemma4Tight.tag_dec_eval P _ f key.pk key.sk key.fallback ct

end
end Frodo.Security.QuantumTagged
