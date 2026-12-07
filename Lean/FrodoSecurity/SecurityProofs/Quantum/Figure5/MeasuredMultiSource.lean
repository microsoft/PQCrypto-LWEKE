import SecurityProofs.Quantum.Figure5.MeasuredMulti
import SecurityProofs.Quantum.Figure5.MeasuredPublic
import SecurityProofs.Quantum.SlotEvaluation

/-! Optional interoperability with the existing Figure 4 quantum controller.
The compiler embeds the finite measured syntax into that controller and proves
that replacing fresh draws with a private uniform challenge tape is exact.
No localization or hybrid over users or slots is used. -/
namespace Frodo.Security.Figure5MeasuredMulti
open Frodo Games OracleSpec OracleComp Figure5Profile Figure5QuantumCPA QuantumPuncture
open QuantumDecapInstrument.Sequence Figure5Expansion Figure5MixtureSecurity SHAKEMatrix
open Figure5MeasuredCCA (Cipher Setup)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option maxRecDepth 7000
set_option maxHeartbeats 1500000
set_option linter.unusedSectionVars false

open private Figure5MeasuredMulti.forSlot Figure5MeasuredMulti.zeroSlot
  from SecurityProofs.Quantum.Figure5.MeasuredMulti
open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure
  from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private Figure5MeasuredCCA.avg_pair from SecurityProofs.Quantum.Figure5.MeasuredPublic

variable {p : Profile} {Z : Type} [Fintype Z] {u cap : ℕ}

private abbrev Address (u cap : ℕ) := Fin u × Fin cap
private abbrev FlatTape (p : Profile) (u cap : ℕ) := Address u cap → SlotCoins p

private theorem mean_read {I V : Type} [Fintype I] [DecidableEq I] [Fintype V] [Nonempty V]
    (x : I) (k : (I → V) → V → ℝ) :
    mean (flat (I → V)) (fun t => k t (t x)) =
      mean (flat V) (fun v => mean (flat (I → V)) (fun t => k (Function.update t x v) v)) := by
  have e := congrArg (fun D : PMF ((I → V) × V) => mean D (fun o => k o.1 o.2))
    (Figure5FreshMatrixOracle.program x (fun t v => PMF.pure (t,v)))
  change mean ((flat (I → V)).bind _) _ = mean ((flat V).bind _) _ at e
  simpa only [Figure5QuantumCPA.mean_bind,Figure5QuantumCPA.mean_pure] using e

private theorem record_mono (hist : History p u cap) (j i : Fin u) (ct : Cipher p) (room) :
    (hist.entries i).length ≤ ((hist.record j ct room).entries i).length := by
  by_cases eq : i = j
  · subst i; simp
  · rw [Hist.record_other _ _ _ _ _ eq]

/-- An already used coordinate can never affect a later adaptive continuation.
The proof compares only the still available tails of the two tapes. -/
theorem direct_agrees (pr : Ietf.Primitives) (ks : Fin u → Key p) (g : G₁ p) (h : G₂ p) (f : F p)
    (real : Bool) (P : Program p Z u) (hist : History p u cap) (ψ : State Z)
    (s t : Tape p u cap) (agree : ∀ j i, (hist.entries j).length ≤ i.val → s j i = t j i) :
    direct pr ⟨ks,s,g,f⟩ real h P hist ψ = direct pr ⟨ks,t,g,f⟩ real h P hist ψ := by
  induction P generalizing hist ψ with
  | done | abort => rfl
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => exact ih _ _ agree
  | observe L k ih =>
    simp only [direct]
    exact Finset.sum_congr rfl (fun o _ => ih o _ _ agree)
  | decap j ct k ih =>
    simp only [direct]
    split
    · exact ih none _ _ agree
    · exact ih _ _ _ agree
  | challenge j k ih =>
    by_cases room : (hist.entries j).length < cap
    · simp only [direct,dif_pos room,Config.slot]
      rw [agree j ⟨(hist.entries j).length,room⟩ (by exact le_rfl)]
      apply ih
      intro i l later
      exact agree i l ((record_mono hist j i _ room).trans later)
    · simp only [direct,dif_neg room]

private theorem replace_used (pr : Ietf.Primitives) (ks : Fin u → Key p) (g : G₁ p) (h : G₂ p) (f : F p)
    (real : Bool) (P : Program p Z u) (hist : History p u cap) (ψ : State Z)
    (j : Fin u) (ct : Cipher p) (room : (hist.entries j).length < cap)
    (ts : FlatTape p u cap) (v : SlotCoins p) :
    let x : Address u cap := (j,⟨(hist.entries j).length,room⟩)
    direct pr ⟨ks,fun i l => Function.update ts x v (i,l),g,f⟩ real h P (hist.record j ct room) ψ =
      direct pr ⟨ks,fun i l => ts (i,l),g,f⟩ real h P (hist.record j ct room) ψ := by
  intro x
  apply direct_agrees
  intro i l later
  apply Function.update_of_ne
  intro eq
  have e₁ : i = j := congrArg Prod.fst eq
  have e₂ : l.val = (hist.entries j).length := congrArg (fun y : Address u cap => y.2.val) eq
  subst i
  rw [Hist.record_self,List.length_cons] at later
  omega

private abbrev Source (p : Profile) (Z : Type) [Fintype Z] (u : ℕ) := QuantumMultiSource.Source p Z u
private abbrev QKeys (p : Profile) (u : ℕ) := Fin u → Pub p × Key p

private def askPublic (op : QuantumMultiSource.Op) (x : (QuantumMultiSource.spec p Z).domain op) :
    OracleComp (Source p Z u) ((QuantumMultiSource.spec p Z).range op) :=
  Figure5UserHybrid.ask (O:=Source p Z u) (.inl (.inr op)) x

/-- Forward only the common public ports; the final basis measurement computes
exactly the raw Boolean accepting event. -/
def encode : Program p Z u → OracleComp (Source p Z u) Bool
  | .done E => askPublic .observe id >>= fun o => pure (decide (o ∈ E))
  | .abort => failure
  | .gate U t => askPublic .gate U >>= fun _ => encode t
  | .g1 P t => askPublic .g1 P >>= fun _ => encode t
  | .g2 P t => askPublic .g2 P >>= fun _ => encode t
  | .finalHash P t => askPublic .finalHash P >>= fun _ => encode t
  | .observe L t => askPublic .observe L >>= fun o => encode (t o)
  | .challenge j t => Figure5UserHybrid.ask (O:=Source p Z u) (.inr (.inl ())) j >>= fun e => encode (t e)
  | .decap j ct t => Figure5UserHybrid.ask (O:=Source p Z u) (.inr (.inr ())) (j,ct) >>= fun k => encode (t k)

private def ctorRun (pr : Ietf.Primitives) (ks : QKeys p u) (b : Bool)
    (A : OracleComp (Source p Z u) Bool) (hist : History p u cap) :
    PublicComp (QuantumMultiSource.spec p Z) Bool :=
  Figure5UserHybrid.run (QuantumMultiSource.scheme pr) ks (fun _ => b) A hist

private theorem ctor_pure (pr : Ietf.Primitives) (ks : QKeys p u) (b : Bool)
    (hist : History p u cap) (v : Bool) :
    ctorRun (Z:=Z) pr ks b (pure v) hist = pure v := rfl

private theorem score_public (pr : Ietf.Primitives) (ks : QKeys p u) (b : Bool)
    (hist : History p u cap) (g : G₁ p) (h : G₂ p) (f : F p) (op : QuantumMultiSource.Op)
    (x : (QuantumMultiSource.spec p Z).domain op)
    (k : (QuantumMultiSource.spec p Z).range op → OracleComp (Source p Z u) Bool) :
    QuantumMultiSource.run g h f (ctorRun pr ks b (askPublic op x >>= k) hist) QuantumMultiSource.initialScore =
      QuantumMultiSource.step g h f op x (fun y =>
        QuantumMultiSource.run g h f (ctorRun pr ks b (k y) hist) QuantumMultiSource.initialScore) := by
  cases op <;> rfl

private theorem run_challenge (pr : Ietf.Primitives) (ks : QKeys p u) (b : Bool) (hist : History p u cap)
    (j : Fin u) (k : Cipher p × Field p → OracleComp (Source p Z u) Bool) :
    ctorRun pr ks b (Figure5UserHybrid.ask (O:=Source p Z u) (.inr (.inl ())) j >>= k) hist =
      if room : (hist.entries j).length < cap then
        Figure5UserHybrid.row (QuantumMultiSource.scheme pr) (ks j).1 b >>= fun e =>
          ctorRun pr ks b (k e) (hist.record j e.1 room)
      else failure := rfl

private theorem run_decap (pr : Ietf.Primitives) (ks : QKeys p u) (b : Bool) (hist : History p u cap)
    (j : Fin u) (ct : Cipher p) (k : Option (Field p) → OracleComp (Source p Z u) Bool) :
    ctorRun pr ks b (Figure5UserHybrid.ask (O:=Source p Z u) (.inr (.inr ())) (j,ct) >>= k) hist =
      allowedDecaps (QuantumMultiSource.scheme pr) (fun i => (ks i).2) hist j ct >>= fun v =>
        ctorRun pr ks b (k v) hist := rfl

private theorem measure_done (E : Finset Z) (ψ : State Z) :
    (∑ o : Z, QuantumMultiSource.initialScore (@decide (o ∈ E) (Classical.propDecidable _))
      (QuantumDecapInstrument.MeasNoRecord.project id ψ o)) = QROM.acceptMass E ψ := by
  have diag (o : Z) : ‖QuantumDecapInstrument.MeasNoRecord.project id ψ o‖^2 = ‖ψ o‖^2 := by
    rw [PiLp.norm_sq_eq_of_L2]
    simp [QuantumDecapInstrument.MeasNoRecord.project,apply_ite]
  unfold QROM.acceptMass
  rw [←Finset.univ_inter E,←Finset.sum_ite_mem]
  apply Finset.sum_congr rfl
  intro o _
  by_cases eq : o ∈ E <;> simp [QuantumMultiSource.initialScore,eq,diag]

private theorem row_score (pr : Ietf.Primitives) (key : Key p) (g : G₁ p) (h : G₂ p) (f : F p)
    (real : Bool) (E : Cipher p × Field p → State Z → ℝ) (ψ : State Z) :
    QuantumMultiSource.run g h f (Figure5UserHybrid.row (QuantumMultiSource.scheme pr) key.1 (!real)) E ψ =
      mean (flat (SlotCoins p)) (fun v => E (challengeReply pr (Figure5MeasuredMulti.forSlot key g f v) real h) ψ) := by
  rw [Figure5MeasuredCCA.avg_pair]
  simp_rw [Figure5MeasuredCCA.avg_pair (I:=Salt p) (J:=Field p)]
  unfold Figure5UserHybrid.row QuantumMultiSource.scheme
  simp only [QuantumMultiSource.run_bind,QuantumMultiSource.run_uniform]
  apply congrArg (mean (flat (Field p))); funext m
  apply congrArg (mean (flat (Salt p))); funext s
  let row := Figure5MeasuredMulti.forSlot key g f (m,s,(Figure5MeasuredMulti.zeroSlot p).2.2)
  rw [show QuantumMultiSource.run g h f (QuantumMultiSource.encapsAt pr key.1 m s) _ = _ from
    QuantumMultiSource.encaps_semantics pr row h _]
  simp only [QuantumMultiSource.run_uniform,QuantumMultiSource.run_pure]
  cases real <;> rfl

/-- At each enabled challenge, disintegrate the product tape at its next
coordinate. The updated coordinate is already spent in every continuation.
This is a sampling identity, not a change to any challenge's hidden bit. -/
private theorem presampled_run (pr : Ietf.Primitives) (ks : Fin u → Key p) (g : G₁ p) (h : G₂ p) (f : F p)
    (real : Bool) (P : Program p Z u) (hist : History p u cap) (ψ : State Z) :
    mean (flat (FlatTape p u cap)) (fun ts => direct pr ⟨ks,fun j i => ts (j,i),g,f⟩ real h P hist ψ) =
      QuantumMultiSource.run g h f (ctorRun pr (fun j => ((ks j).1,ks j)) (!real) (encode P) hist)
        QuantumMultiSource.initialScore ψ := by
  induction P generalizing hist ψ with
  | done E =>
    simp only [encode,direct,const_mean]
    erw [score_public pr (fun j => ((ks j).1,ks j)) (!real) hist g h f .observe id
      (fun o => pure (decide (o ∈ E)))]
    simp only [QuantumMultiSource.step,ctor_pure,QuantumMultiSource.run_pure]
    exact (measure_done E ψ).symm
  | abort => exact const_mean _ _
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih =>
    simp only [encode,direct,score_public,QuantumMultiSource.step]
    exact ih _ _
  | observe L k ih =>
    simp only [encode,direct,score_public,QuantumMultiSource.step,mean_sum]
    apply Finset.sum_congr rfl
    intro o _
    exact ih o _ _
  | decap j ct k ih =>
    simp only [encode,direct]
    erw [run_decap pr (fun j => ((ks j).1,ks j)) (!real) hist j ct (fun v => encode (k v))]
    rw [QuantumMultiSource.run_bind]
    unfold allowedDecaps
    by_cases eq : ct ∈ hist.entries j
    · simp only [if_pos eq,QuantumMultiSource.run_pure]
      exact ih none _ _
    · simp only [if_neg eq]
      rw [show (some <$> (QuantumMultiSource.scheme (p:=p) (Z:=Z) pr).decaps (ks j) ct) =
        (QuantumMultiSource.decapsAt pr (ks j) ct >>= fun y => pure (some y)) by simp [QuantumMultiSource.scheme]]
      rw [QuantumMultiSource.run_bind,QuantumMultiSource.decaps_semantics]
      exact ih _ _ _
  | challenge j k ih =>
    simp only [encode,direct]
    erw [run_challenge pr (fun j => ((ks j).1,ks j)) (!real) hist j (fun e => encode (k e))]
    by_cases room : (hist.entries j).length < cap
    · simp only [dif_pos room,QuantumMultiSource.run_bind,Config.slot]
      rw [row_score pr (ks j) g h f real]
      let x : Address u cap := (j,⟨(hist.entries j).length,room⟩)
      let e := fun v => challengeReply pr (Figure5MeasuredMulti.forSlot (ks j) g f v) real h
      let K := fun (ts : FlatTape p u cap) v =>
        direct pr ⟨ks,fun i l => ts (i,l),g,f⟩ real h (k (e v)) (hist.record j (e v).1 room) ψ
      change mean (flat (FlatTape p u cap)) (fun ts => K ts (ts x)) = _
      rw [mean_read x K]
      apply congrArg (mean (flat (SlotCoins p)))
      funext v
      trans mean (flat (FlatTape p u cap)) (fun ts => K ts v)
      · apply congrArg (mean (flat (FlatTape p u cap)))
        funext ts
        exact replace_used pr ks g h f real (k (e v)) hist ψ j (e v).1 room ts v
      · exact ih (e v) _ _
    · simp only [encode,direct,run_challenge,dif_neg room,const_mean]
      rfl

private theorem mean_curry (F : Tape p u cap → ℝ) :
    mean (flat (Tape p u cap)) F = mean (flat (FlatTape p u cap)) (fun ts => F (fun j i => ts (j,i))) := by
  rw [←flat_equiv (Equiv.curry (Fin u) (Fin cap) (SlotCoins p))]
  simp only [PMF.map,Figure5QuantumCPA.mean_bind,Figure5QuantumCPA.mean_pure,Function.comp_apply] <;> rfl

/-- Agreement with the existing honest Figure 4 controller game for every
controller represented by `Program`. The Boolean polarities intentionally
differ: the old Boolean is `randomKey`, this file's Boolean is `real`. -/
theorem source_eq_multiGame (base : Ietf.Primitives) (A : Strategy p Z u) (cap : ℕ) (real : Bool) :
    sourceGame base A cap real =
      QuantumMultiSource.multiGame base A.initial (fun pk => encode (A.play pk)) cap (!real) := by
  unfold sourceGame QuantumMultiSource.multiGame QuantumMultiSource.score QuantumSlotHybrid.multi
  apply congrArg (mean (flat (Fin u → KeyCoins p))); funext coins
  rw [Figure5MeasuredCCA.mean_switch (flat (Tape p u cap)) (tableLaw p)]
  apply congrArg (mean (tableLaw p)); funext T
  rw [Figure5MeasuredCCA.mean_switch (flat (Tape p u cap)) (flat (Raw p))]
  apply congrArg (mean (flat (Raw p))); funext raw
  rw [mean_curry]
  let pr := primitives p base T
  let v := restrictions p raw
  let ks := (generate (u:=u) (cap:=cap) pr coins (fun _ _ => Figure5MeasuredMulti.zeroSlot p) v.1 v.2.2).keys
  let pk := fun j => (ks j).1
  exact presampled_run pr ks v.1 v.2.1 v.2.2 real (A.play pk)
    (Hist.empty : History p u cap) (A.initial pk)

/-- The measured execution is also the original controller experiment on the
embedded strategy, without an intermediate simulation comparison. -/
theorem lowered_eq_multiGame [LinearOrder (Derive p)] (base : Ietf.Primitives) (A : Strategy p Z u)
    (cap : ℕ) (real : Bool) (w : Z) :
    loweredGame base A cap real w =
      QuantumMultiSource.multiGame base A.initial (fun pk => encode (A.play pk)) cap (!real) :=
  (source_law base A cap real w).symm.trans (source_eq_multiGame base A cap real)

end
end Frodo.Security.Figure5MeasuredMulti
