import SecurityProofs.Quantum.Figure5.AdaptiveLooseCell
import SecurityProofs.Quantum.Figure5.MeasuredPublic

/-! Prechallenge evaluation in the public workspace, with no hidden
challenge-answer register. Mid-interaction issue is the ordinary table
projection, including every adaptive prechallenge history. -/
namespace Frodo.Security.Figure5MeasuredCCA.Loose
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence
open Frodo.KEM (Profile)
open scoped Classical
open private Sequence.update Sequence.atTable from SecurityProofs.Quantum.DecapCircuit
open private Figure5MeasuredCCA.run_on_zero from SecurityProofs.Quantum.Figure5.MeasuredPost
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxHeartbeats 850000
set_option maxRecDepth 6500
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]
abbrev Input (p : Profile) (Z : Type) [Fintype Z] := Figure5ExtractReply.Input p Z

def blank (v : Input p Z) : FrontierState p Z :=
  (WithLp.equiv 2 _).symm fun ⟨⟨t,z⟩,db⟩ => if t=none then v (z,db) else 0

private theorem compute_blank (v : Figure5ExtractReply.Input p Z) (U : Unitary Z) :
    compute (liftGate U) (blank v)=blank (compute U v) := by
  ext ⟨⟨o,z⟩,db⟩
  change liftGate U (Sequence.atTable (blank v) db) (o,z) = if o=none then compute U v (z,db) else 0
  rw [liftGate,QuantumChallengeCell.act_apply]
  by_cases h : o=none
  · have same : (WithLp.equiv 2 _).symm (fun z => Sequence.atTable (blank v) db (o,z))=Sequence.atTable v db := by
      ext z; simp [Sequence.atTable,blank,h]
    rw [same,if_pos h];rfl
  · have zero : (WithLp.equiv 2 (Z → ℂ)).symm (fun z => Sequence.atTable (blank v) db (o,z))=0 := by
      ext z; simp [Sequence.atTable,blank,h]
    rw [zero,map_zero,if_neg h];rfl

private theorem query_blank (v : Figure5ExtractReply.Input p Z) (P : Port (Derive p) (Pair p) Z) :
    MeasNoRecord.applyPort (liftPort P) (blank v)=blank (MeasNoRecord.applyPort P v) := by
  ext ⟨⟨o,z⟩,db⟩
  have eq (j : Option (Pair p)) : Sequence.update (liftPort (p:=p) P) j = (Equiv.refl (Option (Pair p))).prodCongr (Sequence.update P j) := by
    cases j <;> rfl
  change (if ((Sequence.update (liftPort (p:=p) P) (db (P.address z))).symm (o,z)).1=none then
      v (((Sequence.update (liftPort (p:=p) P) (db (P.address z))).symm (o,z)).2,db) else 0) = _
  rw [eq];rfl

private theorem measure_blank (v : Figure5ExtractReply.Input p Z) (l : Z→Z)
    (o : Option (Pair p)) (i : Z) :
    Measured.visible (fun (w : Work p Z) => (none,l w.2)) (blank v) (o,i) =
      if o=none then blank (Measured.visible l v i) else 0 := by
  ext ⟨⟨j,z⟩,db⟩
  cases o <;> by_cases e : j=none <;> by_cases lz : l z=i <;> simp_all [Measured.visible,blank]

private theorem branch_blank (mode : Measured.Mode) (pr : Ietf.Primitives) (r : Request p (Derive p))
    (v : Input p Z) (t : Option (Derive p)) (k : Field p) :
    Measured.branch mode pr r (blank v) t k=blank (Measured.branch mode pr r v t k) := by
  ext ⟨⟨u,z⟩,h⟩
  by_cases ok : u=none
  · have same := MeasNoRecord.projected_coordinate pr r (blank v) v (u,z) z
        (fun db => by simp [blank,ok]) t h
    simp only [blank,WithLp.equiv_symm_apply,PiLp.toLp_apply,if_pos ok,Measured.branch] at same ⊢
    rw [same]
  · have zero := MeasNoRecord.projected_coordinate pr r (blank v) (0 : Input p Z) (u,z) z
        (fun db => by simp [blank,ok]) t h
    rw [MeasNoRecord.projected_zero] at zero
    simp only [blank,WithLp.equiv_symm_apply,PiLp.toLp_apply,if_neg ok,Measured.branch] at zero ⊢
    rw [zero];simp


private theorem fresh_eq (ψ : State Z) :
    uniformTable (fresh (p:=p) ψ) = blank (uniformTable ψ) := by
  ext ⟨⟨j,z⟩,db⟩
  cases j <;> simp [uniformTable,QuantumExtract.tensor,blank,fresh]

private theorem blank_mass (E : Finset Z) (v : Input p Z) :
    QROM.acceptMass (visibleEvent E) (blank v)= QROM.acceptMass (E ×ˢ Finset.univ) v := by
  simp only [QROM.acceptMass,visibleEvent,Finset.sum_filter,Finset.sum_product,Fintype.sum_prod_type]
  rw [Finset.sum_comm]
  calc
    _ = ∑ z, if z∈E then ∑ d, ‖v (z,d)‖^2 else 0 := by
      apply Finset.sum_congr rfl;intro z _
      by_cases ez : z∈E
      · simp only [ez,if_true,blank,WithLp.equiv_symm_apply,PiLp.toLp_apply]
        rw [Finset.sum_comm];simp [apply_ite]
      · simp [ez]
    _ = _ := by rw [←Finset.sum_filter]; apply Finset.sum_congr _ (fun _ _=>rfl); ext i; simp

/-- A frontier executes the source until its (possibly absent) challenge.
A branch's squared norm contains its complete transcript probability. -/
def prefixRun (pr : Ietf.Primitives) (u : Setup p)
    (D : Finset Z → Input p Z → ℝ) (H : Continuation p Z → Input p Z → ℝ) :
    {i : Bool} → Program p Z i → Input p Z → ℝ
  | _,.done E,v => D E v
  | _,.gate V t,v => prefixRun pr u D H t (compute V v)
  | _,.g1 P t,v => prefixRun pr u D H t (compute (fixedQuery P u.g) v)
  | _,.g2 P t,v => prefixRun pr u D H t (MeasNoRecord.applyPort P v)
  | _,.finalHash P t,v => prefixRun pr u D H t (compute (fixedQuery P u.f) v)
  | _,.observe L t,v => ∑ o, prefixRun pr u D H (t o) (Measured.visible L v o)
  | _,.decap ct t,v => ∑ o : Option (Derive p) × Field p,
      prefixRun pr u D H (t (some o.2)) (Measured.branch .sim pr (request u ct) v o.1 o.2)
  | _,.challenge t,v => H t v

/-- Conditioning the ordinary table on the honest G₂ response at the
challenge. A missing option terminates that unphysical branch. -/
def issue (pr : Ietf.Primitives) (u : Setup p) (real : Bool)
    (t : Continuation p Z) (v : Input p Z) : ℝ :=
  ∑ y : Pair p, let header := publication pr u real y
    Measured.run .sim pr (bareLower u header.1 (t header.1 header.2))
      (QuantumChallengeCell.selectOutcome (targetAddress u) y v)

private theorem issued_state (x : Derive p) (y : Pair p) (w i : Z) (v : Input p Z) :
    Measured.visible (fun t : Work p Z => (t.1,w))
      (MeasNoRecord.applyPort (challengePort x) (blank v)) (some y,i) =
    if w=i then tag y (QuantumChallengeCell.selectOutcome x y v) else 0 := by
  have read (t : Option (Pair p)) (z : Z) (db : DB (Derive p) (Pair p)) :
      MeasNoRecord.applyPort (challengePort (p:=p) (Z:=Z) x) (blank v) ((t,z),db) =
        if t=db x then v (z,db) else 0 := by
    let P := challengePort (p:=p) (Z:=Z) x
    change blank v (((Sequence.update P (db x)).symm (t,z)),db)=_
    cases e : db x with
    | none => cases t <;> simp [Sequence.update,blank]
    | some k =>
      have eq (j : Option (Pair p)) : Equiv.swap none (some k) j = none ↔ j=some k := by
        constructor
        · intro h; have a := congrArg (Equiv.swap none (some k)) h; simpa using a
        · rintro rfl; simp
      change (if Equiv.swap none (some k) t = none then v (z,db) else 0)=_
      simp only [eq]
  ext ⟨⟨o,z⟩,db⟩
  simp only [Measured.visible,WithLp.equiv_symm_apply,PiLp.toLp_apply,read]
  by_cases e : w=i
  · subst i; cases o <;> simp [tag,QuantumChallengeCell.selectOutcome,eq_comm]
    rename_i j
    by_cases h : j=y <;> simp_all [tag,QuantumChallengeCell.selectOutcome,eq_comm]
  · simp [e]

private theorem issue_exact (pr : Ietf.Primitives) (u : Setup p) (b : Bool) (w : Z)
    (t : Continuation p Z) (v : Input p Z) :
    Measured.run .sim pr (lower pr u b w (.challenge t) none) (blank v) = issue pr u b t v := by
  have read (a : Derive p) : Sequence.query (challengePort (p:=p) (Z:=Z) a) (blank v) =
    MeasNoRecord.applyPort (challengePort a) (blank v) := rfl
  simp only [lower,Measured.run,read,Fintype.sum_prod_type,Fintype.sum_option,QROM.acceptMass,
    Finset.sum_empty,Finset.sum_const_zero,zero_add,issued_state,apply_ite,Figure5MeasuredCCA.run_on_zero,
    Figure5MeasuredCCA.post_tag,Finset.sum_ite_eq,Finset.mem_univ,if_true,issue]

theorem prefix_exact (pr : Ietf.Primitives) (u : Setup p) (b : Bool) (w : Z)
    {i : Bool} (P : Program p Z i) (v : Input p Z) :
    Measured.run .sim pr (lower pr u b w P none) (blank v) =
      prefixRun pr u (fun E a => QROM.acceptMass (E ×ˢ Finset.univ) a) (issue pr u b) P v := by
  induction P generalizing v with
  | done E =>
    simp only [lower,Measured.run,prefixRun]
    have e := blank_mass E v
    unfold QROM.acceptMass at e ⊢
    apply e.trans
    apply Finset.sum_congr _ (fun _ _=>rfl)
    ext i; simp
  | gate V t ih | g1 V t ih | finalHash V t ih =>
    simp only [lower,Measured.run,prefixRun,compute_blank]; exact ih _
  | g2 P t ih =>
    change Measured.run .sim pr _ (MeasNoRecord.applyPort (liftPort P) (blank v))=_
    rw [query_blank];exact ih _
  | observe L t ih =>
    simp only [lower,Measured.run,Fintype.sum_prod_type,Fintype.sum_option,measure_blank,if_true,reduceCtorEq,
      if_false,Figure5MeasuredCCA.run_on_zero,Finset.sum_const_zero,add_zero,prefixRun]
    exact Finset.sum_congr rfl (fun i _ => ih i _)
  | decap ct t ih =>
    simp only [lower,reduceCtorEq,if_false,Measured.run,branch_blank,prefixRun]
    exact Finset.sum_congr rfl (fun o _ => ih (some o.2) _)
  | challenge t ih => exact issue_exact pr u b w t v

theorem simulator_exact (pr : Ietf.Primitives) (u : Setup p) (A : Strategy p Z) (b : Bool) (w : Z) :
    simulator pr u A b w = prefixRun pr u (fun E v => QROM.acceptMass (E ×ˢ Finset.univ) v)
      (issue pr u b) (A.play u.pk) (uniformTable (A.initial u.pk)) := by
  unfold simulator treeFor
  rw [fresh_eq,prefix_exact]

end
end Frodo.Security.Figure5MeasuredCCA.Loose
