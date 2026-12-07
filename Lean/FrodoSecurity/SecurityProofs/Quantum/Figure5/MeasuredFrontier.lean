import SecurityProofs.Quantum.Figure5.MeasuredCCA
import SecurityProofs.Quantum.MeasuredPrefix

/-! Stop the actual Figure 5 simulator when its first challenge is requested.
The unnormalized states of all measurement histories are retained. This prefix
is independent of the initially sampled challenge message and salt. -/
namespace Frodo.Security.Figure5MeasuredCCA
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QuantumDecapInstrument.Sequence QuantumDecapInstrument.Measured Figure5MixtureSecurity
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option maxRecDepth 5500
set_option maxHeartbeats 180000
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 2000
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

local instance (priority := 2000) deriveEq (p : Profile) [o : LinearOrder (Derive p)] : DecidableEq (Derive p) := o.toDecidableEq

abbrev FrontierState (p : Profile) (Z : Type) [Fintype Z] := Ket (Derive p) (Pair p) (Work p Z)
abbrev Continuation (p : Profile) (Z : Type) [Fintype Z] := Cipher p → Field p → Program p Z false

def frontier (pr : Ietf.Primitives) (u : Setup p)
    (done : Finset Z → FrontierState p Z → ℝ) (challenge : Continuation p Z → FrontierState p Z → ℝ) :
    {b : Bool} → Program p Z b → FrontierState p Z → ℝ
  | _,.done E,v => done E v
  | _,.gate U t,v => frontier pr u done challenge t (compute (liftGate U) v)
  | _,.g1 P t,v => frontier pr u done challenge t (compute (liftGate (fixedQuery P u.g)) v)
  | _,.g2 P t,v => frontier pr u done challenge t (MeasNoRecord.applyPort (liftPort P) v)
  | _,.finalHash P t,v => frontier pr u done challenge t (compute (liftGate (fixedQuery P u.f)) v)
  | _,.observe L t,v => ∑ o : Work p Z, frontier pr u done challenge (t o.2) (visible (fun w => (none,L w.2)) v o)
  | _,.decap ct t,v => ∑ o : Option (Derive p) × Field p, frontier pr u done challenge (t (some o.2))
      (branch .sim pr (request u ct) v o.1 o.2)
  | _,.challenge t,v => challenge t v

theorem frontier_simulator (pr : Ietf.Primitives) (u : Setup p) (real : Bool) (w : Z)
    {b : Bool} (P : Program p Z b) (v : FrontierState p Z) :
    frontier pr u (fun E v => QROM.acceptMass (visibleEvent E) v)
      (fun t v => Measured.run .sim pr (lower pr u real w (.challenge t) none) v) P v =
      Measured.run .sim pr (lower pr u real w P none) v := by
  let H := fun (t : Continuation p Z) (v : FrontierState p Z) => Measured.run .sim pr (lower pr u real w (.challenge t) none) v
  change frontier pr u _ H P v = _
  induction P generalizing v with
  | done => rw [frontier,lower,Measured.run]
  | challenge => rw [frontier]
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih =>
    simp only [frontier,lower,Measured.run,MeasNoRecord.applyPort]; exact ih _
  | observe _ _ ih =>
    simp only [frontier,lower,Measured.run]; exact Finset.sum_congr rfl fun o _ => ih o.2 _
  | decap ct t ih =>
    simp only [frontier,lower,reduceCtorEq,if_false,Measured.run]
    exact Finset.sum_congr rfl fun o _ => ih (some o.2) _

theorem frontier_redraw (pr : Ietf.Primitives) (u : Setup p) (m : Field p) (s : Salt p)
    (D : Finset Z → FrontierState p Z → ℝ) (H : Continuation p Z → FrontierState p Z → ℝ)
    {b : Bool} (P : Program p Z b) (v : FrontierState p Z) :
    frontier pr {u with message:=m,salt:=s} D H P v = frontier pr u D H P v := by
  induction P generalizing v with
  | done | challenge => rfl
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => exact ih _
  | observe _ _ ih => exact Finset.sum_congr rfl fun o _ => ih o.2 _
  | decap ct t ih => exact Finset.sum_congr rfl fun o _ => ih (some o.2) _

theorem frontier_mean (pr : Ietf.Primitives) (u : Setup p) {I : Type} [Fintype I] (μ : PMF I)
    (H : I → Continuation p Z → FrontierState p Z → ℝ) {b : Bool} (P : Program p Z b) (v : FrontierState p Z) :
    mean μ (fun i => frontier pr u (fun _ _ => 0) (H i) P v) =
      frontier pr u (fun _ _ => 0) (fun t w => mean μ (fun i => H i t w)) P v := by
  induction P generalizing v with
  | done => exact const_mean μ 0
  | challenge => rfl
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => exact ih _
  | observe l t ih =>
    simp only [frontier,mean_fintype_sum]
    exact Finset.sum_congr rfl fun o _ => ih o.2 _
  | decap ct t ih =>
    simp only [frontier,mean_fintype_sum]
    exact Finset.sum_congr rfl fun o _ => ih (some o.2) _

/-- Any challenge-state estimate K times the unnormalized state weight
aggregates to the same K on the whole tree. Only the lookups before the
challenge are included in the support bound. -/
theorem frontier_bound (pr : Ietf.Primitives) (u : Setup p)
    (H : Continuation p Z → FrontierState p Z → ℝ) (Q : ℕ) (K : ℝ) (nn : 0 ≤ K)
    (point : ∀ t w, Sparse.limited Q w → H t w ≤ K*‖w‖^2)
    {b : Bool} (P : Program p Z b) (g f d : ℕ) (fit : fits P g f d)
    (n : ℕ) (cap : n+g+d ≤ Q) (v : FrontierState p Z) (sparse : Sparse.limited n v) :
    frontier pr u (fun _ _ => 0) H P v ≤ K*‖v‖^2 := by
  induction P generalizing n g f d v with
  | done => exact mul_nonneg nn (sq_nonneg _)
  | challenge => exact point _ v (Sparse.mono v sparse (by omega))
  | gate U t ih =>
    apply (ih g f d fit n cap (compute (liftGate U) v) (Sparse.gate _ v n sparse)).trans_eq
    exact congrArg (fun x : ℝ => K*x^2) (compute_norm (X:=Derive p) (Y:=Pair p) (liftGate U) v)
  | g1 P t ih =>
    apply (ih (g-1) f d fit.2 n (by omega) (compute (liftGate (fixedQuery P u.g)) v) (Sparse.gate _ v n sparse)).trans_eq
    exact congrArg (fun x : ℝ => K*x^2) (compute_norm (X:=Derive p) (Y:=Pair p) (liftGate (fixedQuery P u.g)) v)
  | finalHash P t ih =>
    apply (ih g (f-1) d fit.2 n cap (compute (liftGate (fixedQuery P u.f)) v) (Sparse.gate _ v n sparse)).trans_eq
    exact congrArg (fun x : ℝ => K*x^2) (compute_norm (X:=Derive p) (Y:=Pair p) (liftGate (fixedQuery P u.f)) v)
  | g2 P t ih =>
    obtain ⟨pos,tail⟩ := fit
    have h := ih (g-1) f d tail (n+1) (by omega) (MeasNoRecord.applyPort (liftPort P) v) (Sparse.read _ v n sparse)
    simpa only [frontier,MeasNoRecord.applyPort,LinearIsometryEquiv.norm_map] using h
  | observe L t ih =>
    apply (Finset.sum_le_sum (fun o _ => ih o.2 g f d (fit o.2) n cap
      (visible (fun w => (none,L w.2)) v o) (Sparse.observe _ v o n sparse))).trans_eq
    rw [←Finset.mul_sum,visible_total]
  | decap ct t ih =>
    obtain ⟨pos,tail⟩ := fit
    apply (Finset.sum_le_sum (fun (o : Option (Derive p) × Field p) _ => ih (some o.2) g f (d-1) (tail _)
      (n+1) (by omega) (branch .sim pr (request u ct) v o.1 o.2) (Sparse.simulate pr _ v o.1 o.2 n sparse))).trans_eq
    rw [←Finset.mul_sum,branch_total]

end
end Frodo.Security.Figure5MeasuredCCA
