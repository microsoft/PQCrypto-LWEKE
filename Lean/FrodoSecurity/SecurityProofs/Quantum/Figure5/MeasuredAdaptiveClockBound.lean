import SecurityProofs.Quantum.Figure5.MeasuredAdaptiveClockParametric

/-! A depth-sensitive comparison on the same tree as the adaptive clock.
The only unresolved local ingredient here is identification of the public
adapter; no assumed correspondence between the two whole controllers. -/
namespace Frodo.Security.Figure5MeasuredMulti.Parallel.FullClock
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QuantumParallel.Shared QuantumDecapInstrument.Aligned
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] Figure5Profile.finitePub Figure5QuantumCPA.bodyFinite Figure5QuantumCPA.inputFinite
set_option maxRecDepth 8000
set_option synthInstance.maxSize 3400
set_option maxHeartbeats 400000
local instance (priority := 2100) optDerive (p : Profile) [o : LinearOrder (Derive p)] : DecidableEq (Derive p) := o.toDecidableEq
local instance (priority := 2000) optDB (D A : Type) [LinearOrder D] [Fintype D] [Fintype A] : Fintype (D → Option A) :=
  @Pi.instFintype D (fun _ => Option A) (fun a b => LinearOrder.toDecidableEq a b) inferInstance fun _ => inferInstance
variable {p : Profile} {W : Type} [Fintype W] [LinearOrder (Derive p)] {n u cap : ℕ}

private theorem transport_mono {I : Type} [Fintype I] (t : Transport.Tree I) {D d D' d' : ℕ}
    (fit : Transport.Fits t D d) (hD : D ≤ D') (hd : d ≤ d') : Transport.Fits t D' d' := by
  induction t generalizing D d D' d' with
  | done => trivial
  | node a k ih =>
    exact ⟨fit.1.trans hD,fit.2.1.trans hd,fun o => ih o (fit.2.2 o)
      (Nat.sub_le_sub_right hD _) (Nat.sub_le_sub_right hd _)⟩

/-- The monitor charges one public depth step for a whole layer and one
classical step for each non-refused decapsulation. -/
theorem monitor_fits (ops : PublicOps p W n) {O : ClockInput p u cap} (a : Analysis O) (bt : BatchWitness ops a)
    (kind : ∀ s xs, (bt.node s xs).kind = .publicQuery) (P : Program p W n u)
    (D Q d : ℕ) (fit : Parallel.Fits P D Q d) (h : History p u cap) (xs : List (Slot u cap)) :
    Transport.Fits (monitorTree ops a bt P h xs) D d := by
  induction P generalizing D Q d h xs with
  | done | abort => trivial
  | gate _ _ ih => exact ⟨Nat.zero_le _,Nat.zero_le _,fun _ => ih _ _ _ fit _ _⟩
  | layer s k ih =>
    have ke := kind s xs
    simp only [monitorTree,Transport.Fits,ke,Transport.publicCost,Transport.decapCost]
    refine ⟨fit.1,Nat.zero_le _,fun _ => ?_⟩
    exact ih (D-1) (Q-s.active.card) d fit.2.2 h xs
  | observe _ _ ih => exact ⟨Nat.zero_le _,Nat.zero_le _,fun o => ih o.2 D Q d (fit o.2) _ _⟩
  | challenge j k ih =>
    by_cases room : (h.entries j).length < cap
    · simp only [monitorTree,dite_eq_left room]; exact ih _ D Q d (fit _) _ _
    · simp only [monitorTree,dite_eq_right room,Transport.Fits]
  | decap j ct k ih =>
    by_cases no : ct ∈ h.entries j
    · simp only [monitorTree,ite_eq_left no]
      exact transport_mono _ (ih none D Q (d-1) (fit.2 _) h xs) le_rfl (Nat.sub_le ..)
    · simp only [monitorTree,ite_eq_right no]
      exact ⟨Nat.zero_le _,fit.1,fun o => ih (some o.2) _ _ _ (fit.2 _) _ _⟩

/-- If the clock returns any marked address with probability `R`, the
aligned worlds' actual scores differ by at most `4√((D+d)(2Q+2d)R)`.
The clock uses no world bit or hidden analysis tape. -/
theorem score_gap_by_clock (ops : PublicOps p W n) {O : ClockInput p u cap} (a : Analysis O)
    (bt : BatchWitness ops a) (kind : ∀ s xs, (bt.node s xs).kind = .publicQuery)
    (P : Program p W n u) (D Q d : ℕ) (fit : Parallel.Fits P D Q d) (h : History p u cap)
    (xs : List (Slot u cap)) (v : IssuanceState p (Parallel.Work p W n)) (norm : ‖v‖=1) (pos : 0<2*Q+2*d) :
    let T := monitorTree ops a bt P h xs
    let R := ∑ x ∈ a.marks, (AddressClock.recover (clockTree ops O P h) v norm (2*Q+2*d)
      (clock_fits ops O P D Q d fit h) (some x)).toReal
    |Transport.score true T v-Transport.score false T v| ≤ 4*Real.sqrt (((D:ℝ)+d)*((2*Q+2*d:ℕ):ℝ)*R) := by
  intro T R
  have hQ : 0 < 4*((2*Q+2*d:ℕ):ℝ) := mul_pos (by norm_num) (by exact_mod_cast pos)
  have h := (div_le_iff₀ hQ).mp (clock_recovery ops a bt P D Q d fit h xs v norm pos)
  have bound := Transport.compare_combined T v norm D d (monitor_fits ops a bt kind P D Q d fit ‹History p u cap› xs)
  have monotone := Real.sqrt_le_sqrt (mul_le_mul_of_nonneg_left h (show 0 ≤ (D:ℝ)+d by positivity))
  apply bound.trans
  have e : ((D:ℝ)+d)*(R*(4*((2*Q+2*d:ℕ):ℝ))) = 4*(((D:ℝ)+d)*((2*Q+2*d:ℕ):ℝ)*R) := by ring
  change Real.sqrt (((D:ℝ)+d)*Transport.hit T v) ≤ _ at monotone
  have sharp : Real.sqrt (4:ℝ) = 2 := by
    rw [show (4:ℝ)=2^2 by norm_num, Real.sqrt_sq (by norm_num : (0:ℝ)≤2)]
  rw [e,Real.sqrt_mul (by norm_num : (0:ℝ) ≤ 4),sharp] at monotone
  linarith

end
end Frodo.Security.Figure5MeasuredMulti.Parallel.FullClock
