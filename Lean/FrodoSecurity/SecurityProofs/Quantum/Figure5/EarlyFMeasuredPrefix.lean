import SecurityProofs.Quantum.Figure5.AdaptiveLoosePrefix
import SecurityProofs.Quantum.MeasuredPerturbation
import SecurityProofs.Quantum.Figure5.EarlyFMeasuredStep

/-! Reprogramming the final hash throughout an arbitrary measured prefix.
The reference prefix is independent of the hidden tag. Its stopping rule,
quantum workspace, and real-time sequence of classical decapsulation replies
are carried to the same challenge continuation in both experiments. -/
namespace Frodo.Security.Figure5MeasuredCCA.PreHash
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence
open Figure5MixtureSecurity QuantumMeasuredPerturbation Loose
open private Measured.transfer from SecurityProofs.Quantum.ClassicalDecapCoupling
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
local instance (priority := 2000) orderEqTree (p : Profile) [l : LinearOrder (Derive p)] : DecidableEq (Derive p) := l.toDecidableEq
set_option linter.unusedSectionVars false
set_option maxRecDepth 7000
set_option maxHeartbeats 600000
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

private theorem through_gate (V : Unitary Z) {s : In p Z → ℝ} (h : Stable s) :
    Stable (fun v => s (compute V v)) := by
  intro a b
  exact (h (compute V a) (compute V b)).trans_eq (by
    rw [compute_norm V a,compute_norm V b,compute_dist V a b])

theorem stable (pr : Ietf.Primitives) (u : Setup p)
    (D : Finset Z → In p Z → ℝ) (H : Continuation p Z → In p Z → ℝ)
    (sd : ∀ E, Stable (D E)) (sh : ∀ t, Stable (H t)) {i : Bool} (P : Program p Z i) :
    Stable (prefixRun pr u D H P) := by
  induction P with
  | done E => exact sd E
  | challenge t _ => exact sh t
  | gate V P ih => exact through_gate V ih
  | g1 V P ih => exact through_gate (fixedQuery V u.g) ih
  | finalHash V P ih => exact through_gate (fixedQuery V u.f) ih
  | g2 V P ih =>
    intro a b
    let G := Sequence.query V
    exact (ih (G a) (G b)).trans_eq (by
      rw [G.norm_map a,G.norm_map b,←G.map_sub,G.norm_map])
  | observe L P ih =>
    intro v w
    apply Measured.transfer (Measured.visible L v) (Measured.visible L w) _ _ _ _ _
      (norm_nonneg _) (norm_nonneg _) (norm_nonneg _) (Measured.visible_total ..) (Measured.visible_total ..)
      _ (fun o => ih o _ _)
    simp_rw [←Measured.visible_sub,Measured.visible_total]; rfl
  | decap ct P ih =>
    intro v w
    let B := fun (a : In p Z) (o : Outcomes p) => Measured.branch .sim pr (request u ct) a o.1 o.2
    apply Measured.transfer (B v) (B w) _ _ _ _ _ (norm_nonneg _) (norm_nonneg _) (norm_nonneg _)
      (Measured.branch_total ..) (Measured.branch_total ..) _ (fun o => ih (some o.2) _ _)
    simp only [B,←Measured.branch_sub,Measured.branch_total,le_refl]

def price (p : Profile) : ℝ := 4*Real.sqrt ((Fintype.card (Field p):ℝ)⁻¹)

/-- Each external F query or internal final-hash evaluation during simulated
decapsulation contributes at most four over the square root of the key space. -/
theorem reprogram (pr : Ietf.Primitives) (u : Setup p) (fs : Field p → F p)
    (off : ∀ k (a : Final p), a.2.2≠k → fs k a=u.f a)
    (D : Field p → Finset Z → In p Z → ℝ) (H : Field p → Continuation p Z → In p Z → ℝ)
    (sd : ∀ k E, Stable (D k E)) (sh : ∀ k t, Stable (H k t)) {i : Bool} (P : Program p Z i)
    (g f d : ℕ) (cap : fits P g f d) (v : In p Z) :
    mean (PMF.uniformOfFintype (Field p)) (fun k =>
      |prefixRun pr {u with f:=fs k} (D k) (H k) P v-prefixRun pr u (D k) (H k) P v|) ≤
      ((f:ℝ)+d)*price p*‖v‖^2 := by
  let μ := PMF.uniformOfFintype (Field p)
  have nn : 0≤price p := by unfold price; positivity
  induction P generalizing g f d v with
  | done | challenge =>
    simp only [prefixRun,sub_self,abs_zero,const_mean]; positivity
  | gate V P ih =>
    exact (ih g f d cap (compute V v)).trans_eq (by rw [compute_norm V v])
  | g1 V P ih =>
    exact (ih (g-1) f d cap.2 (compute (fixedQuery V u.g) v)).trans_eq (by rw [compute_norm _ v])
  | g2 V P ih =>
    let G := Sequence.query V
    exact (ih (g-1) f d cap.2 (G v)).trans_eq (by rw [G.norm_map v])
  | finalHash V P ih =>
    let T := fun k (_ : Unit) => compute (fixedQuery V (fs k)) v
    let B := fun (_ : Unit) => compute (fixedQuery V u.f) v
    let S := fun k (_ : Unit) => prefixRun pr {u with f:=fs k} (D k) (H k) P
    let R := fun k (_ : Unit) => prefixRun pr u (D k) (H k) P
    have step := measured_step v T B S R ((((f-1:ℕ):ℝ)+d)*price p)
      (fun k => by simp [T,compute_norm]) (by simp [B,compute_norm])
      (by simpa [T,B] using query_energy u fs off V v)
      (fun k _ => stable pr _ _ _ (sd k) (sh k) P)
      (fun _ => ih g (f-1) d cap.2 _)
    simp only [Fintype.sum_unique,T,B,R,S] at step
    have pos := cap.1
    apply step.trans_eq
    rw [Nat.cast_sub (by omega : 1≤f),Nat.cast_one]; unfold price; ring
  | observe L P ih =>
    exact common (Measured.visible L v) _ _ _ v (Measured.visible_total ..) (fun o => ih o g f d (cap o) _)
  | decap ct P ih =>
    let T := fun k (o : Outcomes p) => Measured.branch .sim pr (request {u with f:=fs k} ct) v o.1 o.2
    let B := fun o : Outcomes p => Measured.branch .sim pr (request u ct) v o.1 o.2
    let S := fun k (o : Outcomes p) => prefixRun pr {u with f:=fs k} (D k) (H k) (P (some o.2))
    let R := fun k (o : Outcomes p) => prefixRun pr u (D k) (H k) (P (some o.2))
    have first := decap_energy pr u ct fs off v
    have e : ∑ k, ∑ o, ‖T k o-B o‖^2 ≤ 4*‖v‖^2 := first.trans (by nlinarith [sq_nonneg ‖v‖])
    have step := measured_step v T B S R (((f:ℝ)+((d-1:ℕ):ℝ))*price p)
      (fun k => Measured.branch_total ..) (Measured.branch_total ..) e
      (fun k o => stable pr _ _ _ (sd k) (sh k) _) (fun o => ih (some o.2) g f (d-1) (cap.2 _) _)
    apply step.trans_eq
    have pos := cap.1
    rw [Nat.cast_sub (by omega : 1≤d),Nat.cast_one]; unfold price; ring

end
end Frodo.Security.Figure5MeasuredCCA.PreHash
