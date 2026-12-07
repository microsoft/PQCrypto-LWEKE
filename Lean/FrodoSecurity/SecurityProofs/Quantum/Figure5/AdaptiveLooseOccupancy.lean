import SecurityProofs.Quantum.Figure5.AdaptiveLooseVacant
import SecurityProofs.Quantum.Figure5.AdaptiveLooseCoupled

/-! Cost of restoring the full prechallenge state in the recovery monitor.
Only the polynomial number of occupied compressed cells can intersect the
fresh message/salt challenge address. -/
namespace Frodo.Security.Figure5MeasuredCCA.Loose
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence
open QuantumDecapInstrument.Measured QuantumChallengeCell Figure5MixtureSecurity SHAKEMatrix Figure5Expansion
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance 2000] Figure5MeasuredCCA.deriveEq
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxHeartbeats 750000
set_option maxRecDepth 6500
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

def occ (u : Setup p) (ms : Field p × Salt p) (v : Input p Z) : ℝ :=
  ‖v‖*‖occupied (u.g u.pk,ms) (Sparse.asCompressed (X:=Derive p) (Y:=Pair p) (Z:=Z) v)‖

def occScale (p : Profile) (n : ℕ) :=
  Real.sqrt ((n:ℝ)/Fintype.card (Field p × Salt p))

private theorem avg_occ {X W Y I : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype W]
    [Fintype I] [Nonempty I] (addr : I ↪ X) (v : Ket X Y W) (n : ℕ) (sparse : Sparse.limited n v) :
    mean (flat I) (fun i => ‖v‖*‖occupied (addr i) (Sparse.asCompressed (X:=X) (Y:=Y) (Z:=W) v)‖) ≤
      Real.sqrt ((n:ℝ)/Fintype.card I)*‖v‖^2 := by
  let a := Sparse.asCompressed (X:=X) (Y:=Y) (Z:=W) v
  let o := fun i => ‖occupied (addr i) a‖
  let μ := flat I
  have eq : (fun i j : X => (inferInstance : LinearOrder X).toDecidableEq i j) =
      (fun i j : X => Classical.propDecidable (i=j)) := Subsingleton.elim _ _
  have mass : ∑ i, o i^2 ≤ (n:ℝ)*‖a‖^2 := by
    have t := sum_occupied addr n a (fun d z over => sparse d z over)
    rw [←eq] at t
    exact t
  have cap : mean μ (fun i => o i^2) ≤ ((n:ℝ)/Fintype.card I)*‖a‖^2 := by
    simp only [mean,μ,flat,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,ENNReal.toReal_natCast,←Finset.mul_sum]
    apply (mul_le_mul_of_nonneg_left mass (by positivity : 0≤(Fintype.card I:ℝ)⁻¹)).trans_eq
    ring
  have r := (mean_sqrt μ (fun i => o i^2) (fun _ => sq_nonneg _)).trans (Real.sqrt_le_sqrt cap)
  simp only [o,Real.sqrt_sq (norm_nonneg _)] at r
  rw [Real.sqrt_mul (by positivity),Real.sqrt_sq (norm_nonneg _)] at r
  change mean μ (fun i => ‖v‖*o i) ≤ _
  rw [mean_scale]
  apply (mul_le_mul_of_nonneg_left r (norm_nonneg v)).trans_eq
  dsimp only [a];rw [Sparse.compressed_norm];ring

theorem mean_occupied (u : Setup p) (v : Input p Z) (n : ℕ) (h : Sparse.limited n v) :
    mean (flat (Field p × Salt p)) (fun ms => occ u ms v) ≤ occScale p n*‖v‖^2 := by
  let addr : Field p × Salt p ↪ Derive p := ⟨fun ms => (u.g u.pk,ms),fun _ _ e => congrArg Prod.snd e⟩
  exact avg_occ addr v n h

def occRun (pr : Ietf.Primitives) (u : Setup p) (A : Strategy p Z) (ms : Field p × Salt p) (C : ℝ) : ℝ :=
  prefixRun pr u (fun _ _=>0) (fun _ w => C*occ u ms w) (A.play u.pk) (rooted u A)

theorem prefix_occupied (pr : Ietf.Primitives) (u : Setup p) (A : Strategy p Z) (B : QROM.Budget)
    (cap : boundedStrategy A B) (C : ℝ) (hc : 0≤C) :
    mean (flat (Field p × Salt p)) (fun ms => occRun pr u A ms C) ≤ C*occScale p (B.q+B.qD) := by
  unfold occRun; rw [prefix_mean]
  apply (prefix_bound pr u _ (B.q+B.qD) (C*occScale p (B.q+B.qD))
    (by unfold occScale; positivity) ?_ _ B.q B.qF B.qD (cap _) 0 (by omega) _ (Sparse.uniform _)).trans_eq
  · have h : ‖rooted u A‖=1 := (uniform_norm (A.initial u.pk)).trans (A.unit _)
    change C * occScale p (B.q+B.qD) * ‖rooted u A‖^2 = _
    rw [h];ring
  · intro t v h
    rw [mean_scale]
    exact (mul_le_mul_of_nonneg_left (mean_occupied u v _ h) hc).trans_eq (by ring)

end
end Frodo.Security.Figure5MeasuredCCA.Loose
