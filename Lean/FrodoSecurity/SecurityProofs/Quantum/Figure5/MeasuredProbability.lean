import SecurityProofs.Quantum.Figure5.MeasuredPublic

/-! Normalization of the actual serialized-interaction acceptance score. -/
namespace Frodo.Security.Figure5MeasuredCCA
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QuantumDecapInstrument.Sequence Figure5Expansion Figure5MixtureSecurity SHAKEMatrix
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option maxRecDepth 6000
set_option maxHeartbeats 650000
variable {p : Profile} {Z : Type} [Fintype Z]

private theorem avg_prob {I : Type} [Fintype I] (μ : PMF I) (f : I → ℝ)
    (h : ∀ i, f i ∈ Set.Icc (0:ℝ) 1) : mean μ f ∈ Set.Icc (0:ℝ) 1 := by
  constructor
  · rw [←const_mean μ 0]
    exact mean_mono μ (fun i _ => (h i).1)
  · rw [←const_mean μ 1]
    exact mean_mono μ (fun i _ => (h i).2)

private theorem direct_range (pr : Ietf.Primitives) (u : Setup p) (bit : Bool) (h : G₂ p)
    {i : Bool} (P : Program p Z i) (hist : Option (Cipher p)) (ψ : State Z) :
    direct pr u bit h P hist ψ ∈ Set.Icc (0:ℝ) (‖ψ‖^2) := by
  induction P generalizing hist ψ with
  | done E =>
    refine ⟨QROM.acceptMass_nonneg ..,?_⟩
    rw [PiLp.norm_sq_eq_of_L2 (fun _ : Z => ℂ)]
    exact Finset.sum_le_sum_of_subset_of_nonneg (Finset.subset_univ E) (fun _ _ _ => sq_nonneg _)
  | gate U t ih => simpa only [direct,LinearIsometryEquiv.norm_map] using ih hist (U ψ)
  | g1 P t ih => simpa only [direct,LinearIsometryEquiv.norm_map] using ih hist (fixedQuery P u.g ψ)
  | g2 P t ih => simpa only [direct,LinearIsometryEquiv.norm_map] using ih hist (fixedQuery P h ψ)
  | finalHash P t ih => simpa only [direct,LinearIsometryEquiv.norm_map] using ih hist (fixedQuery P u.f ψ)
  | observe L t ih =>
    have total : (∑ o, ‖MeasNoRecord.project L ψ o‖^2)=‖ψ‖^2 := by
      simp only [PiLp.norm_sq_eq_of_L2]
      rw [Finset.sum_comm]
      exact Finset.sum_congr rfl fun z _ => by simp [MeasNoRecord.project,apply_ite]
    exact ⟨Finset.sum_nonneg (fun o _ => (ih o hist _).1),
      (Finset.sum_le_sum (fun o _ => (ih o hist (MeasNoRecord.project L ψ o)).2)).trans_eq total⟩
  | decap ct t ih => exact ih _ hist ψ
  | challenge t ih => exact ih _ _ _ ψ

theorem source_probability (base : Ietf.Primitives) (A : Strategy p Z) (bit : Bool) :
    sourceGame base A bit ∈ Set.Icc (0:ℝ) 1 := by
  unfold sourceGame
  apply avg_prob
  intro c
  apply avg_prob
  intro T
  apply avg_prob
  intro raw
  let pr := primitives p base T
  let t := restrictions p raw
  let u := setup pr c t.1 t.2.2
  simpa only [A.unit,one_pow] using direct_range pr u bit t.2.1 (A.play u.pk) none (A.initial u.pk)

theorem source_adv_le_one (base : Ietf.Primitives) (A : Strategy p Z) :
    |sourceGame base A true-sourceGame base A false| ≤ 1 := by
  have ht := source_probability base A true
  have hf := source_probability base A false
  exact abs_le.mpr ⟨by linarith [ht.1,hf.2],by linarith [ht.2,hf.1]⟩

end
end Frodo.Security.Figure5MeasuredCCA
