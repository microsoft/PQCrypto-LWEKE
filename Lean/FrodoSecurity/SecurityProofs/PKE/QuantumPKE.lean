import SecurityProofs.PKE.Theorem3
import SecurityProofs.Quantum.Qrom

/-! Finite-dimensional quantum two-stage adversaries with classical IND-CPA
inputs and challenge messages. The first measurement is restricted to the
message registers. The normalized conditional workspace goes to stage two. -/
namespace Frodo.Security.QuantumPKE
open Frodo.Algebraic
noncomputable section

abbrev Space (I : Type) [Fintype I] := EuclideanSpace ℂ I
abbrev State (I : Type) [Fintype I] := {ψ : Space I // ‖ψ‖ = 1}
abbrev Gate (I : Type) [Fintype I] := Space I ≃ₗᵢ[ℂ] Space I

def applyGate {I : Type} [Fintype I] (U : Gate I) (ψ : State I) : State I :=
  ⟨U ψ.val, (U.norm_map _).trans ψ.property⟩

private theorem masses_sum {I : Type} [Fintype I] {p : I → ℝ}
    (nonneg : ∀ i, 0 ≤ p i) (sum : ∑ i, p i = 1) : ∑ i, ENNReal.ofReal (p i) = 1 := by
  rw [← ENNReal.ofReal_sum_of_nonneg (fun i _ => nonneg i), sum, ENNReal.ofReal_one]

/-- The subnormalized private wave function at a particular classical outcome. -/
def block {I W : Type} [Fintype I] [Fintype W] (ψ : Space (I × W)) (i : I) : Space W :=
  (WithLp.equiv 2 (W → ℂ)).symm (fun w => ψ (i,w))

theorem block_mass_sum {I W : Type} [Fintype I] [Fintype W] (ψ : State (I × W)) :
    ∑ i, ‖block ψ.val i‖ ^ 2 = 1 := by
  calc
    _ = ∑ i, ∑ w, ‖ψ.val (i,w)‖^2 := by
      apply Finset.sum_congr rfl
      intro i _
      exact PiLp.norm_sq_eq_of_L2 (fun _ : W => ℂ) _
    _ = ∑ iw : I × W, ‖ψ.val iw‖ ^ 2 := (Fintype.sum_prod_type (fun iw : I × W => ‖ψ.val iw‖ ^ 2)).symm
    _ = ‖ψ.val‖ ^ 2 := (PiLp.norm_sq_eq_of_L2 (fun _ : I × W => ℂ) _).symm
    _ = 1 := by rw [ψ.property, one_pow]

/-- Born probabilities for a computational-basis measurement of only I. -/
def measureFirst {I W : Type} [Fintype I] [Fintype W] (ψ : State (I × W)) : PMF I :=
  PMF.ofFintype (fun i => ENNReal.ofReal (‖block ψ.val i‖ ^ 2))
    (masses_sum (fun _ => sq_nonneg _) (block_mass_sum ψ))

theorem measureFirst_apply {I W : Type} [Fintype I] [Fintype W] (ψ : State (I × W)) (i : I) :
    measureFirst ψ i = ENNReal.ofReal (‖block ψ.val i‖ ^ 2) := rfl

private theorem branch_ne_zero {I W : Type} [Fintype I] [Fintype W] (ψ : State (I × W)) (i : I)
    (h : i ∈ (measureFirst ψ).support) : ‖block ψ.val i‖ ≠ 0 := by
  intro hz
  exact (PMF.mem_support_iff _ _).mp h (by simp [measureFirst_apply, hz])

/-- Condition on a positive-probability measurement outcome. Its message
probability is the squared norm removed from the private wave function. -/
def conditional {I W : Type} [Fintype I] [Fintype W] (ψ : State (I × W)) (i : I)
    (h : i ∈ (measureFirst ψ).support) : State W :=
  ⟨((‖block ψ.val i‖⁻¹ : ℝ) : ℂ) • block ψ.val i, by
    rw [norm_smul]
    simp [Complex.norm_real, Real.norm_eq_abs, abs_of_nonneg (norm_nonneg _), branch_ne_zero ψ i h]⟩

def measureAll {W : Type} [Fintype W] (ψ : State W) : PMF W :=
  PMF.ofFintype (fun w => ENNReal.ofReal (‖ψ.val w‖^2))
    (masses_sum (fun _ => sq_nonneg _) (by
      rw [← PiLp.norm_sq_eq_of_L2 (fun _ : W => ℂ) ψ.val, ψ.property, one_pow]))

theorem measureAll_apply {W : Type} [Fintype W] (ψ : State W) (w : W) :
    measureAll ψ w = ENNReal.ofReal (‖ψ.val w‖ ^ 2) := rfl

/-- The joint probability of the classical outcome and the later private
basis outcome equals the squared amplitude of the unnormalized branch
after the second unitary. Thus conditioning preserves the Born experiment. -/
theorem sequential_born {I W : Type} [Fintype I] [Fintype W] (ψ : State (I × W)) (i : I)
    (h : i ∈ (measureFirst ψ).support) (U : Gate W) (w : W) :
    (measureFirst ψ i).toReal * (measureAll (applyGate U (conditional ψ i h)) w).toReal =
      ‖U (block ψ.val i) w‖ ^ 2 := by
  simp only [measureFirst_apply, measureAll_apply, ENNReal.toReal_ofReal (sq_nonneg _),
    applyGate, conditional, map_smul]
  change _ * ‖((‖block ψ.val i‖⁻¹ : ℝ) : ℂ) * U (block ψ.val i) w‖ ^ 2 = _
  rw [norm_mul]
  simp only [Complex.norm_real, Real.norm_eq_abs, abs_inv, abs_of_nonneg (norm_nonneg _), mul_pow]
  field_simp [branch_ne_zero ψ i h]

variable {Msg W : Type} [Fintype Msg] [Fintype W]

/-- The adversary chooses its preparation using the public matrices. Its
last unitary may use the entire classical transcript and all private qubits. -/
structure Circuit (d n : ℕ) (Msg W : Type) [Fintype Msg] [Fintype W] where
  initial : State ((Msg × Msg) × W)
  prepare : Mat d n n → Mat d n 8 → Gate ((Msg × Msg) × W)
  finish : Mat d n n → Mat d n 8 → (Msg × Msg) → Body d n → Gate W
  read : W → Bool

structure Memory (d n : ℕ) (Msg W : Type) [Fintype W] where
  a : Mat d n n
  b : Mat d n 8
  messages : Msg × Msg
  state : State W

def adversary (A : Circuit d n Msg W) : PKE.Adversary d n Msg (Memory d n Msg W) where
  choose a b := by
    let ψ := applyGate (A.prepare a b) A.initial
    exact (measureFirst ψ).bindOnSupport (fun pair h =>
      PMF.pure (pair.1, pair.2, ⟨a, b, pair, conditional ψ pair h⟩))
  guess mem ct := (measureAll (applyGate (A.finish mem.a mem.b mem.messages ct) mem.state)).map A.read

/-- The normalized two-hybrid bound instantiated at the Born-rule semantics.
Both decision tests call the same two-stage quantum adversary with classical
inputs. This theorem does not assign sizes to the adversary's unitaries. -/
theorem normalized_quantum_bound (χ : PMF (Residue d)) (A : Circuit d n Msg W)
    (encode : Msg → Mat d 8 8) :
    2 * |Hybrid.win (PKE.indCpaGame χ (adversary A) encode) - 1/2| ≤
      16 * PKE.colAdv χ (PKE.columnDistinguisher χ (adversary A) encode) +
      16 * PKE.rowAdv χ (PKE.rowDistinguisher χ (adversary A) encode) :=
  PKE.normalized_classical_bound χ (adversary A) encode

end
end Frodo.Security.QuantumPKE
