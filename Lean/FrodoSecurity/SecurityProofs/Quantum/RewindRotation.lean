import SecurityProofs.Quantum.Rewind
import SecurityProofs.Quantum.RewindAmplify

/-! Realization of randomized amplitude amplification. The initial state
is a basis vector, and the reflection about the prepared state is implemented
by unpreparing, reflecting about the initial vector, and preparing again. -/
namespace Frodo.Security.RewindAmplify
open QuantumPuncture QuantumPuncture.Rewind Real
open private phase_apply orthogonal from SecurityProofs.Quantum.Rewind
open scoped Classical
noncomputable section
variable {I : Type} [Fintype I]

def prepared (U : Unitary I) (i : I) : State I :=
  U (EuclideanSpace.single i 1)

def reflectPrepared (U : Unitary I) (i : I) : Unitary I :=
  (U.symm.trans (phase {i}ᶜ)).trans U

def amplified (U : Unitary I) (i : I) (E : Finset I) : ℕ → State I
  | 0 => prepared U i
  | j+1 => reflectPrepared U i (phase E (amplified U i E j))

@[simp] theorem amplified_norm (U : Unitary I) (i : I) (E : Finset I) (j : ℕ) :
    ‖amplified U i E j‖ = 1 := by
  induction j with
  | zero => simp [amplified, prepared]
  | succ j ih => simp [amplified, ih]

private theorem reflected (U : Unitary I) (i : I) (x : State I) :
    reflectPrepared U i x =
      (2 * inner (𝕜:=ℂ) (prepared U i) x) • prepared U i - x := by
  have flip (y : State I) :
      phase {i}ᶜ y = (2 * y i) • EuclideanSpace.single i 1 - y := by
    ext j
    by_cases h : j = i
    · subst j
      simp [phase_apply]
      ring
    · simp [phase_apply, h]
  simp [reflectPrepared, LinearIsometryEquiv.trans_apply, flip, prepared,
    LinearIsometryEquiv.inner_map_eq_flip, EuclideanSpace.inner_single_left]

/-- Scale the successful and unsuccessful parts without dividing by their
norms. Either component may vanish, including at the endpoint angles. -/
private def weighted (E : Finset I) (x : State I) (a b : ℝ) : State I :=
  (a : ℂ) • (x - keep E x) + (b : ℂ) • keep E x

private theorem weighted_apply (E : Finset I) (x : State I) (a b : ℝ) (i : I) :
    weighted E x a b i = if i ∈ E then (a : ℂ)*x i else (b : ℂ)*x i := by
  by_cases h : i ∈ E <;> simp [weighted, keep, h]

private theorem phase_weighted (E : Finset I) (x : State I) (a b : ℝ) :
    phase E (weighted E x a b) = weighted E x (-a) b := by
  ext i
  by_cases h : i ∈ E <;> simp [phase_apply, weighted_apply, h]

private theorem weighted_mass (E : Finset I) (x : State I) (a b : ℝ) :
    QROM.acceptMass E (weighted E x a b) = a^2 * QROM.acceptMass E x := by
  rw [QROM.acceptMass, QROM.acceptMass, Finset.mul_sum]
  refine Finset.sum_congr rfl fun i hi => ?_
  rw [weighted_apply, ite_eq_left hi, norm_mul, mul_pow, Complex.norm_real, Real.norm_eq_abs, sq_abs]

private theorem weighted_inner (E : Finset I) (x : State I) (a b : ℝ) :
    inner (𝕜:=ℂ) x (weighted E x a b) =
      ↑(a * QROM.acceptMass E x + b * ‖keep E x‖^2) := by
  have cross : inner (𝕜:=ℂ) (keep E x) (x - keep E x) = 0 := by
    rw [← inner_conj_symm, orthogonal]
    simp
  have split : x = (x - keep E x) + keep E x := (sub_add_cancel ..).symm
  rw [congrArg (fun z => inner (𝕜:=ℂ) z (weighted E x a b)) split]
  rw [weighted, inner_add_left, inner_add_right, inner_add_right]
  rw [← removed_sq]
  simp only [inner_smul_right, orthogonal, cross, inner_self_eq_norm_sq_to_K,
    mul_zero, zero_add, add_zero]
  push_cast
  rfl

private theorem weighted_step (U : Unitary I) (i : I) (E : Finset I) (θ a b : ℝ)
    (h : sin θ ^ 2 = QROM.acceptMass E (prepared U i)) :
    reflectPrepared U i (phase E (weighted E (prepared U i) a b)) =
      weighted E (prepared U i) (a * cos (2*θ) + 2*b*cos θ ^ 2)
        (b * cos (2*θ) - 2*a*sin θ ^ 2) := by
  have unit : ‖prepared U i‖ = 1 := by simp [prepared]
  have bad : ‖keep E (prepared U i)‖^2 = cos θ ^ 2 := by
    rw [cos_sq', h]
    have m := mass_split E (prepared U i)
    rw [unit] at m
    linarith
  rw [phase_weighted, reflected, weighted_inner, bad, ← h]
  ext j
  by_cases hj : j ∈ E
  · simp only [PiLp.sub_apply, PiLp.smul_apply, smul_eq_mul, weighted_apply,
      ite_eq_left hj, cos_two_mul', cos_sq']
    push_cast
    ring
  · simp only [PiLp.sub_apply, PiLp.smul_apply, smul_eq_mul, weighted_apply,
      ite_eq_right hj, cos_two_mul, cos_sq']
    push_cast
    ring

private theorem rotation (U : Unitary I) (i : I) (E : Finset I) (θ : ℝ)
    (h : sin θ ^ 2 = QROM.acceptMass E (prepared U i)) (j : ℕ) :
    ∃ a b : ℝ, amplified U i E j = weighted E (prepared U i) a b ∧
      a * sin θ = sin ((2 * (j : ℝ) + 1) * θ) ∧
      b * cos θ = cos ((2 * (j : ℝ) + 1) * θ) := by
  induction j with
  | zero => exact ⟨1, 1, by simp [amplified, weighted], by simp, by simp⟩
  | succ j ih =>
    obtain ⟨a, b, eq, ha, hb⟩ := ih
    rw [amplified, eq, weighted_step U i E θ a b h]
    refine ⟨_, _, rfl, ?_, ?_⟩
    · rw [Nat.cast_succ, show (2*((j : ℝ)+1)+1)*θ = (2*j+1)*θ + 2*θ by ring,
        sin_add, ← ha, ← hb, sin_two_mul]
      ring
    · rw [Nat.cast_succ, show (2*((j : ℝ)+1)+1)*θ = (2*j+1)*θ + 2*θ by ring,
        cos_add, ← ha, ← hb, sin_two_mul]
      ring

theorem amplified_mass (U : Unitary I) (i : I) (E : Finset I) (θ : ℝ)
    (h : sin θ ^ 2 = QROM.acceptMass E (prepared U i)) (j : ℕ) :
    QROM.acceptMass E (amplified U i E j) = sin ((2 * (j : ℝ) + 1) * θ) ^ 2 := by
  obtain ⟨a, b, eq, ha, _⟩ := rotation U i E θ h j
  rw [eq, weighted_mass, ← h, ← ha, mul_pow]

/-- The actual measured probability, averaged over the uniformly selected
iteration count, has the scalar value used in the amplification bounds. -/
theorem randomized_mass (U : Unitary I) (i : I) (E : Finset I) (L : ℕ) :
    (∑ j ∈ Finset.range L, QROM.acceptMass E (amplified U i E j)) / L =
      success L (QROM.acceptMass E (prepared U i)) := by
  let p := QROM.acceptMass E (prepared U i)
  have h0 : 0 ≤ p := QROM.acceptMass_nonneg E _
  have h1 : p ≤ 1 := by
    have h := mass_split E (prepared U i)
    rw [show ‖prepared U i‖ = 1 by simp [prepared]] at h
    unfold p
    linarith [sq_nonneg ‖keep E (prepared U i)‖]
  have angle : sin (arcsin (Real.sqrt p)) ^ 2 = p := by
    rw [sin_arcsin (by linarith [sqrt_nonneg p]) (sqrt_le_one.mpr h1), sq_sqrt h0]
  unfold success average
  exact congrArg (· / (L : ℝ)) (Finset.sum_congr rfl fun j _ =>
    amplified_mass U i E _ angle j)

end
end Frodo.Security.RewindAmplify
