import SecurityProofs.Shared.NoiseMixture

/-! Averaging the oriented recovery and overlap tests preserves their
advantage in the game where a shared setup is sampled once. -/
namespace Frodo.Security.NoiseSignedAverage
open OracleComp NoiseMixture
open scoped Classical ENNReal
noncomputable section

variable {T : Type}

/-- Normalized ordinary IND advantage after sampling the common hidden setup. -/
def mixedAdv (μ : PMF T) (g : T → ProbComp Bool) :=
  2 * |((mixture μ g) (some true)).toReal - 1/2|

/-- A once-sampled common setup preserves totality of the IND experiment. -/
theorem mixture_total (μ : PMF T) (g : T → ProbComp Bool) (legal : ∀ z, probFailure (g z) = 0) :
    (mixture μ g) none = 0 := by
  rw [mixture,PMF.bind_apply]
  have zero (z) : (evalDist (g z)).run none = 0 := legal z
  simp [zero]

private def correctnessCoeff (u cap qG qP : ℕ) : ℝ :=
  if qP = 0 then 0 else ((qG + qP + u * cap : ℕ) : ℝ) * u

private theorem affine (u cap qG qP t messages salts : ℕ) (δ w h : ℝ) :
    Lemma2.correctedBound u cap qG qP t messages salts δ w h =
      w + h + correctnessCoeff u cap qG qP * δ +
        Lemma2.correctedBound u cap qG qP t messages salts 0 0 0 := by
  unfold Lemma2.correctedBound correctnessCoeff
  split <;> ring

/-- A pointwise upper bound using *oriented* recovery/overlap tests gives
a bound by the normalized advantages of the same two tests in mixed games.
The correctness quantity is also averaged under the common setup law. -/
theorem averaged (μ : PMF T) (w δ : T → ℝ) (recover overlap : T → ProbComp Bool)
    (u cap qG qP t messages salts : ℕ) (hw : ∀ z, w z ∈ Set.Icc 0 1)
    (hd : ∀ z, δ z ∈ Set.Icc 0 1)
    (le : ∀ z, w z ≤ Lemma2.correctedBound u cap qG qP t messages salts (δ z)
      (2*(atom (recover z)-1/2)) (2*(atom (overlap z)-1/2))) :
    avg μ w ≤ Lemma2.correctedBound u cap qG qP t messages salts (avg μ δ)
      (mixedAdv μ recover) (mixedAdv μ overlap) := by
  let a := correctnessCoeff u cap qG qP
  let b := Lemma2.correctedBound u cap qG qP t messages salts 0 0 0
  have norm := AdaptiveNoise.mass_sum μ
  have hr := (sum_bounded μ (fun z => atom (recover z)) (fun z => atom_range _)).mul_left 2
  have ho := (sum_bounded μ (fun z => atom (overlap z)) (fun z => atom_range _)).mul_left 2
  have hR := ((((hr.sub norm).add (ho.sub norm)).add ((sum_bounded μ δ hd).mul_left a))).add (norm.mul_left b)
  simp only [mul_one] at hR
  have hL := sum_bounded μ w hw
  have term (z : T) := mul_le_mul_of_nonneg_left ((le z).trans_eq (affine ..)) (ENNReal.toReal_nonneg (a:=μ z))
  have sum : avg μ w ≤ (2 * avg μ (fun z => atom (recover z)) - 1) +
      (2 * avg μ (fun z => atom (overlap z)) - 1) + a * avg μ δ + b := by
    rw [← hR.tsum_eq, ← hL.tsum_eq]
    apply hL.summable.tsum_le_tsum _ hR.summable
    intro z
    dsimp [AdaptiveNoise.mass]
    change (μ z).toReal * w z ≤ _
    calc
      _ ≤ _ := term z
      _ = _ := by dsimp only [a,b]; ring
  unfold mixedAdv
  rw [mixed_win,mixed_win,affine]
  apply sum.trans
  have rec_le := le_abs_self (avg μ (fun z => atom (recover z))-1/2)
  have hit_le := le_abs_self (avg μ (fun z => atom (overlap z))-1/2)
  change _ ≤ _ + _ + a * avg μ δ + b
  linarith

end
end Frodo.Security.NoiseSignedAverage
