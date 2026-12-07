import SecurityProofs.Shared.NoiseMixture

/-! A common private table or collection of Gaussian rows can have infinite
support. Average the two winning probabilities under the same setup law. -/
namespace Frodo.Security.Figure5FreshAverage
open scoped ENNReal
noncomputable section

variable {S X K E T : Type}

private theorem mass_bind (μ : PMF S) (f : S → PMF X) (x : X) :
    HasSum (fun s => (μ s).toReal * (f s x).toReal) ((μ.bind f) x).toReal := by
  have hn : ∑' s, μ s * f s x ≠ ⊤ := (μ.bind f).apply_ne_top x
  rw [PMF.bind_apply, ENNReal.tsum_toReal_eq (fun s => ENNReal.mul_ne_top (μ.apply_ne_top _) ((f s).apply_ne_top _))]
  simpa only [ENNReal.toReal_mul] using ENNReal.hasSum_toReal hn

/-- A one-sided bound on an atom is preserved by any common setup PMF. -/
theorem bind_le_add (μ : PMF S) (f g : S → PMF X) (x : X) (ε : ℝ)
    (h : ∀ s, (f s x).toReal ≤ (g s x).toReal + ε) :
    ((μ.bind f) x).toReal ≤ ((μ.bind g) x).toReal + ε := by
  have left := mass_bind μ f x
  have right := (mass_bind μ g x).add ((AdaptiveNoise.mass_sum μ).mul_right ε)
  simp only [one_mul] at right
  rw [← left.tsum_eq, ← right.tsum_eq]
  apply left.summable.tsum_le_tsum _ right.summable
  intro s
  simpa only [mul_add, AdaptiveNoise.mass] using mul_le_mul_of_nonneg_left (h s) (ENNReal.toReal_nonneg (a:=μ s))

theorem bind_gap (μ : PMF S) (f g : S → PMF X) (x : X) (ε : ℝ)
    (h : ∀ s, |(f s x).toReal - (g s x).toReal| ≤ ε) :
    |((μ.bind f) x).toReal - ((μ.bind g) x).toReal| ≤ ε := by
  have up := bind_le_add μ f g x ε (fun s => by linarith [(abs_le.mp (h s)).2])
  have down := bind_le_add μ g f x ε (fun s => by linarith [(abs_le.mp (h s)).1])
  exact abs_le.mpr ⟨by linarith, by linarith⟩

/-- Move a hidden seed draw past the independent full table, key row and
encryption row, preserving their joint law and any subsequent use of all four. -/
theorem seed_inside (seeds : PMF S) (tables : PMF T) (keys : PMF K) (enc : PMF E)
    (finish : S → T → K → E → PMF X) :
    (seeds.bind fun s => tables.bind fun t => keys.bind fun k => enc.bind (finish s t k)) =
      tables.bind fun t => keys.bind fun k => enc.bind fun e => seeds.bind fun s => finish s t k e := by
  rw [PMF.bind_comm seeds tables]
  apply congrArg tables.bind
  funext t
  rw [PMF.bind_comm seeds keys]
  apply congrArg keys.bind
  funext k
  exact PMF.bind_comm seeds enc _

/-- For Definition 7's normalized IND advantage, one bound on the winning
event produces twice the corresponding additive probability error. -/
theorem ind_le_of_win_gap {a b ε : ℝ} (h : |a-b| ≤ ε) :
    2 * |a-1/2| ≤ 2 * |b-1/2| + 2*ε := by
  have t := abs_sub_le a b (1/2 : ℝ)
  linarith

end
end Frodo.Security.Figure5FreshAverage
