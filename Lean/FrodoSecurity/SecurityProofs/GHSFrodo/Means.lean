import SecurityProofs.GHSFrodo.Schedule
import SecurityProofs.GHSFrodo.SeedBounds

/-! The failure cost is concave in the correctness parameter. Only
one average over keys and the expansion table has to be controlled. -/
namespace Frodo.Security.GHSFrodo
open Figure5MixtureSecurity GHS5
open private SeedBounds.as_mean from SecurityProofs.GHSFrodo.SeedBounds
open scoped Classical
noncomputable section
set_option maxHeartbeats 350000

variable {X Y : Type} [Fintype X] [Fintype Y]

private theorem failure_average (μ : PMF X) (f : X → ℝ) (g d : ℕ) (ε t a : ℝ)
    (pos : ∀ x, 0 ≤ f x) (hi : mean μ f ≤ a) :
    mean μ (fun x => failurePrice g d (f x) ε t) ≤ failurePrice g d a ε t := by
  let A := (g:ℝ)*(2*Real.sqrt 2)
  let B := (d:ℝ)*(2*Real.sqrt ε+2*Real.sqrt (t*ε))
  have nn : 0 ≤ 2*A*B := by unfold A B; positivity
  have ha : 0 ≤ a :=
    (Finset.sum_nonneg fun x _ => mul_nonneg ENNReal.toReal_nonneg (pos x) :
      0 ≤ mean μ f).trans hi
  have poly (x : ℝ) (h : 0 ≤ x) :
      failurePrice g d x ε t = A^2*x + (2*A*B*Real.sqrt x + B^2) := by
    unfold failurePrice
    rw [← mul_assoc (g:ℝ),add_sq,mul_pow, Real.sq_sqrt h]
    unfold A B
    ring
  rw [show (fun x => failurePrice g d (f x) ε t) =
    (fun x => A^2*f x + (2*A*B*Real.sqrt (f x) + B^2)) from funext fun x => poly _ (pos x),
    poly _ ha,mean_add,mean_add,mean_scale,mean_scale,const_mean]
  exact add_le_add (mul_le_mul_of_nonneg_left hi (sq_nonneg A))
    (add_le_add (mul_le_mul_of_nonneg_left
      ((mean_sqrt μ f pos).trans (Real.sqrt_le_sqrt hi)) nn) le_rfl)

private theorem flat_eq [Nonempty X] (f : X → ℝ) :
    mean (PMF.uniformOfFintype X) f = DeferredSampling.mean f := SeedBounds.as_mean f

theorem integrated_failure [Nonempty X] (keys : X → PMF Y) (f : X → Y → ℝ)
    (g D : ℕ) (ε t δ : ℝ) (pos : ∀ x y, 0 ≤ f x y)
    (hi : DeferredSampling.mean (fun x => mean (keys x) (f x)) ≤ δ) :
    DeferredSampling.mean (fun x => mean (keys x)
      (fun y => failurePrice g D (f x y) ε t)) ≤ failurePrice g D δ ε t := by
  rw [← flat_eq] at hi ⊢
  refine (mean_mono _ (g:=fun x => failurePrice g D (mean (keys x) (f x)) ε t)
    (fun x _ => failure_average (keys x) (f x) g D ε t _ (pos x) le_rfl)).trans ?_
  exact failure_average _ _ g D ε t δ
    (fun x => Finset.sum_nonneg fun y _ => mul_nonneg ENNReal.toReal_nonneg (pos x y)) hi

section
local notation "μ" => DeferredSampling.mean

theorem integrate_screen [Nonempty X] (f hit F col bad : X → ℝ) (a v j φ κ β : ℝ)
    (q : ℕ) (amp : Bool)
    (step : ∀ t, f t ≤ a + coefficient q amp * hit t + F t + j + col t / 2 + bad t / 2)
    (det : μ hit ≤ v) (fail : μ F ≤ φ) (cols : ∀ t, col t ≤ κ) (exceptional : μ bad ≤ β) :
    μ f ≤ a + coefficient q amp * v + φ + j + κ/2 + β/2 := by
  have nn : 0 ≤ coefficient q amp := by unfold coefficient; split <;> positivity
  have c := (DeferredSampling.mean_le col (fun _ => κ) cols).trans_eq
    (DeferredSampling.mean_const κ)
  have add (l r : X → ℝ) : μ (fun x => l x + r x) = μ l + μ r := by
    simp only [DeferredSampling.mean,Finset.sum_add_distrib,add_div]
  have mul (k : ℝ) (l : X → ℝ) : μ (fun x => k * l x) = k * μ l := by
    simp only [DeferredSampling.mean,← Finset.mul_sum,mul_div_assoc]
  have half (l : X → ℝ) : μ (fun x => l x / 2) = μ l / 2 := by
    simp only [DeferredSampling.mean,← Finset.sum_div,div_right_comm _ (2 : ℝ)]
  refine (DeferredSampling.mean_le f _ step).trans ?_
  rw [add,add,add,add,add,DeferredSampling.mean_const,mul,DeferredSampling.mean_const,half,half]
  exact add_le_add (add_le_add (add_le_add (add_le_add
    (add_le_add le_rfl (mul_le_mul_of_nonneg_left det nn)) fail) le_rfl)
      (div_le_div_of_nonneg_right c (by norm_num)))
        (div_le_div_of_nonneg_right exceptional (by norm_num))

end
end
end Frodo.Security.GHSFrodo
