import SecurityProofs.Lattice.Product
import SecurityProofs.Lattice.OHCP

/-! The ideal OHCP response varies continuously with the log width.
The estimate is in total variation against every measurable batch event. -/
namespace Frodo.Security.Lattice.BDDLipschitz
open MeasureTheory ProbabilityTheory
open scoped BigOperators ENNReal NNReal
noncomputable section

def pdf (s x : ℝ) : ℝ := s⁻¹ * Real.exp (-Real.pi * x^2 / s^2)
private def var (s : ℝ) : ℝ≥0 := ⟨s^2 / (2*Real.pi),by positivity⟩
private theorem var_ne {s : ℝ} (hs : 0 < s) : var s ≠ 0 := by
  have hp : 0 < s^2 / (2*Real.pi) := by positivity
  exact ne_of_gt hp

theorem pdf_eq {s : ℝ} (hs : 0 < s) : pdf s = gaussianPDFReal 0 (var s) := by
  funext x
  simp only [pdf, gaussianPDFReal, var, sub_zero]
  change s⁻¹ * Real.exp (-Real.pi * x ^ 2 / s ^ 2) =
    (Real.sqrt (2 * Real.pi * (s ^ 2 / (2 * Real.pi))))⁻¹ * Real.exp (-x ^ 2 / (2 * (s ^ 2 / (2 * Real.pi))))
  rw [show 2*Real.pi*(s^2/(2*Real.pi)) = s^2 by field_simp, Real.sqrt_sq hs.le]
  congr 2
  field_simp

theorem gaussian_eq {s : ℝ} (hs : 0 < s) : gaussian s = BDDProduct.weighted volume (pdf s) := by
  rw [pdf_eq hs]
  exact gaussianReal_of_var_ne_zero _ (var_ne hs)

/-- Pointwise common component between two widths of a centered Gaussian. -/
theorem overlap {u v : ℝ} (hu : 0 < u) (huv : u ≤ v) (x : ℝ) :
    (u/v)*pdf u x ≤ pdf v x := by
  have hv := hu.trans_le huv
  have le : Real.pi*x^2/v^2 ≤ Real.pi*x^2/u^2 :=
    div_le_div_of_nonneg_left (mul_nonneg Real.pi_pos.le (sq_nonneg x))
      (sq_pos_of_pos hu) (pow_le_pow_left₀ hu.le huv 2)
  have ex : Real.exp (-Real.pi*x^2/u^2) ≤ Real.exp (-Real.pi*x^2/v^2) :=
    Real.exp_le_exp.mpr (by simpa only [neg_mul,neg_div] using neg_le_neg le)
  unfold pdf
  rw [←mul_assoc,show u/v*u⁻¹ = v⁻¹ by field_simp [hu.ne',hv.ne']]
  exact mul_le_mul_of_nonneg_left ex (inv_nonneg.mpr hv.le)

/-- Statistical distance for a full batch of true Gaussian samples. -/
theorem gaussian_event {u v : ℝ} (hu : 0 < u) (huv : u ≤ v) (m : ℕ) (S : Set (Fin m → ℝ))
    (hS : MeasurableSet S) :
    |(Measure.pi (fun _ : Fin m => gaussian u)).real S - (Measure.pi (fun _ : Fin m => gaussian v)).real S| ≤
      (m:ℝ)*(1-u/v) := by
  have hv := hu.trans_le huv
  have integrable {s : ℝ} (h : 0 < s) : Integrable (pdf s) := pdf_eq h ▸ integrable_gaussianPDFReal 0 (var s)
  have pos {s : ℝ} (h : 0 < s) (x : ℝ) : 0 ≤ pdf s x := by unfold pdf; positivity
  have norm {s : ℝ} (h : 0 < s) : ∫ y, pdf s y = 1 := by
    rw [pdf_eq h,integral_gaussianPDFReal_eq_one 0 (var_ne h)]
  rw [gaussian_eq hu,gaussian_eq hv]
  exact BDDProduct.batch_gap volume (integrable hu) (integrable hv) (pos hu) (pos hv) (norm hu) (norm hv)
    (div_nonneg hu.le hv.le) ((div_le_one hv).mpr huv) (overlap hu huv) m S hS

/-- A move by h ≥ 0 in the log-width query has acceptance gap at most mh.
The event can include reduction modulo the torus, secret-dependent shifts,
rounding, and arbitrary tests of the resulting outputs. -/
theorem query_lipschitz {V : Type*} [NormedAddCommGroup V] (r s t h : ℝ)
    (hs : 0 < s) (hh : 0 ≤ h) (v : V) (m : ℕ) (S : Set (Fin m → ℝ)) (hS : MeasurableSet S) :
    let width := fun k => Real.sqrt (BDDKernel.variance (Real.exp k*r) s v)
    |(Measure.pi (fun _ : Fin m => gaussian (width t))).real S -
      (Measure.pi (fun _ : Fin m => gaussian (width (t+h)))).real S| ≤ (m:ℝ)*h := by
  let Vt := fun k => BDDKernel.variance (Real.exp k*r) s v
  have Vpos (k : ℝ) : 0 < Vt k := by dsimp [Vt,BDDKernel.variance]; positivity
  have cmp := BDDOHCP.scale_ratio r s t hh v
  have sm : Real.sqrt (Vt t) ≤ Real.sqrt (Vt (t+h)) := Real.sqrt_le_sqrt cmp.1
  have big : Real.sqrt (Vt (t+h)) ≤ Real.exp h * Real.sqrt (Vt t) := by
    have sq := Real.sqrt_le_sqrt cmp.2
    simpa only [Real.sqrt_mul (sq_nonneg (Real.exp h)),Real.sqrt_sq (Real.exp_pos h).le] using sq
  have ratio : Real.exp (-h) ≤ Real.sqrt (Vt t) / Real.sqrt (Vt (t+h)) := by
    rw [Real.exp_neg,le_div_iff₀ (Real.sqrt_pos.mpr (Vpos _)),←div_eq_inv_mul,div_le_iff₀ (Real.exp_pos _)]
    simpa [mul_comm] using big
  apply (gaussian_event (Real.sqrt_pos.mpr (Vpos t)) sm m S hS).trans
  apply mul_le_mul_of_nonneg_left _ (Nat.cast_nonneg m)
  linarith [Real.add_one_le_exp (-h)]

end
end Frodo.Security.Lattice.BDDLipschitz
