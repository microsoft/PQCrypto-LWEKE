import SecurityProofs.Lattice.RoundingPrecision
import SecurityProofs.Classical.Figure5.FiniteGaussian
import SecurityProofs.Lattice.GaussianSampler.Pi

/-! Fixed-coin sampling of a scalar Gaussian. The coarse integer table lower-bounds
the density on complete bins. A second random word selects a sub-bin without
expanding the table. Both words are ordinary uniform finite words. -/
namespace Frodo.Security.Lattice.BDDFiniteGaussian
open MeasureTheory ProbabilityTheory Set BDDRoundingPrecision Figure5FiniteLookup Figure5FiniteGaussian
open scoped ENNReal
open private Figure5FiniteLookup.pick_sum Figure5FiniteLookup.complement from SecurityProofs.Classical.Figure5.FiniteLookup
open private Figure5GaussianRect.expLower_le from SecurityProofs.Classical.Figure5.GaussianRect
set_option maxHeartbeats 600000
set_option maxRecDepth 4000

/-- The coarse cell [z/H,(z+1)/H) receives a pointwise density lower bound. -/
def density (H prec order : ℕ) (z : ℤ) : ℚ :=
  let d := max |(z:ℚ)| |(z:ℚ)+1| / H
  Figure5GaussianRect.expLower (piTop prec*d^2) order

def lower (H prec order : ℕ) (z : ℤ) : ℚ := density H prec order z / H

def sampleCode (H prec order radius b j : ℕ) (w : Fin (2^b)) (u : Fin (2^j)) : ℤ :=
  draw (table b radius (lower H prec order)) w * (2:ℤ)^j + (u.val:ℤ)

/-- For rational Gaussian width and offset, modular rounding is executable. -/
def scalar (s : ℚ) (H prec order radius b j : ℕ) (w : Fin (2^b)) (u : Fin (2^j)) : ℚ :=
  s*(sampleCode H prec order radius b j w u:ℚ)/(H*2^j)

def label (q : ℕ) (offset s : ℚ) (H prec order radius b j : ℕ)
    (w : Fin (2^b)) (u : Fin (2^j)) : ZMod q :=
  (⌊(q:ℚ)*(offset + scalar s H prec order radius b j w u)+1/2⌋ : ℤ)

def deficit (H prec order radius b : ℕ) : ℚ := discrepancy b radius (lower H prec order)

theorem comparisons (H prec order radius b j : ℕ) (w : Fin (2^b)) (_u : Fin (2^j)) :
    Figure5FiniteGaussian.comparisons (table b radius (lower H prec order)) w.val ≤ 2*radius+1 :=
  online_bound .. 

private theorem density_pos (H prec order : ℕ) (z : ℤ) : 0 ≤ density H prec order z := by
  unfold density Figure5GaussianRect.expLower; positivity

private theorem density_le (H prec order : ℕ) (hH : 0<H) (z : ℤ) (x : ℝ)
    (hz : (z:ℝ) ≤ H*x) (hz' : H*x ≤ (z:ℝ)+1) :
    (density H prec order z : ℝ) ≤ BDDLipschitz.pdf 1 x := by
  let A : ℚ := max |(z:ℚ)| |(z:ℚ)+1|/H
  have hHp : 0<(H:ℝ) := by exact_mod_cast hH
  have hA : |x| ≤ (A:ℝ) := by
    dsimp [A];push_cast
    apply (le_div_iff₀ hHp).mpr
    rw [mul_comm,←abs_of_pos hHp,←abs_mul]
    apply abs_le.mpr
    constructor
    · linarith [le_max_left |(z:ℝ)| |(z:ℝ)+1|,neg_abs_le (z:ℝ)]
    · linarith [le_max_right |(z:ℝ)| |(z:ℝ)+1|,le_abs_self ((z:ℝ)+1)]
  have sq : x^2 ≤ (A:ℝ)^2 := (sq_abs x) ▸ (pow_le_pow_left₀ (abs_nonneg x) hA 2)
  apply (Figure5GaussianRect.expLower_le (piTop prec*A^2) order).trans
  simp only [BDDLipschitz.pdf,inv_one,one_mul,one_pow,div_one,Rat.cast_mul,Rat.cast_pow]
  have v := mul_le_mul ((piTop_bounds prec).1) sq (sq_nonneg x)
    (Real.pi_pos.le.trans ((piTop_bounds prec).1))
  exact Real.exp_le_exp.mpr (by linarith)

noncomputable section

/-- Integer containing the quantized value of a real Gaussian. -/
def quantized (G : ℕ) : PMF ℤ :=
  let f := fun x : ℝ => ⌊(G:ℝ)*x⌋
  have mf : Measurable f := Int.measurable_floor.comp (measurable_const.mul measurable_id)
  letI : IsProbabilityMeasure ((gaussian 1).map f) := isProbabilityMeasure_map mf.aemeasurable
  ((gaussian 1).map f).toPMF

private theorem atom (G : ℕ) (hG : 0<G) (k : ℤ) : ((quantized G) k).toReal =
    (gaussian 1).real (Ico ((k:ℝ)/G) (((k:ℝ)+1)/G)) := by
  have p : 0<(G:ℝ) := by exact_mod_cast hG
  have mf : Measurable (fun x : ℝ => ⌊(G:ℝ)*x⌋) := Int.measurable_floor.comp (measurable_const.mul measurable_id)
  change (((gaussian 1).map _ ) {k}).toReal = _
  rw [Measure.map_apply mf (measurableSet_singleton k)]
  congr 2
  ext x
  change ⌊(G:ℝ)*x⌋=k ↔ (k:ℝ)/G≤x ∧ x<((k:ℝ)+1)/G
  rw [Int.floor_eq_iff,div_le_iff₀ p,lt_div_iff₀ p,mul_comm]

theorem fine_atom (H prec order j : ℕ) (hH : 0<H) (z : ℤ) (u : Fin (2^j)) :
    (lower H prec order z : ℝ)/(2:ℝ)^j ≤
      ((quantized (H*2^j)) (z*(2:ℤ)^j+u.val)).toReal := by
  let G := H*2^j
  have hg : 0<G := Nat.mul_pos hH (by positivity)
  have gp : 0<(G:ℝ) := by exact_mod_cast hg
  let k : ℤ := z*2^j+u.val
  let l : ℝ := (k:ℝ)/G
  let r : ℝ := ((k:ℝ)+1)/G
  let t := density H prec order z
  have width : r-l=(G:ℝ)⁻¹ := by dsimp [r,l]; field_simp <;> ring
  have hm (x : ℝ) (hx : x∈Ico l r) : (t:ℝ) ≤ BDDLipschitz.pdf 1 x := by
    have hu : (u.val:ℝ)+1 ≤ (2:ℝ)^j := by exact_mod_cast u.isLt
    have hu0 : 0≤(u.val:ℝ) := Nat.cast_nonneg _
    have lo := (div_le_iff₀ gp).mp hx.1
    have hi := (lt_div_iff₀ gp).mp hx.2
    dsimp [k,G] at lo hi;push_cast at lo hi
    have jpos : 0 < (2:ℝ)^j := by positivity
    apply density_le H prec order hH z x
    · apply le_of_mul_le_mul_right (a:= (2:ℝ)^j) _ jpos
      nlinarith only [lo,hu0]
    · apply le_of_mul_le_mul_right (a:= (2:ℝ)^j) _ jpos
      nlinarith only [hi,hu]
  rw [atom _ hg,BDDLipschitz.gaussian_eq zero_lt_one]
  change _ ≤ (BDDProduct.weighted volume (BDDLipschitz.pdf 1)).real (Ico l r)
  have val : (density H prec order z:ℝ)*(G:ℝ)⁻¹ ≤
      (BDDProduct.weighted volume (BDDLipschitz.pdf 1)).real (Ico l r) := by
    have e : ENNReal.ofReal (t:ℝ) * volume (Ico l r) ≤ BDDProduct.weighted volume (BDDLipschitz.pdf 1) (Ico l r) := by
      rw [BDDProduct.weighted,withDensity_apply _ measurableSet_Ico,←setLIntegral_const]
      exact setLIntegral_mono' measurableSet_Ico fun x hx => ENNReal.ofReal_le_ofReal (hm x hx)
    have fin : BDDProduct.weighted volume (BDDLipschitz.pdf 1) (Ico l r) ≠ ⊤ := by
      rw [←BDDLipschitz.gaussian_eq zero_lt_one];exact measure_ne_top _ _
    have h := ENNReal.toReal_mono fin e
    simpa only [Measure.real,Real.volume_Ico,width,ENNReal.toReal_mul,
      ENNReal.toReal_ofReal (show 0 ≤ (t:ℝ) by exact_mod_cast density_pos H prec order z),
      ENNReal.toReal_ofReal (inv_nonneg.mpr gp.le)] using h
  apply le_trans _ val
  dsimp [lower,G];push_cast
  rw [div_div,div_eq_mul_inv]

end
end Frodo.Security.Lattice.BDDFiniteGaussian
