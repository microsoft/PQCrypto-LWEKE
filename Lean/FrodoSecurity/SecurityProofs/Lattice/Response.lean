import SecurityProofs.Lattice.Mixing
import SecurityProofs.Lattice.Covariance

/-! The ideal radial oracle in PRS17 Lemma 5.4. All its probabilities are
those of the actual rounded LWE experiment with uniform rows and secret. -/
namespace Frodo.Security.Lattice.BDDResponse
open MeasureTheory
noncomputable section
variable {V : Type*} [NormedAddCommGroup V] [InnerProductSpace ℝ V]

def width (q : ℕ) (r s : ℝ) (v : V) (t : ℝ) :=
  Real.sqrt (BDDKernel.variance (Real.exp t*r) s ((q:ℝ)⁻¹ • v))

def oracle (q n m : ℕ) [NeZero q] (A : Set (Input q n m (ZMod q))) (r s : ℝ) (displacement : V) (t : ℝ) :=
  BDDDecision.acceptance q n m (width q r s displacement t) A

def null (q n m : ℕ) [NeZero q] (A : Set (Input q n m (ZMod q))) :=
  ((uniformLaw (Rows q n m)).prod (Measure.pi fun _ : Fin m => residueUniform q)).real A

/-- Two query centers and scales with the same scaled distance from the
hidden center yield exactly the same ideal decision probability. -/
theorem radial (q n m : ℕ) [NeZero q] (A : Set (Input q n m (ZMod q)))
    (r s t t' : ℝ) (x z z' : V) (same : Real.exp t*dist x z = Real.exp t'*dist x z') :
    oracle q n m A r s (x-z) t = oracle q n m A r s (x-z') t' := by
  have hq : (0:ℝ) < q := by exact_mod_cast Nat.pos_of_ne_zero (NeZero.ne q)
  simp only [oracle,width,BDDOHCP.radial hq,same]

/-- From a distinguishing advantage Δ at the target error width α,
the ideal oracle has that advantage at some permitted scale. At every
pair of scales it is m-Lipschitz. Its gap from null is bounded explicitly
in terms of the Gaussian width, without a large-width assumption. -/
theorem conditions (q n m : ℕ) [NeZero q] (A : Set (Input q n m (ZMod q)))
    {C α r Δ : ℝ} (hc : 1 < C) (ha : 0 < α) (hr : 0 < r) (x : V) (hx : 0 < ‖x‖)
    (near : ‖x‖ ≤ BDDOHCP.radius C α q r)
    (advantage : Δ ≤ |BDDDecision.acceptance q n m α A-null q n m A|) :
    let s := α/C
    let P := oracle q n m A r s x
    (∃ t : ℝ, 0 ≤ t ∧ Δ ≤ |P t-null q n m A|) ∧
    (∀ t t' : ℝ, |P t-P t'| ≤ m*|t-t'|) ∧
    ∀ t : ℝ, |P t-null q n m A| ≤ m*BDDSeparable.geoTail ((width q r s x t)^2) := by
  let s := α/C
  let P := oracle q n m A r s x
  have hs : 0 < s := div_pos ha (zero_lt_one.trans hc)
  have hq : (0:ℝ) < q := by exact_mod_cast Nat.pos_of_ne_zero (NeZero.ne q)
  refine ⟨?_,?_,?_⟩
  · let t := Real.log (BDDOHCP.radius C α q r/‖x‖)
    have reach := BDDOHCP.target_scale hc hq hr x hx near
    refine ⟨t,reach.1,?_⟩
    have atAlpha : width q r s x t = α := by
      unfold width
      rw [reach.2,Real.sqrt_sq ha.le]
    change Δ ≤ |BDDDecision.acceptance q n m (width q r s x t) A-null q n m A|
    rwa [atAlpha]
  · have step (t u : ℝ) (le : t ≤ u) : |P t - P u| ≤ m*(u-t) := by
      have H := BDDDecision.rounded_lipschitz q n m r s t (u-t) hs (sub_nonneg.mpr le)
        ((q:ℝ)⁻¹ • x) A
      have htu : t + (u - t) = u := by ring
      rw [htu] at H
      simpa only [P, oracle, width] using H
    intro t u
    rcases le_total t u with le | le
    · simpa only [abs_of_nonpos (sub_nonpos.mpr le),neg_sub] using step t u le
    · rw [abs_sub_comm,abs_of_nonneg (sub_nonneg.mpr le)]
      exact step u t le
  · intro t
    have pos : 0 < width q r s x t := by unfold width BDDKernel.variance; positivity
    exact BDDMixing.rounded_to_uniform q n m pos A

private theorem probability_gap {X Y : Type*} [MeasurableSpace X] [MeasurableSpace Y]
    (P : Measure X) [IsProbabilityMeasure P] (Q : Measure Y) [IsProbabilityMeasure Q]
    (E : Set X) (F : Set Y) : |P.real E - Q.real F| ≤ 1 := by
  rw [abs_le]
  constructor <;> linarith only [measureReal_nonneg (μ:=P) (s:=E),measureReal_nonneg (μ:=Q) (s:=F),
    measureReal_le_one (μ:=P) (s:=E),measureReal_le_one (μ:=Q) (s:=F)]

/-- The decay scale can grow with the bit precision of the desired
displacement, even when this exceeds the lattice dimension. -/
theorem exponential_decay_at (q n m : ℕ) [NeZero q] (A : Set (Input q n m (ZMod q))) (r s : ℝ) (hs : 0 < s)
    (x : V) (scale : ℝ) (large : Real.exp (-scale) ≤ (r/(q:ℝ))^2 * ‖x‖^2)
    (κ : ℝ) (k1 : 1 ≤ κ) (ks : 2*scale ≤ κ) (km : 2*(m:ℝ) ≤ κ) (t : ℝ) (ht : 0 ≤ t) :
    |oracle q n m A r s x t-null q n m A| ≤ 2*Real.exp (-t/κ) := by
  have kpos := zero_lt_one.trans_le k1
  have hq : (0:ℝ) < q := by exact_mod_cast Nat.pos_of_ne_zero (NeZero.ne q)
  let w := width q r s x t
  have hw : 0 < w := by unfold w width BDDKernel.variance; positivity
  by_cases small : 2*t ≤ κ
  · letI : IsProbabilityMeasure (residueUniform q) := inferInstanceAs (IsProbabilityMeasure (PMF.uniformOfFintype (ZMod q)).toMeasure)
    have one : |oracle q n m A r s x t-null q n m A| ≤ 1 := by
      unfold oracle null BDDDecision.acceptance integerTapesLaw
      exact probability_gap _ _ _ _
    apply one.trans
    have hdiv : t/κ ≤ 1/2 := (div_le_iff₀ kpos).mpr (by linarith)
    have e := Real.add_one_le_exp (-t/κ)
    rw [neg_div] at e ⊢
    linarith
  · have ts : scale ≤ t := by linarith
    have tm : (m:ℝ) ≤ t := by linarith
    have rate : 2*t ≤ Real.pi*w^2 := by
      have rad : w^2 = s^2 + (r/(q:ℝ))^2 * (Real.exp t*‖x‖)^2 := by
        unfold w width
        rw [Real.sq_sqrt (by unfold BDDKernel.variance; positivity)]
        convert BDDOHCP.radial hq r s t x (0:V) using 1 <;> simp
      have h := mul_le_mul_of_nonneg_left large (sq_nonneg (Real.exp t))
      have rat : Real.exp t ≤ (Real.exp t)^2 * Real.exp (-scale) := by
        rw [sq,←Real.exp_add,←Real.exp_add]
        exact Real.exp_le_exp.mpr (by linarith)
      have tl : t ≤ w^2 := by rw [rad]; nlinarith only [h,rat,Real.add_one_le_exp t,sq_nonneg s]
      exact (mul_le_mul_of_nonneg_left tl (by norm_num : (0:ℝ) ≤ 2)).trans
        (mul_le_mul_of_nonneg_right Real.two_le_pi (sq_nonneg w))
    let z := Real.exp (-Real.pi*w^2)
    let a := Real.exp (-t)
    have zp : z < 1 := Real.exp_lt_one_iff.mpr (by nlinarith [Real.pi_pos,sq_pos_of_pos hw])
    have apos : 0 < a := Real.exp_pos _
    have a1 : a ≤ 1 := Real.exp_le_one_iff.mpr (by linarith)
    have za : z ≤ a^2 := by
      dsimp only [z,a]; rw [sq (Real.exp (-t)),←Real.exp_add]; exact Real.exp_le_exp.mpr (by linarith)
    have ma : (m:ℝ)*a ≤ 1-a := by
      have h : (m:ℝ)+1 ≤ Real.exp t := by linarith [Real.add_one_le_exp t]
      have one : ((m:ℝ)+1)*a ≤ 1 := by
        dsimp [a]; rw [Real.exp_neg,←div_eq_mul_inv,div_le_one (Real.exp_pos t)]; exact h
      linarith
    have scaled : m*z ≤ a*(1-z) := by
      calc
        _ ≤ (m:ℝ)*a^2 := mul_le_mul_of_nonneg_left za (Nat.cast_nonneg m)
        _ ≤ a*(1-a) := by nlinarith only [mul_le_mul_of_nonneg_right ma apos.le]
        _ ≤ _ := mul_le_mul_of_nonneg_left (sub_le_sub_left (za.trans (by nlinarith [mul_nonneg apos.le (sub_nonneg.mpr a1)])) _) apos.le
    have h := BDDMixing.rounded_to_uniform q n m hw A
    apply h.trans
    calc
      _ = 2*((m:ℝ)*z/(1-z)) := by dsimp [z]; ring
      _ ≤ 2*a := mul_le_mul_of_nonneg_left ((div_le_iff₀ (sub_pos.mpr zp)).mpr scaled) (by norm_num)
      _ ≤ _ := mul_le_mul_of_nonneg_left (Real.exp_le_exp.mpr ((le_div_iff₀ kpos).mpr
        (by nlinarith only [mul_nonneg ht (sub_nonneg.mpr k1)]))) (by norm_num)


/-- The large-scale promise of PRS17 Proposition 4.4 with its stated
exponential form. The lower displacement bound is precisely the regime
in which Lemma 5.4 calls the hidden-center procedure; the small-displacement
case is sent to the nearest-plane decoder. -/
theorem exponential_decay (q n m : ℕ) [NeZero q] (A : Set (Input q n m (ZMod q))) (r s : ℝ) (hs : 0 < s)
    (x : V) (large : Real.exp (-(n:ℝ)) ≤ (r/(q:ℝ))^2 * ‖x‖^2)
    (κ : ℝ) (k1 : 1 ≤ κ) (kn : 2*(n:ℝ) ≤ κ) (km : 2*(m:ℝ) ≤ κ) (t : ℝ) (ht : 0 ≤ t) :
    |oracle q n m A r s x t-null q n m A| ≤ 2*Real.exp (-t/κ) := by
  exact exponential_decay_at q n m A r s hs x n large κ k1 kn km t ht

end
end Frodo.Security.Lattice.BDDResponse
