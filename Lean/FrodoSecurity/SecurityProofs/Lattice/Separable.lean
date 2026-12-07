import SecurityProofs.Lattice.RankOne

/-! Shifted Gaussian smoothing on rectangular lattices of arbitrary finite
dimension. The squared widths are measured in units of the corresponding
orthogonal lattice spacings. The error is the exact mass of the nonzero
dual integer vectors. -/
namespace Frodo.Security.Lattice.BDDSeparable

open MeasureTheory
open scoped BigOperators
noncomputable section

private theorem tensor_sum (d : ℕ) (f : Fin d → ℤ → ℝ) (nn : ∀ i z, 0 ≤ f i z)
    (summable : ∀ i, Summable (f i)) :
    HasSum (fun z : Fin d → ℤ => ∏ i, f i (z i)) (∏ i, ∑' t, f i t) := by
  classical
  induction d with
  | zero => simp
  | succ d ih =>
    have tail := ih (fun i => f i.succ) (fun i => nn i.succ) (fun i => summable i.succ)
    let g (z : Fin d → ℤ) := ∏ i, f i.succ (z i)
    have gn (z : Fin d → ℤ) : 0 ≤ g z := Finset.prod_nonneg (fun i _ => nn i.succ (z i))
    have hs : Summable (fun v : ℤ × (Fin d → ℤ) => f 0 v.1 * g v.2) :=
      (summable 0).mul_of_nonneg tail.summable (nn 0) gn
    have both := (summable 0).hasSum.mul tail hs
    rw [Fin.prod_univ_succ]
    apply (Fin.consEquiv (fun _ : Fin (d+1) => ℤ)).hasSum_iff.mp
    convert both using 1
    funext z
    simp [Function.comp_def,Fin.prod_univ_succ,Fin.consEquiv,g]

private def weight (a x : ℝ) (n : ℤ) : ℝ := Real.exp (-Real.pi/a*((n:ℝ)-x)^2)

private theorem primal_summable {a : ℝ} (ha : 0 < a) (x : ℝ) : Summable (weight a x) := by
  have h := (BDDRankOne.dual_summable (show 0 < 1/(2*a) by positivity)).mul_left (Real.exp (Real.pi/a*x^2))
  apply Summable.of_nonneg_of_le (fun _ => (Real.exp_pos _).le) _ h
  intro n
  unfold BDDRankOne.dualWeight
  rw [← Real.exp_add,Real.exp_le_exp]
  have bound := mul_nonneg (show 0 ≤ Real.pi / (2*a) by positivity) (sq_nonneg ((n:ℝ)-2*x))
  linarith only [show -Real.pi/a*((n:ℝ)-x)^2 =
    Real.pi/a*x^2 + -Real.pi*(1/(2*a))*(n:ℝ)^2 - Real.pi/(2*a)*((n:ℝ)-2*x)^2 by ring,bound]

/-- Normalized mass of the translated separable Gaussian on the whole
integer lattice, as one sum over all integer vectors. -/
def mass {d : ℕ} (a x : Fin d → ℝ) : ℝ :=
  (∏ i, 1/(a i)^(1/2:ℝ)) * ∑' z : Fin d → ℤ,
    Real.exp (∑ i, -Real.pi / a i * ((z i:ℝ)-x i)^2)

theorem mass_factor {d : ℕ} (a x : Fin d → ℝ) (ha : ∀ i, 0 < a i) :
    mass a x = ∏ i, BDDRankOne.mass (a i) (x i) := by
  have h := (tensor_sum d (fun i => weight (a i) (x i))
    (fun _ _ => (Real.exp_pos _).le) (fun i => primal_summable (ha i) (x i))).tsum_eq
  simp only [weight] at h
  simp only [mass,Real.exp_sum, h,BDDRankOne.mass,Finset.prod_mul_distrib]

/-- Nonzero dual mass in dimension d, excluding only the zero vector. -/
def dualTail {d : ℕ} (a : Fin d → ℝ) : ℝ :=
  ∑' z : Fin d → ℤ, if z = 0 then 0 else Real.exp (∑ i, -Real.pi * a i * (z i:ℝ)^2)

/-- The exact tensor error includes mixed nonzero frequencies. -/
theorem dual_factor {d : ℕ} (a : Fin d → ℝ) (ha : ∀ i, 0 < a i) :
    dualTail a = (∏ i, (1+BDDRankOne.dualTail (a i))) - 1 := by
  let f := fun z : Fin d → ℤ => ∏ i, BDDRankOne.dualWeight (a i) (z i)
  have one (i : Fin d) : (∑' n, BDDRankOne.dualWeight (a i) n) = 1+BDDRankOne.dualTail (a i) := by
    rw [(BDDRankOne.dual_summable (ha i)).tsum_eq_add_tsum_ite 0]
    simp [BDDRankOne.dualWeight,BDDRankOne.dualTail]
  have hs := tensor_sum d (fun i => BDDRankOne.dualWeight (a i)) (fun _ _ => (Real.exp_pos _).le)
    (fun i => BDDRankOne.dual_summable (ha i))
  have full : (∑' z, f z) = ∏ i, (1+BDDRankOne.dualTail (a i)) := by simpa only [f,one] using hs.tsum_eq
  have zero : f 0 = 1 := by simp [f,BDDRankOne.dualWeight]
  have split := (show Summable f from hs.summable).tsum_eq_add_tsum_ite 0
  rw [full,zero] at split
  unfold dualTail
  simp_rw [Real.exp_sum]
  change (∑' z, if z = 0 then 0 else f z) = _
  linarith

private theorem prod_error {ι : Type} (I : Finset ι) (v e : ι → ℝ)
    (en : ∀ i, 0 ≤ e i) (bd : ∀ i, |v i-1| ≤ e i) :
    |(∏ i ∈ I, v i)-1| ≤ (∏ i ∈ I, (1+e i))-1 := by
  classical
  induction I using Finset.induction_on with
  | empty => simp
  | insert i s hi ih =>
    rw [Finset.prod_insert hi,Finset.prod_insert hi]
    let V := ∏ j ∈ s, v j
    let E := ∏ j ∈ s, (1+e j)
    have hV : |V-1| ≤ E-1 := ih
    have hv : |v i| ≤ 1+e i := by
      have := abs_add_le (v i-1) 1
      rw [sub_add_cancel,abs_one] at this
      linarith [bd i]
    calc
      _ = |v i*(V-1)+(v i-1)| := congrArg abs (by ring)
      _ ≤ |v i| * |V-1| + |v i-1| := by rw [← abs_mul]; exact abs_add_le _ _
      _ ≤ (1+e i)*(E-1)+e i :=
        add_le_add (mul_le_mul hv hV (abs_nonneg _) (by linarith [en i])) (bd i)
      _ = _ := by ring

theorem smoothing {d : ℕ} (a x : Fin d → ℝ) (ha : ∀ i, 0 < a i) :
    |mass a x - 1| ≤ dualTail a := by
  rw [mass_factor a x ha, dual_factor a ha]
  apply prod_error
  · intro i; apply tsum_nonneg; intro z; split; exact le_rfl; exact (Real.exp_pos _).le
  · exact fun i => BDDRankOne.smoothing (ha i) (x i)

/-- A common one-dimensional smoothing bound yields (1+η)^d − 1
for the d-dimensional lattice. The statement also applies when d = 0. -/
theorem uniform_tail {d : ℕ} (a : Fin d → ℝ) (ha : ∀ i, 0 < a i) (η : ℝ)
    (h : ∀ i, BDDRankOne.dualTail (a i) ≤ η) :
    dualTail a ≤ (1+η)^d-1 := by
  rw [dual_factor a ha]
  apply sub_le_sub_right
  have en (i : Fin d) : 0 ≤ BDDRankOne.dualTail (a i) := by
    apply tsum_nonneg; intro z; split; exact le_rfl; exact (Real.exp_pos _).le
  have hle : ∀ s : Finset (Fin d), (∏ i ∈ s, (1 + BDDRankOne.dualTail (a i))) ≤ ∏ _i ∈ s, (1 + η) := by
    intro s; classical
    induction s using Finset.induction_on with
    | empty => simp
    | insert j s hj ih =>
      rw [Finset.prod_insert hj, Finset.prod_insert hj]
      exact mul_le_mul (add_le_add_right (h j) 1) ih
        (Finset.prod_nonneg fun i _ => add_nonneg zero_le_one (en i))
        ((add_nonneg zero_le_one (en j)).trans (add_le_add_right (h j) 1))
  simpa using hle Finset.univ

theorem product_event {d : ℕ} {X : Type*} [MeasurableSpace X] (μ : Measure X) [IsProbabilityMeasure μ]
    (a : Fin d → ℝ) (ha : ∀ i, 0 < a i) {ε : ℝ} (he : 0 ≤ ε) (he1 : ε < 1)
    (tail : dualTail a ≤ ε) (shift : X → Fin d → ℝ) (hm : ∀ i, Measurable (fun x => shift x i))
    (m : ℕ) (E : Set (Fin m → X)) (hE : MeasurableSet E) :
    |(BDDSmoothingTV.tiltedRows μ (fun x => mass a (shift x)) m).real E -
      (Measure.pi fun _ : Fin m => μ).real E| ≤ m * (2*ε/(1+ε)) := by
  have band (x : X) : 1-ε ≤ mass a (shift x) ∧ mass a (shift x) ≤ 1+ε := by
    have s := abs_le.mp ((smoothing a (shift x) ha).trans tail)
    constructor <;> linarith [s.1,s.2]
  have meas : Measurable (fun x => mass a (shift x)) := by
    simp_rw [mass_factor a _ ha]
    exact Finset.measurable_prod _ (fun i _ => (BDDRankOne.measurable_mass _).comp (hm i))
  have integ : Integrable (fun x => mass a (shift x)) μ := by
    apply (integrable_const (1+ε)).mono' meas.aestronglyMeasurable
    apply Filter.Eventually.of_forall; intro x
    rw [Real.norm_eq_abs,abs_of_nonneg ((sub_pos.mpr he1).le.trans (band x).1)]
    exact (band x).2
  apply BDDSmoothingTV.product_event μ _ integ (K:=1) zero_lt_one he he1 _ m E hE
  simpa using band

/-- In physical orthogonal coordinates, step_i is the lattice spacing and
width_i the Gaussian width. The displacement u is in those same units. -/
def rectangularMass {d : ℕ} (step width u : Fin d → ℝ) : ℝ :=
  (∏ i, step i / width i) * ∑' z : Fin d → ℤ,
    Real.exp (∑ i, -Real.pi * (((z i:ℝ)*step i-u i)/width i)^2)

theorem rectangular_eq {d : ℕ} (step width u : Fin d → ℝ)
    (hst : ∀ i, 0 < step i) (hwi : ∀ i, 0 < width i) :
    rectangularMass step width u = mass (fun i => (width i/step i)^2) (fun i => u i/step i) := by
  unfold rectangularMass mass
  apply congrArg₂ (· * ·)
  · apply Finset.prod_congr rfl
    intro i _
    rw [← Real.sqrt_eq_rpow, Real.sqrt_sq (div_pos (hwi i) (hst i)).le]
    field_simp
  · apply tsum_congr; intro z
    apply congrArg Real.exp
    apply Finset.sum_congr rfl; intro i _
    have hs := (hst i).ne'
    have hw := (hwi i).ne'
    field_simp [hs, hw]

/-- Smoothing directly for a translated, anisotropic orthogonal lattice
sum. Each axis contributes its dual Gaussian at (width_i/step_i)^2. -/
theorem rectangular_smoothing {d : ℕ} (step width u : Fin d → ℝ)
    (hst : ∀ i, 0 < step i) (hwi : ∀ i, 0 < width i) :
    |rectangularMass step width u - 1| ≤
      (∏ i, (1+BDDRankOne.dualTail ((width i/step i)^2)))-1 := by
  let a := fun i => (width i/step i)^2
  have ha (i) : 0 < a i := sq_pos_of_pos (div_pos (hwi i) (hst i))
  rw [rectangular_eq step width u hst hwi]
  exact (smoothing a _ ha).trans_eq (dual_factor a ha)

/-- An explicit tail bound, obtained by comparing n² with n on the two
halves of the integer axis. -/
def geoTail (a : ℝ) : ℝ := 2 * Real.exp (-Real.pi*a) / (1-Real.exp (-Real.pi*a))

theorem dual_le_geometric {a : ℝ} (ha : 0 < a) : BDDRankOne.dualTail a ≤ geoTail a := by
  let r := Real.exp (-Real.pi*a)
  have r0 : 0 < r := Real.exp_pos _
  have r1 : r < 1 := Real.exp_lt_one_iff.mpr (mul_neg_of_neg_of_pos (neg_lt_zero.mpr Real.pi_pos) ha)
  have hnat (n : ℕ) : BDDRankOne.dualWeight a n ≤ r^n := by
    unfold BDDRankOne.dualWeight r
    rw [← Real.exp_nat_mul, Real.exp_le_exp, mul_comm (n:ℝ)]
    push_cast
    exact mul_le_mul_of_nonpos_left (by exact_mod_cast Nat.le_self_pow two_ne_zero n)
      (mul_nonpos_of_nonpos_of_nonneg (by linarith [Real.pi_pos]) ha.le)
  have hneg (n : ℕ) : BDDRankOne.dualWeight a (-(n+1 : ℤ)) ≤ r^n*r := by
    have even : BDDRankOne.dualWeight a (-(n+1:ℤ)) = BDDRankOne.dualWeight a ((n+1:ℕ):ℤ) := by
      simp only [BDDRankOne.dualWeight,Int.cast_neg,neg_sq,Int.cast_add,Int.cast_natCast,Int.cast_one,Nat.cast_add_one]
    rw [even,← pow_succ]
    exact hnat (n+1)
  have geometric := hasSum_geometric_of_lt_one r0.le r1
  have hi := hasSum_le (fun n : ℕ => add_le_add (hnat n) (hneg n))
    (BDDRankOne.dual_summable ha).hasSum.nat_add_neg_add_one (geometric.add (geometric.mul_right r))
  rw [(BDDRankOne.dual_summable ha).tsum_eq_add_tsum_ite 0] at hi
  change BDDRankOne.dualWeight a 0+BDDRankOne.dualTail a ≤ _ at hi
  rw [show BDDRankOne.dualWeight a 0=1 by simp [BDDRankOne.dualWeight]] at hi
  change BDDRankOne.dualTail a ≤ 2*r/(1-r)
  have eq : (1-r)⁻¹+(1-r)⁻¹*r = 1 + 2*r/(1-r) := by
    field_simp [(sub_pos.mpr r1).ne']; ring
  linarith

theorem rectangular_explicit {d : ℕ} (step width u : Fin d → ℝ)
    (hst : ∀ i, 0 < step i) (hwi : ∀ i, 0 < width i) :
    |rectangularMass step width u - 1| ≤
      (∏ i, (1+geoTail ((width i/step i)^2)))-1 := by
  apply (rectangular_smoothing step width u hst hwi).trans
  apply sub_le_sub_right
  have hle : ∀ s : Finset (Fin d),
      (∏ i ∈ s, (1 + BDDRankOne.dualTail ((width i / step i) ^ 2))) ≤
      ∏ i ∈ s, (1 + geoTail ((width i / step i) ^ 2)) := by
    intro s; classical
    induction s using Finset.induction_on with
    | empty => simp
    | insert j s hj ih =>
      rw [Finset.prod_insert hj, Finset.prod_insert hj]
      have hnn : ∀ i : Fin d, 0 ≤ 1 + BDDRankOne.dualTail ((width i / step i) ^ 2) := fun i =>
        add_nonneg zero_le_one (tsum_nonneg fun n => by split_ifs <;> [exact le_rfl; exact (Real.exp_pos _).le])
      have hstep := add_le_add_right (dual_le_geometric (sq_pos_of_pos (div_pos (hwi j) (hst j)))) 1
      exact mul_le_mul hstep ih (Finset.prod_nonneg fun i _ => hnn i) ((hnn j).trans hstep)
  exact hle Finset.univ


end
end Frodo.Security.Lattice.BDDSeparable
