import SecurityProofs.Lattice.GaussianSampler.Law

/-! Explicit tail, density approximation and finite-word errors for the
coarse sampler. All tuning parameters are integers. -/
namespace Frodo.Security.Lattice.BDDFiniteGaussian
open MeasureTheory Set Figure5FiniteGaussian BDDLipschitz
open scoped ENNReal
open private BDDFiniteGaussian.density_pos from SecurityProofs.Lattice.FiniteGaussian
noncomputable section
set_option maxHeartbeats 500000

def densityError (L H p N : ℕ) : ℝ :=
  4/(4*p+1)*((L:ℝ)+1)^2 + 16*((L:ℝ)+1)/H + (8*((L:ℝ)+1)^2)^2/(N+1)

private theorem exp_lip {a b : ℝ} (ha : 0≤a) (hab : a≤b) :
    Real.exp (-a) - Real.exp (-b) ≤ b-a := by
  have id : Real.exp (-b) = Real.exp (-a)*Real.exp (-(b-a)) := by rw [←Real.exp_add];congr 1;ring
  have t : 1-Real.exp (-(b-a)) ≤ b-a := by linarith [Real.add_one_le_exp (-(b-a))]
  have h := mul_le_mul_of_nonneg_left t (Real.exp_pos (-a)).le
  have h' := mul_le_mul_of_nonneg_right (Real.exp_le_one_iff.mpr (neg_nonpos.mpr ha)) (sub_nonneg.mpr hab)
  rw [id];linarith

private theorem density_approx (L H p N : ℕ) (hH : 0<H) (z : ℤ) (hz : |(z:ℝ)|≤L*H)
    (x : ℝ) (lo : (z:ℝ)≤H*x) (hi : H*x≤(z:ℝ)+1) :
    BDDLipschitz.pdf 1 x - (density H p N z:ℝ) ≤ densityError L H p N := by
  let M : ℝ := L+1
  let d : ℚ := max |(z:ℚ)| |(z:ℚ)+1|/H
  let P : ℝ := piTop p
  have hp : 0<(H:ℝ) := by exact_mod_cast hH
  have hone : (1:ℝ)≤H := by exact_mod_cast hH
  have hP := piTop_bounds p
  have p0 : 0≤P := Real.pi_pos.le.trans hP.1
  have p8 : P≤8 := by
    have g : 4/(4*(p:ℝ)+1)≤4 := (div_le_iff₀ (by positivity)).mpr (by nlinarith [Nat.cast_nonneg (α:=ℝ) p])
    dsimp [P];linarith [hP.2,Real.pi_lt_four]
  have d0 : 0≤(d:ℝ) := by dsimp [d];positivity
  have id : (d:ℝ)*H=max |(z:ℝ)| |(z:ℝ)+1| := by dsimp [d]; push_cast; field_simp
  have near (w : ℝ) (hw : |w-H*x|≤1) : |w|≤H*|x|+1 := by
    have t := abs_add_le (w-H*x) (H*x)
    rw [sub_add_cancel,abs_mul,abs_of_nonneg hp.le] at t;linarith
  have md : (d:ℝ) ≤ M := by
    apply (le_of_mul_le_mul_right (a:=(H:ℝ)) _ hp)
    rw [id]
    apply max_le
    · dsimp [M];nlinarith
    · have h := abs_add_le (z:ℝ) 1;rw [abs_one] at h
      dsimp [M];nlinarith
  have xd : |x| ≤ (d:ℝ) := by
    apply le_of_mul_le_mul_right (a:=(H:ℝ)) _ hp
    rw [id,mul_comm,←abs_of_pos hp,←abs_mul,abs_le]
    exact ⟨by linarith [neg_abs_le (z:ℝ),le_max_left |(z:ℝ)| |(z:ℝ)+1|],
      by linarith [le_abs_self ((z:ℝ)+1),le_max_right |(z:ℝ)| |(z:ℝ)+1|]⟩
  have small : (d:ℝ)-|x| ≤ (H:ℝ)⁻¹ := by
    rw [←one_div,le_div_iff₀ hp,sub_mul,id]
    have both : max |(z:ℝ)| |(z:ℝ)+1| ≤ H*|x|+1 :=
      max_le (near _ (abs_le.mpr ⟨by linarith,by linarith⟩))
        (near _ (abs_le.mpr ⟨by linarith,by linarith⟩))
    linarith
  have diff : (d:ℝ)^2-x^2 ≤ 2*M/H := by
    have mult := mul_le_mul small (show (d:ℝ)+|x|≤2*M by linarith) (by positivity : 0≤(d:ℝ)+|x|) (inv_nonneg.mpr hp.le)
    rw [←sq_abs x];rw [div_eq_inv_mul];nlinarith only [mult]
  have xx : x^2 ≤ (d:ℝ)^2 := (sq_abs x) ▸ pow_le_pow_left₀ (abs_nonneg x) xd 2
  have pd : Real.pi*x^2≤P*(d:ℝ)^2 := mul_le_mul hP.1 xx (sq_nonneg _) p0
  have clos := exp_lip (mul_nonneg Real.pi_pos.le (sq_nonneg x)) pd
  have M0 : 0≤M := d0.trans md
  have diff' := mul_le_mul_of_nonneg_left diff Real.pi_pos.le
  have scale : Real.pi*(2*M/H)≤16*M/H := by
    have h := mul_le_mul_of_nonneg_right Real.pi_lt_four.le (div_nonneg (mul_nonneg (by norm_num : (0:ℝ)≤2) M0) hp.le)
    simp only [div_eq_mul_inv] at h ⊢
    nlinarith only [h,mul_nonneg M0 (inv_nonneg.mpr hp.le)]
  have err := mul_le_mul (show P-Real.pi ≤ 4/(4*p+1) by dsimp [P];linarith [hP.2]) (pow_le_pow_left₀ d0 md 2)
    (sq_nonneg (d:ℝ)) (by positivity)
  have powB := pow_le_pow_left₀ (mul_nonneg p0 (sq_nonneg (d:ℝ))) (mul_le_mul p8 (pow_le_pow_left₀ d0 md 2) (sq_nonneg _) (by norm_num)) 2
  have R := expLower_error (x:=piTop p*d^2) (mul_nonneg (by exact_mod_cast (show 0≤(piTop p:ℝ) from p0)) (sq_nonneg _)) N
  push_cast at R
  have E := div_le_div_of_nonneg_right powB (by positivity : 0≤(N:ℝ)+1)
  change BDDLipschitz.pdf 1 x-(Figure5GaussianRect.expLower (piTop p*d^2) N:ℝ) ≤ _
  simp only [BDDLipschitz.pdf,inv_one,one_mul,one_pow,div_one,neg_mul]
  change _ ≤ 4/(4*p+1)*M^2+16*M/H+(8*M^2)^2/(N+1)
  dsimp only [P] at *
  nlinarith only [R,E,clos,err,diff',scale]

private theorem tail (L : ℕ) (hL : 0<L) (B : Set ℝ) (mb : MeasurableSet B) (far : ∀ x∈B,(L:ℝ)≤|x|) :
    (gaussian 1).real B ≤ 2/(L:ℝ)^2 := by
  let C := 2/(L:ℝ)^2
  have c0 : 0≤C := by dsimp [C];positivity
  have dom (x) (hx : x∈B) : BDDLipschitz.pdf 1 x≤C*BDDLipschitz.pdf 2 x := by
    have x2 : (L:ℝ)^2 ≤ x^2 := (sq_abs x) ▸ pow_le_pow_left₀ (Nat.cast_nonneg _) (far x hx) 2
    have pos : 0 < (L:ℝ)^2 := by positivity
    let t := 3*Real.pi*x^2/4
    have tx : (L:ℝ)^2 ≤ Real.exp t := by
      have p := mul_le_mul_of_nonneg_right Real.pi_gt_three.le (sq_nonneg x)
      dsimp [t];nlinarith [Real.add_one_le_exp (3*Real.pi*x^2/4)]
    have en : Real.exp (-t) ≤ ((L:ℝ)^2)⁻¹ := by rw [Real.exp_neg];exact inv_anti₀ pos tx
    have eq : BDDLipschitz.pdf 1 x=2*Real.exp (-t)*BDDLipschitz.pdf 2 x := by
      unfold BDDLipschitz.pdf
      simp only [inv_one,one_mul,one_pow,div_one]
      rw [show 2*Real.exp (-t)*((2:ℝ)⁻¹*Real.exp (-Real.pi*x^2/(2:ℝ)^2))=
        Real.exp (-t)*Real.exp (-Real.pi*x^2/(2:ℝ)^2) by ring,←Real.exp_add]
      congr 1;dsimp [t];ring
    rw [eq]
    apply mul_le_mul_of_nonneg_right _ (by unfold BDDLipschitz.pdf;positivity)
    simpa only [C,div_eq_mul_inv] using mul_le_mul_of_nonneg_left en (by norm_num : (0:ℝ)≤2)
  rw [BDDLipschitz.gaussian_eq zero_lt_one,Measure.real]
  have le : BDDProduct.weighted volume (BDDLipschitz.pdf 1) B ≤ ENNReal.ofReal C*(gaussian 2) B := by
    rw [BDDLipschitz.gaussian_eq (by norm_num : (0:ℝ)<2)]
    simp only [BDDProduct.weighted,withDensity_apply _ mb]
    rw [←lintegral_const_mul' _ _ ENNReal.ofReal_ne_top]
    apply setLIntegral_mono' mb;intro x hx
    simpa only [←ENNReal.ofReal_mul c0] using ENNReal.ofReal_le_ofReal (dom x hx)
  have bound := le.trans (mul_le_mul_left' (show (gaussian 2) B≤1 from prob_le_one) (ENNReal.ofReal C))
  rw [mul_one] at bound
  exact (ENNReal.toReal_mono ENNReal.ofReal_ne_top bound).trans_eq (ENNReal.toReal_ofReal c0)

/-- Total unassigned mass of the rational coarse table. Every term has an
explicit rate in its corresponding input parameter. -/
theorem deficit_bound (L H p N b : ℕ) (hL : 0<L) (hH : 0<H) :
    let r := L*H
    (deficit H p N r b:ℝ) ≤ 2/(L:ℝ)^2 + (2*(r:ℝ)+1)*(densityError L H p N / H + ((2:ℝ)^b)⁻¹) := by
  classical
  intro r
  let c := centers r
  let μ := gaussian 1
  let C (i : Fin (2*r+1)) := {x : ℝ | ⌊(H:ℝ)*x⌋=c i}
  let cover := ⋃ i,C i
  let d := densityError L H p N
  let w := counts b r (lower H p N)
  have hp : 0<(H:ℝ) := by exact_mod_cast hH
  have bg : 0<(2:ℝ)^b := by positivity
  have d0 : 0≤d := by dsimp [d,densityError]; positivity
  have rcast : (r:ℝ)=(L:ℝ)*H := by dsimp [r];push_cast;rfl
  have cf (i) : C i=Ico ((c i:ℝ)/H) (((c i:ℝ)+1)/H) := by
    ext x;change ⌊(H:ℝ)*x⌋=c i ↔ _
    simp only [mem_Ico,Int.floor_eq_iff,div_le_iff₀ hp,lt_div_iff₀ hp,mul_comm (H:ℝ)]
  have mC (i) : MeasurableSet (C i) := cf i ▸ measurableSet_Ico
  have mCover : MeasurableSet cover := MeasurableSet.iUnion mC
  have outside : μ.real coverᶜ ≤ 2/(L:ℝ)^2 := by
    apply tail L hL _ mCover.compl
    intro x hx
    by_contra! h
    have below : -(r:ℝ) < (H:ℝ)*x := by
      rw [rcast];nlinarith only [mul_lt_mul_of_pos_left (abs_lt.mp h).1 hp]
    have above : (H:ℝ)*x < r := by
      rw [rcast];nlinarith only [mul_lt_mul_of_pos_left (abs_lt.mp h).2 hp]
    have low : -(r:ℤ) ≤ ⌊(H:ℝ)*x⌋ := Int.le_floor.mpr (by push_cast;linarith)
    have high : ⌊(H:ℝ)*x⌋ ≤ (r:ℤ) := by exact_mod_cast (Int.floor_le ((H:ℝ)*x)).trans above.le
    let i : Fin (2*r+1) := ⟨(⌊(H:ℝ)*x⌋+(r:ℤ)).toNat,by omega⟩
    apply hx
    apply mem_iUnion.mpr ⟨i,?_⟩
    change ⌊(H:ℝ)*x⌋=(((⌊(H:ℝ)*x⌋+(r:ℤ)).toNat:ℕ):ℤ)-r
    rw [Int.toNat_of_nonneg (by omega)];ring
  have bin (i) : μ.real (C i) ≤ (w i:ℝ)/(2:ℝ)^b + (d/H+((2:ℝ)^b)⁻¹) := by
    let z := c i
    have hz : |(z:ℝ)|≤L*H := by
      have lo : -(r:ℤ) ≤ z := by change _ ≤ (i.val:ℤ)-r;omega
      have hi : z ≤ (r:ℤ) := by change (i.val:ℤ)-r ≤ _;have := i.isLt;omega
      rw [←rcast,abs_le];constructor <;> exact_mod_cast ‹_›
    let v := density H p N z
    have v0 : 0≤(v:ℝ) := by exact_mod_cast BDDFiniteGaussian.density_pos H p N z
    have hbin : μ.real (C i) ≤ ((v:ℝ)+d)/H := by
      have le : μ (C i) ≤ ENNReal.ofReal ((v:ℝ)+d)*volume (C i) := by
        rw [show μ=BDDProduct.weighted volume (BDDLipschitz.pdf 1) from BDDLipschitz.gaussian_eq zero_lt_one,
          BDDProduct.weighted,withDensity_apply _ (mC i),←setLIntegral_const]
        apply setLIntegral_mono' (mC i);intro x hx
        have h : ⌊(H:ℝ)*x⌋=z := hx
        obtain ⟨l,f⟩ := Int.floor_eq_iff.mp h
        exact ENNReal.ofReal_le_ofReal (by linarith [density_approx L H p N hH z hz x l f.le])
      have vol : volume (C i)=ENNReal.ofReal ((H:ℝ)⁻¹) := by
        rw [cf,Real.volume_Ico];congr 1;field_simp <;> ring
      rw [vol] at le
      simpa only [div_eq_mul_inv,Measure.real,ENNReal.toReal_mul,ENNReal.toReal_ofReal (add_nonneg v0 d0),
        ENNReal.toReal_ofReal (inv_nonneg.mpr hp.le)] using ENNReal.toReal_mono (ENNReal.mul_ne_top ENNReal.ofReal_ne_top ENNReal.ofReal_ne_top) le
    have frac : (lower H p N z:ℝ) ≤ ((w i:ℝ)+1)/(2:ℝ)^b := by
      apply (le_div_iff₀ bg).mpr
      have f := Nat.lt_floor_add_one ((2:ℚ)^b*lower H p N z)
      change _ ≤ ((⌊(2:ℚ)^b*lower H p N z⌋₊:ℕ):ℝ)+1
      rw [mul_comm];exact_mod_cast f.le
    simp only [lower,Rat.cast_div,Rat.cast_natCast] at frac
    change (v:ℝ)/H ≤ _ at frac
    rw [add_div] at hbin frac
    rw [one_div] at frac
    linarith
  have union := measureReal_iUnion_fintype_le (μ:=μ) C
  have all := (show μ.real cover ≤ ∑ i, μ.real (C i) from union).trans (Finset.sum_le_sum fun i _ => bin i)
  rw [Finset.sum_add_distrib,←Finset.sum_div,Finset.sum_const,Finset.card_univ,Fintype.card_fin,nsmul_eq_mul] at all
  have both := measureReal_add_measureReal_compl (μ:=μ) mCover
  change _ + _ = μ.real univ at both
  have norm : μ.real univ=1 := by simp [μ,Measure.real]
  change (Figure5FiniteLookup.error b w : ℝ) ≤ _
  simp only [Figure5FiniteLookup.error,Rat.cast_sub,Rat.cast_one,Rat.cast_div,Rat.cast_natCast,Rat.cast_pow,
    Rat.cast_ofNat,Nat.cast_sum]
  push_cast at all ⊢
  dsimp only [d] at all
  linarith only [both,all,norm,outside]

end
end Frodo.Security.Lattice.BDDFiniteGaussian
