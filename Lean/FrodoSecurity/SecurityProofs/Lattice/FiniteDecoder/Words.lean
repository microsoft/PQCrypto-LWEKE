import SecurityProofs.Lattice.FiniteDecoder.Program

/-! Bit bounds for exact rational arithmetic. A witness need not be
reduced. Reduction never increases numerator or denominator magnitude. -/
namespace Frodo.Security.Lattice.BDDApprox

def Fits (w : ℕ) (x : ℚ) : Prop :=
  ∃ a b : ℤ, b≠0 ∧ x=(a:ℚ)/b ∧ a.natAbs ≤ 2^w ∧ b.natAbs ≤ 2^w

namespace Fits

theorem actual (hx : Fits w x) : x.num.natAbs ≤ 2^w ∧ x.den ≤ 2^w := by
  obtain ⟨a,b,hb,h,ha,hd⟩ := hx
  obtain ⟨c,hc,hc'⟩ := Rat.num_den_mk hb (h.trans (Rat.intCast_div_eq_divInt _ _))
  have cc : c≠0 := by intro e;simp [e] at hc';exact hb hc'
  have pos : 1≤c.natAbs := Nat.one_le_iff_ne_zero.mpr (by simpa using cc)
  rw [hc,Int.natAbs_mul] at ha
  rw [hc',Int.natAbs_mul,Int.natAbs_natCast] at hd
  exact ⟨(by simpa using Nat.mul_le_mul_right x.num.natAbs pos : x.num.natAbs≤c.natAbs*x.num.natAbs).trans ha,
    (by simpa using Nat.mul_le_mul_right x.den pos : x.den≤c.natAbs*x.den).trans hd⟩

theorem mono (hx : Fits w x) (h : w≤v) : Fits v x := by
  obtain ⟨a,b,hb,e,h₁,h₂⟩ := hx
  exact ⟨a,b,hb,e,h₁.trans (Nat.pow_le_pow_right (by decide) h),h₂.trans (Nat.pow_le_pow_right (by decide) h)⟩

theorem int {a : ℤ} (h : a.natAbs≤2^w) : Fits w (a:ℚ) :=
  ⟨a,1,by decide,by simp,h,Nat.one_le_pow _ _ (by decide)⟩

theorem nat {a : ℕ} (h : a≤2^w) : Fits w (a:ℚ) := by
  simpa using int (a:=(a:ℤ)) (by simpa using h : (a:ℤ).natAbs≤2^w)

theorem index {a w : ℕ} (h : a≤w) : Fits w (a:ℚ) := nat (h.trans Nat.lt_two_pow_self.le)

theorem zero (w : ℕ) : Fits w 0 := by simpa using nat (a:=0) (w:=w) (by simp)
theorem one (w : ℕ) : Fits w 1 := by simpa using nat (a:=1) (w:=w) (Nat.one_le_pow _ _ (by decide))

theorem neg (hx : Fits w x) : Fits w (-x) := by
  obtain ⟨a,b,hd,rfl,h₁,h₂⟩ := hx
  exact ⟨-a,b,hd,by push_cast;ring,by simpa using h₁,h₂⟩

theorem mul (hx : Fits w x) (hy : Fits v y) : Fits (w+v) (x*y) := by
  obtain ⟨a,b,hd,rfl,h₁,h₂⟩ := hx
  obtain ⟨c,d,he,rfl,h₃,h₄⟩ := hy
  refine ⟨a*c,b*d,mul_ne_zero hd he,by push_cast;ring,?_,?_⟩ <;> rw [Int.natAbs_mul,pow_add]
  · exact Nat.mul_le_mul h₁ h₃
  · exact Nat.mul_le_mul h₂ h₄

theorem inv (hx : Fits w x) : Fits w x⁻¹ := by
  obtain ⟨a,b,hd,rfl,h₁,h₂⟩ := hx
  by_cases ha : a=0
  · simp [ha,zero]
  · exact ⟨b,a,ha,by rw [inv_div],h₂,h₁⟩

theorem div (hx : Fits w x) (hy : Fits v y) : Fits (w+v) (x/y) := by
  rw [div_eq_mul_inv]; exact hx.mul hy.inv

theorem add (hx : Fits w x) (hy : Fits v y) : Fits (w+v+1) (x+y) := by
  obtain ⟨a,b,hd,rfl,h₁,h₂⟩ := hx
  obtain ⟨c,d,he,rfl,h₃,h₄⟩ := hy
  refine ⟨a*d+c*b,b*d,mul_ne_zero hd he,by push_cast;field_simp,?_,?_⟩
  · rw [pow_succ,pow_add]
    apply (Int.natAbs_add_le _ _).trans
    simp only [Int.natAbs_mul]
    have f := Nat.mul_le_mul h₁ h₄
    have g := Nat.mul_le_mul h₃ h₂
    rw [mul_comm (2^v) (2^w)] at g;omega
  · rw [Int.natAbs_mul,pow_succ,pow_add]
    have f := Nat.mul_le_mul h₂ h₄;omega

theorem sub (hx : Fits w x) (hy : Fits v y) : Fits (w+v+1) (x-y) := by
  rw [sub_eq_add_neg];exact hx.add hy.neg

theorem pow (hx : Fits w x) (j : ℕ) : Fits (w*j) (x^j) := by
  induction j with
  | zero => simp [one]
  | succ j ih => simpa only [pow_succ,Nat.mul_succ] using ih.mul hx

theorem sum {I : Type*} [Fintype I] (f : I → ℚ) (h : ∀ i,Fits w (f i)) :
    Fits (Fintype.card I*(w+1)) (∑ i,f i) := by
  classical
  have s (S : Finset I) : Fits (S.card*(w+1)) (∑ i∈S,f i) := by
    induction S using Finset.induction_on with
    | empty => simp [zero]
    | @insert i S hi ih =>
      rw [Finset.card_insert_of_notMem hi,Finset.sum_insert hi,add_comm (f i)]
      convert ih.add (h i) using 1 <;> ring
  simpa using s Finset.univ

theorem rounded (hx : Fits w x) : (round x).natAbs ≤ 2^(w+1) := by
  obtain ⟨a,b,hb,rfl,ha,_⟩ := hx
  have hb1 : (1:ℚ) ≤ |(b:ℚ)| := by exact_mod_cast (show (1:ℤ) ≤ |b| by rw [←Int.natCast_natAbs];exact_mod_cast Nat.one_le_iff_ne_zero.mpr (Int.natAbs_ne_zero.mpr hb))
  have ha' : |(a:ℚ)| ≤ (2:ℚ)^w := by exact_mod_cast (show |a| ≤ (2:ℤ)^w by rw [←Int.natCast_natAbs];exact_mod_cast ha)
  have value : |(a:ℚ)/b| ≤ (2:ℚ)^w := by rw [abs_div];exact (div_le_self (abs_nonneg _) hb1).trans ha'
  let y : ℚ := (a:ℚ)/b
  have distance := abs_sub_round y
  have mag : |(round y:ℚ)| ≤ (2:ℚ)^(w+1) := calc
    _ = |y + ((round y:ℚ)-y)| := by congr 1;ring
    _ ≤ |y|+|y-(round y:ℚ)| := by rw [abs_sub_comm y];exact abs_add_le .. 
    _ ≤ _ := by rw [pow_succ];linarith [one_le_pow₀ (by norm_num : (1:ℚ)≤2) (n:=w)]
  change (round y).natAbs ≤ _
  have hh : |round y| ≤ (2:ℤ)^(w+1) := by exact_mod_cast mag
  rw [←Int.natCast_natAbs] at hh;exact_mod_cast hh

end Fits
end Frodo.Security.Lattice.BDDApprox
