import SecurityProofs.Lattice.GridBudget

/-! A rational threshold for the polynomial PRS decision schedule. -/
namespace Frodo.Security.Lattice.BDDApprox
open BDDGrid BDDDirection BDDGridBudget
open private BDDGridBudget.tail BDDGridBudget.horizon_eq from SecurityProofs.Lattice.GridBudget
noncomputable section

def coarse (K : ℕ) : ℝ := 100/(K:ℝ)^13

theorem rational_margin {K m : ℕ} {κ Δ σ ε : ℝ} (hK : 64 ≤ K) (hm : m ≤ K)
    (hk : 0 < κ) (kc : κ ≤ K) (ds : 1/(K:ℝ) ≤ Δ) (ss : 1/(K:ℝ) ≤ σ)
    (e0 : 0 ≤ ε) (ec : ε ≤ 1/(K:ℝ)^26) :
    let T := horizon (count K) (step K)
    let M := mesh (count K) (step K) m
    let e := error T m κ (tolerance K) ε
    M+2*e ≤ coarse K ∧ coarse K+(M+2*e) < σ*((Δ-M)/(1+T)) := by
  intro T M e
  let P : ℝ := K
  have Kp : 0 < K := by omega
  have p64 : (64:ℝ) ≤ P := by dsimp [P]; exact_mod_cast hK
  have p1 : 1 ≤ P := by linarith
  have p : 0 < P := by linarith
  change 1/P ≤ Δ at ds
  change 1/P ≤ σ at ss
  have H : T = P^8 := BDDGridBudget.horizon_eq K Kp
  have pwr (a b : ℕ) (ab : a ≤ b) : P^a ≤ P^b := pow_le_pow_right₀ p1 ab
  have den (a : ℕ) : 0 < P^a := pow_pos p _
  have frac (a b : ℕ) (ab : a ≤ b) : 1/P^b ≤ 1/P^a := one_div_le_one_div_of_le (den a) (pwr a b ab)
  have Ts : 1+T ≤ 2*P^8 := by rw [H]; linarith [one_le_pow₀ p1 (n:=8)]
  have Tp : 0 < 1+T := by rw [H]; positivity
  have mk : (m:ℝ) ≤ P := by dsimp [P]; exact_mod_cast hm
  have Ms : M ≤ 3/P^15 := by
    dsimp only [M,mesh]
    change ((1+T)*m+1)*(1/P^24) ≤ _
    calc
      _ ≤ (2*P^8*P+P^9)*(1/P^24) := by
        gcongr
        exact one_le_pow₀ p1
      _ = _ := by field_simp; ring
  have tr := BDDGridBudget.tail p1 hk kc
  rw [←H] at tr
  have Tsτ : (1+T)*(2*Real.exp (-T/κ)) ≤ 24/P^13 := by
    apply (mul_le_mul Ts tr (by positivity) (by positivity)).trans_eq
    field_simp; ring
  have Ebound : (m:ℝ)*(2*ε/(1+ε)) ≤ 2/P^24 := by
    have un : 2*ε/(1+ε) ≤ 2*ε := (div_le_self (by positivity) (by linarith))
    calc
      _ ≤ P*(2*(1/P^26)) := mul_le_mul mk (un.trans (mul_le_mul_of_nonneg_left ec (by norm_num))) (by positivity) p.le
      _ = 2*(1/P^25) := by field_simp
      _ ≤ _ := by simpa only [div_eq_mul_inv,one_mul] using mul_le_mul_of_nonneg_left (frac 24 25 (by decide)) (by norm_num : (0:ℝ) ≤ 2)
  have Es : e ≤ 36/P^13 := by
    dsimp only [e,error]
    change (1+T)*(2*(1/P^24+(m:ℝ)*(2*ε/(1+ε)))+_) ≤ _
    rw [mul_add]
    have first : (1+T)*(2*(1/P^24+(m:ℝ)*(2*ε/(1+ε)))) ≤ 12/P^16 := by
      calc
        _ ≤ (2*P^8)*(2*(1/P^24+2/P^24)) := by gcongr
        _ = _ := by field_simp; ring
    have F := frac 13 16 (by decide)
    simp only [div_eq_mul_inv,one_mul] at F Tsτ first ⊢
    linarith only [first,Tsτ,F]
  have many : 64/P^13 ≤ 1/P := (div_le_div_iff₀ (den 13) p).mpr (by
    calc 64*P ≤ P^2 := by nlinarith only [mul_le_mul_of_nonneg_right p64 p.le]
         _ ≤ 1*P^13 := by simpa using pwr 2 13 (by decide))
  have Mf : M ≤ 3/P^13 := Ms.trans (by
    simpa only [div_eq_mul_inv,one_mul] using (mul_le_mul_of_nonneg_left (frac 13 15 (by decide)) (by norm_num : (0:ℝ) ≤ 3)))
  have mid : 1/(2*P) = (1/P)/2 := by ring
  have half : 1/(2*P) ≤ Δ-M := by
    rw [mid]
    simp only [div_eq_mul_inv,one_mul] at Mf many ds ⊢
    linarith only [Mf,many,ds,inv_pos.mpr (den 13)]
  have small : 200/P^13 < 1/(4*P^10) := (div_lt_div_iff₀ (den 13) (by positivity)).mpr (by
    rw [show P^13 = P^3*P^10 by ring]
    have px : (800:ℝ) < P^3 := by
      have t := pow_le_pow_left₀ (show (0:ℝ) ≤ 64 by norm_num) p64 3
      norm_num at t; linarith
    nlinarith only [mul_lt_mul_of_pos_right px (den 10)])
  have low : 1/(4*P^10) ≤ σ*((Δ-M)/(1+T)) := by
    calc
      _ = (1/P)*((1/(2*P))/(2*P^8)) := by field_simp; ring
      _ ≤ _ := by
        have nn : 0 ≤ Δ-M := (by positivity : (0:ℝ) ≤ 1/(2*P)).trans half
        have ns : 0 ≤ σ := (by positivity : (0:ℝ) ≤ 1/P).trans ss
        gcongr
  constructor
  · unfold coarse
    change M+2*e ≤ 100/P^13
    simp only [div_eq_mul_inv] at Mf Es ⊢
    linarith only [Mf,Es,inv_pos.mpr (den 13)]
  · apply lt_of_le_of_lt _ (small.trans_le low)
    change 100/P^13+(M+2*e) ≤ 200/P^13
    simp only [div_eq_mul_inv] at Mf Es ⊢
    linarith only [Mf,Es,inv_pos.mpr (den 13)]

end
end Frodo.Security.Lattice.BDDApprox
