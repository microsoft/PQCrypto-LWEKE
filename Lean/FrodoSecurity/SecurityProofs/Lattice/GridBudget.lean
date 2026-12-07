import SecurityProofs.Lattice.Direction

/-! One explicit polynomial sampling schedule for the noisy PRS distance
comparison. The powers are conservative. The confidence parameter bounds
the Lipschitz/decay scale, row count, inverse signal, and required inverse
log-distance separation. -/
namespace Frodo.Security.Lattice.BDDGridBudget
open BDDGrid BDDDirection
noncomputable section

def count (K : ℕ) := K^32
def repeats (K : ℕ) := K^84
def step (K : ℕ) : ℝ := 1/(K:ℝ)^24
def tolerance (K : ℕ) : ℝ := 1/(K:ℝ)^24

private theorem horizon_eq (K : ℕ) (hk : 0 < K) : horizon (count K) (step K) = (K:ℝ)^8 := by
  unfold horizon step count
  push_cast
  field_simp

private theorem tail {P κ : ℝ} (hP : 1 ≤ P) (hk : 0 < κ) (cap : κ ≤ P) :
    2*Real.exp (-(P^8)/κ) ≤ 12/P^21 := by
  have p : 0 < P := zero_lt_one.trans_le hP
  have base : P^7 ≤ P^8/κ := (le_div_iff₀ hk).mpr (by calc
    _ ≤ P^7*P := mul_le_mul_of_nonneg_left cap (by positivity)
    _ = _ := by ring)
  have h := Real.pow_div_factorial_le_exp (P^8/κ) (show 0 ≤ P^8/κ by positivity) 3
  norm_num [Nat.factorial] at h
  have rise : P^21/6 ≤ Real.exp (P^8/κ) := by
    apply le_trans _ h
    apply div_le_div_of_nonneg_right _ (by norm_num)
    convert pow_le_pow_left₀ (by positivity) base 3 using 1; ring
  rw [neg_div,Real.exp_neg,←div_eq_mul_inv]
  apply (div_le_div_iff₀ (Real.exp_pos _) (by positivity : 0 < P^21)).mpr
  linarith only [rise]

/-- Sufficient oracle resolution and a quantitative YES/NO separation for
the concrete polynomial schedule. -/
theorem margins {K m : ℕ} {κ Δ σ ε : ℝ} (hK : 64 ≤ K) (hm : m ≤ K)
    (hk : 0 < κ) (kc : κ ≤ K) (ds : 1/(K:ℝ) ≤ Δ) (ss : 1/(K:ℝ) ≤ σ)
    (e0 : 0 ≤ ε) (ec : ε ≤ 1/(K:ℝ)^26) :
    let T := horizon (count K) (step K)
    let M := mesh (count K) (step K) m
    let e := error T m κ (tolerance K) ε
    (1+T)*(2*Real.exp (-T/κ))+M < Δ ∧ 2*(M+2*e) < σ*((Δ-M)/(1+T)) := by
  intro T M e
  let P : ℝ := K
  have Kp : 0 < K := by omega
  have p64 : (64:ℝ) ≤ P := by dsimp [P]; exact_mod_cast hK
  have p1 : 1 ≤ P := by linarith
  have p : 0 < P := by linarith
  change 1/P ≤ Δ at ds
  change 1/P ≤ σ at ss
  have H : T = P^8 := horizon_eq K Kp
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
  have tr := tail p1 hk kc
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
  have small : 150/P^13 < 1/(4*P^10) := (div_lt_div_iff₀ (den 13) (by positivity)).mpr (by
    rw [show P^13 = P^3*P^10 by ring]
    have px : (600:ℝ) < P^3 := by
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
  · simp only [div_eq_mul_inv,one_mul] at Tsτ Mf ds many ⊢
    linarith only [Tsτ,Mf,ds,many,inv_pos.mpr (den 13)]
  · apply lt_of_le_of_lt _ (small.trans_le low)
    simp only [div_eq_mul_inv,one_mul] at Mf Es ⊢
    linarith only [Mf,Es]

theorem failure_budget {K : ℕ} (hk : 0 < K) :
    ((2*(count K+1):ℕ):ℝ)/(4*(repeats K:ℝ)*(tolerance K)^2) ≤ 1/(K:ℝ)^4 := by
  have K1 : 1 ≤ (K:ℝ) := by exact_mod_cast hk
  have K0 : (0:ℝ) < K := by exact_mod_cast hk
  unfold count repeats tolerance
  push_cast
  calc
    _ ≤ (4*(K:ℝ)^32)/(4*(K:ℝ)^84*(1/(K:ℝ)^24)^2) := by
      apply div_le_div_of_nonneg_right _ (by positivity)
      linarith only [one_le_pow₀ K1 (n:=32)]
    _ = _ := by field_simp

open BDDBasisMetric BDDCovariance

/-- A public distance test with polynomially many calls, explicit accuracy
in inverse K, and no grid-accuracy hypotheses. A log-distance separation
of 1/K suffices. The resulting bit is computed from sampled tapes alone. -/
theorem polynomial_direction (q n m K : ℕ) [NeZero q] (A : Set (Input q n m (ZMod q)))
    {C α r ξ ε κ : ℝ} (hc : 1 < C) (ha : 0 < α) (hr : 0 < r)
    (hξ : 0 ≤ ξ) (wr : C*(q:ℝ)*ξ ≤ r) (he : 0 ≤ ε) (he1 : ε < 1)
    (D : E n ≃L[ℝ] E n) (smooth : SmoothingAt (lattice D) ξ ε) (z : IVec n)
    (x : Bool → E n) (domain : ∀ b, ‖x b‖ ≤ BDDOHCP.radius C α q r)
    (nz : ∀ b, 0 < ‖x b‖) (sig : ∀ b, Real.exp (-(κ/2)) ≤ (r/(q:ℝ))^2*‖x b‖^2)
    (k1 : 1 ≤ κ) (kn : 2*(n:ℝ) ≤ κ) (km : 2*(m:ℝ) ≤ κ)
    (hK : 64 ≤ K) (hm : m ≤ K) (kc : κ ≤ K) (ec : ε ≤ 1/(K:ℝ)^26)
    (adv : 1/(K:ℝ) ≤ |BDDDecision.acceptance q n m α A-BDDResponse.null q n m A|) :
    let targets := fun b => freq D z+x b
    let threshold := mesh (count K) (step K) m +
      2*error (horizon (count K) (step K)) m κ (tolerance K) ε
    let go := closer q (count K) (repeats K) D targets A (step K) threshold
    (law q m (count K) (repeats K) D hr (α/C) (step K)).real {ω |
      (‖x false‖ ≤ ‖x true‖ ∧ go ω = true) ∨
      (1/(K:ℝ) ≤ Real.log (‖x false‖/‖x true‖) ∧ go ω = false)} ≤ 1/(K:ℝ)^4 := by
  have kp : 0 < K := by omega
  have kr : (0:ℝ) < K := by exact_mod_cast kp
  have both := margins hK hm (zero_lt_one.trans_le k1) kc (le_refl (1/(K:ℝ)))
    (le_refl (1/(K:ℝ))) he ec
  have result := BDDDirection.direction q n m A hc ha hr hξ wr he he1 D smooth z x domain nz sig
    k1 kn km adv (count K) (repeats K) (pow_pos kp _) (by unfold step; positivity)
      (by unfold tolerance; positivity) (by positivity : 0 < 1/(K:ℝ)) both.1 both.2
  exact result.trans (failure_budget kp)

end
end Frodo.Security.Lattice.BDDGridBudget
