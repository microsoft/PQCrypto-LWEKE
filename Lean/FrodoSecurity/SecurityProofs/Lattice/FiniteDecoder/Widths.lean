import SecurityProofs.Lattice.FiniteDecoder.Decoder

/-! All DGS widths in the finite search are rational multiples of the
input width. Replacing exp(t) by a rational Euler product changes the
public decision bias by less than a quarter of its sampling tolerance. -/
namespace Frodo.Security.Lattice.BDDApprox
open MeasureTheory BDDBasisMetric BDDCovariance BDDGrid BDDGridBudget
noncomputable section

end
/-- Rational scale multiplier passed to the DGS oracle. -/
def multiplier (K : ℕ) (i : Fin (count K+1)) : ℚ :=
  (1+(i.val:ℚ)/((K:ℚ)^24*(K:ℚ)^64))^(K^64)

noncomputable section
theorem multiplier_ge (K : ℕ) (i : Fin (count K+1)) : 1 ≤ multiplier K i := by
  apply one_le_pow₀
  exact le_add_of_nonneg_right (by positivity)

private theorem euler {t : ℝ} (ht : 0≤t) {N : ℕ} (hN : 0<N) :
    |Real.log ((1+t/(N:ℝ))^N)-t| ≤ t^2/(N:ℝ) := by
  have np : 0<(N:ℝ) := by exact_mod_cast hN
  let v := t/(N:ℝ)
  have vp : 0≤v := div_nonneg ht np.le
  have base : 0<1+v := by linarith
  have hi := Real.log_le_sub_one_of_pos base
  have low := Real.one_sub_inv_le_log_of_pos base
  have lv : v-v^2 ≤ 1-(1+v)⁻¹ := by
    rw [le_sub_comm,←one_div]
    apply (div_le_iff₀ base).mpr
    nlinarith only [mul_nonneg (sq_nonneg v) vp]
  have hv : (N:ℝ)*v=t := by dsimp [v]; field_simp
  have vv : (N:ℝ)*v^2=t^2/N := by dsimp [v]; field_simp
  rw [Real.log_pow,abs_of_nonpos (by linarith only [mul_le_mul_of_nonneg_left hi np.le,hv] :
    (N:ℝ)*Real.log (1+v)-t≤0)]
  linarith only [mul_le_mul_of_nonneg_left (lv.trans low) np.le,vv,hv]

theorem log_multiplier (K : ℕ) (hK : 0<K) (i : Fin (count K+1)) :
    |Real.log (multiplier K i:ℝ)-times (count K) (step K) i| ≤ 1/(K:ℝ)^48 := by
  let P : ℝ := K
  have pp : 0<P := by dsimp [P]; exact_mod_cast hK
  let t := times (count K) (step K) i
  have eq : ((multiplier K i:ℚ):ℝ) = (1+t/(K^64:ℕ))^(K^64) := by
    dsimp [multiplier,t,times,step]
    push_cast
    apply congrArg (fun a : ℝ => a ^ (K^64))
    ring
  have t0 : 0≤t := by dsimp [t,times,step]; positivity
  have h := euler t0 (pow_pos hK 64)
  rw [eq]
  apply h.trans
  have top : (i.val:ℝ) ≤ P^32 := by dsimp [P]; exact_mod_cast (show i.val ≤ K^32 from Nat.le_of_lt_succ i.isLt)
  have ub : t ≤ P^8 := by
    change (i.val:ℝ)*(1/P^24) ≤ _
    apply (mul_le_mul_of_nonneg_right top (by positivity : 0≤1/P^24)).trans_eq
    field_simp <;> ring
  push_cast
  change t^2/P^64 ≤ 1/P^48
  exact (div_le_div_of_nonneg_right (pow_le_pow_left₀ t0 ub 2) (by positivity)).trans_eq (by field_simp <;> ring)

def AtRationalWidths (q m K : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {r : ℝ} (hr : 0<r) (s : ℝ)
    (A : Set (Input q n m (ZMod q))) (O : Oracle n K) : Prop :=
  ∀ y i, |(O y i).toMeasure.real {true}-BDDPublicDecision.acceptance q m D
    (mul_pos (zero_lt_one.trans_le (show (1:ℝ)≤(multiplier K i:ℝ) by exact_mod_cast multiplier_ge K i)) hr) s y A|
    ≤ tolerance K/4

private theorem budget {K m : ℕ} {ε : ℝ} (hk : 64≤K) (hm : m≤K) (he : 0≤ε)
    (ceil : ε≤1/(K:ℝ)^26) :
    tolerance K/4 + m*(2*ε/(1+ε))+m*(1/(K:ℝ)^48)+m*(2*ε/(1+ε)) ≤ tolerance K/2 := by
  let P : ℝ := K
  have p64 : 64≤P := by dsimp [P]; exact_mod_cast hk
  have p1 : 1≤P := by linarith
  have p : 0<P := by linarith
  have mP : (m:ℝ) ≤ P := by dsimp [P]; exact_mod_cast hm
  have err : (m:ℝ)*(2*ε/(1+ε)) ≤ 2/P^25 := by
    calc
      _ ≤ P*(2*(1/P^26)) := mul_le_mul mP ((div_le_self (by positivity) (by linarith)).trans
        (mul_le_mul_of_nonneg_left ceil (by norm_num))) (by positivity) p.le
      _ = _ := by field_simp <;> ring
  have Δ : (m:ℝ)*(1/P^48) ≤ 1/P^25 := by
    calc
      _ ≤ P*(1/P^48) := by gcongr
      _ = 1/P^47 := by field_simp <;> ring
      _ ≤ _ := one_div_le_one_div_of_le (pow_pos p _) (pow_le_pow_right₀ p1 (by decide))
  have pos : 0 < P^25 := pow_pos p _
  have l : 5/P^25 ≤ (1/P^24)/4 := by
    rw [div_div]
    apply (div_le_div_iff₀ pos (by positivity)).mpr
    rw [show P^25=P*P^24 by ring]
    have h20 : 20 ≤ P := by linarith only [p64]
    linarith only [mul_le_mul_of_nonneg_right h20 (pow_nonneg p.le 24)]
  change (1/P^24)/4+_+_+_≤(1/P^24)/2
  simp only [div_eq_mul_inv] at err Δ l ⊢
  linarith only [err,Δ,l]

theorem accurate_rational (q n m K : ℕ) [NeZero q] (A : Set (Input q n m (ZMod q)))
    {C α r ξ ε : ℝ} (hc : 1<C) (ha : 0<α) (hr : 0<r) (hξ : 0≤ξ)
    (wr : C*(q:ℝ)*ξ ≤ r) (he : 0≤ε) (he1 : ε<1) (D : E n ≃L[ℝ] E n)
    (smooth : SmoothingAt (lattice D) ξ ε) (z : IVec n) (hK : 64≤K) (hm : m≤K) (ec : ε≤1/(K:ℝ)^26)
    (O : Oracle n K) (ap : AtRationalWidths q m K D hr (α/C) A O) :
    Accurate q m K D hr (α/C) (BDDOHCP.radius C α q r) A z O := by
  intro x near i
  let s := α/C
  have hs : 0<s := div_pos ha (zero_lt_one.trans hc)
  let f : ℝ := multiplier K i
  have fl : 1≤f := by dsimp [f]; exact_mod_cast multiplier_ge K i
  have fp : 0<f := zero_lt_one.trans_le fl
  let t := times (count K) (step K) i
  let u := Real.log f
  have ht : 0≤t := by dsimp [t,times,step]; positivity
  have hu : 0≤u := Real.log_nonneg fl
  let point := fun a => BDDResponse.oracle q n m A r s x a
  have lip : |point u-point t| ≤ m*|u-t| := by
    rcases le_total u t with le|le
    · have h := BDDDecision.rounded_lipschitz q n m r s u (t-u) hs (sub_nonneg.mpr le) ((q:ℝ)⁻¹ • x) A
      simpa only [point,BDDResponse.oracle,BDDResponse.width,add_sub_cancel_left,
        show u+(t-u)=t by ring,abs_of_nonpos (sub_nonpos.mpr le),neg_sub] using h
    · have h := BDDDecision.rounded_lipschitz q n m r s t (u-t) hs (sub_nonneg.mpr le) ((q:ℝ)⁻¹ • x) A
      rw [abs_sub_comm (point u),abs_of_nonneg (sub_nonneg.mpr le)]
      simpa only [point,BDDResponse.oracle,BDDResponse.width,show t+(u-t)=u by ring] using h
  let rate := fun a => BDDCompare.trace q m D hr s (freq D z+x) A a
  have sound (a) (na : 0≤a) : |rate a-point a| ≤ m*(2*ε/(1+ε)) :=
    BDDPublicDecision.oracle_approx q hc ha hr hξ wr he he1 D smooth z x near m A a na
  have flExp := Real.exp_log fp
  have head : |(O (freq D z+x) i).toMeasure.real {true}-rate u| ≤ tolerance K/4 := by
    dsimp only [rate,BDDCompare.trace,u]
    simpa only [flExp] using ap (freq D z+x) i
  have mid := lip.trans (mul_le_mul_of_nonneg_left (log_multiplier K (by omega) i) (Nat.cast_nonneg m))
  have tr := abs_sub_le (O (freq D z+x) i |>.toMeasure.real {true}) (rate u) (rate t)
  have last : |point t-rate t| ≤ m*(2*ε/(1+ε)) := (abs_sub_comm ..).le.trans (sound t ht)
  have s₁ := (abs_sub_le (rate u) (point u) (rate t)).trans (add_le_add (sound u hu)
    ((abs_sub_le (point u) (point t) (rate t)).trans (add_le_add mid last)))
  apply (tr.trans (add_le_add head s₁)).trans
  simpa only [add_assoc] using budget hK hm he ec

end
end Frodo.Security.Lattice.BDDApprox
