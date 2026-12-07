import SecurityProofs.Shared.NoiseMixture

/-! Sampling an integer with a finite bit string and integer interval
widths. Unassigned strings return zero. Lower bounds on the target atom
masses certify a single error for every subsequent randomized test. -/
namespace Frodo.Security.Figure5FiniteLookup
open NoiseMixture
open scoped ENNReal

def pick : List (ℤ × ℕ) → ℕ → ℤ
  | [], _ => 0
  | (z,w)::rest, u => if u < w then z else pick rest (u-w)

def entries {n : ℕ} (z : Fin n → ℤ) (w : Fin n → ℕ) := List.ofFn fun i => (z i,w i)

def sample {n : ℕ} (b : ℕ) (z : Fin n → ℤ) (w : Fin n → ℕ) (u : Fin (2^b)) : ℤ :=
  pick (entries z w) u.val

noncomputable def law {n : ℕ} (b : ℕ) (z : Fin n → ℤ) (w : Fin n → ℕ) : PMF ℤ :=
  (PMF.uniformOfFintype (Fin (2^b))).map (sample b z w)

def error {n : ℕ} (b : ℕ) (w : Fin n → ℕ) : ℚ := 1-(∑ i, w i : ℕ)/(2^b : ℚ)

private theorem pick_sum (xs : List (ℤ × ℕ)) (f : ℤ → ℝ) (N : ℕ) (hw : (xs.map Prod.snd).sum ≤ N) :
    (∑ u ∈ Finset.range N, f (pick xs u)) =
      (xs.map (fun x => (x.2:ℝ)*f x.1)).sum + ((N-(xs.map Prod.snd).sum : ℕ):ℝ)*f 0 := by
  induction xs generalizing N with
  | nil => simp [pick,nsmul_eq_mul]
  | cons a xs ih =>
    rcases a with ⟨z,w⟩
    simp only [List.map_cons,List.sum_cons] at hw ⊢
    have h : w ≤ N := by omega
    conv_lhs => rw [← Nat.add_sub_of_le h,Finset.sum_range_add]
    have left : (∑ i ∈ Finset.range w, f (pick ((z,w)::xs) i)) = (w:ℝ)*f z := by
      apply Eq.trans (Finset.sum_congr rfl (fun i hi => congrArg f (if_pos (Finset.mem_range.mp hi) :
        pick ((z,w)::xs) i = z)))
      simp [nsmul_eq_mul]
    rw [left]
    simp only [pick,Nat.not_lt_of_ge (Nat.le_add_right w _),if_false,Nat.add_sub_cancel_left]
    rw [ih (N-w) (by omega)]
    rw [Nat.sub_sub]
    ring

private theorem bounded_sum {n : ℕ} (μ : PMF ℤ) (z : Fin n ↪ ℤ) (q : Fin n → ℝ) (qle : ∀ i, q i ≤ (μ (z i)).toReal)
    (f : ℤ → ℝ) (hf : ∀ x, f x ∈ Set.Icc 0 1) :
    (∑ i, q i*f (z i)) ≤ avg μ f := by
  calc
    _ ≤ ∑ i, (μ (z i)).toReal*f (z i) := Finset.sum_le_sum fun i _ => mul_le_mul_of_nonneg_right (qle i) (hf _).1
    _ = ∑ x ∈ Finset.univ.map z, (μ x).toReal*f x := by simp only [Finset.sum_map,Function.Embedding.coeFn_mk]
    _ ≤ _ := (sum_bounded μ f hf).summable.sum_le_tsum _ (fun x _ => mul_nonneg ENNReal.toReal_nonneg (hf x).1)

private theorem complement (μ : PMF ℤ) (f : ℤ → ℝ) (hf : ∀ x, f x ∈ Set.Icc 0 1) :
    avg μ (fun x => 1-f x) = 1-avg μ f := by
  have h := (AdaptiveNoise.mass_sum μ).sub (sum_bounded μ f hf)
  simp only [AdaptiveNoise.mass,← mul_sub_one] at h
  unfold avg
  simp only [mul_sub,mul_one]
  exact h.tsum_eq

private theorem average (μ : PMF ℤ) {n : ℕ} (b : ℕ) (z : Fin n ↪ ℤ) (w : Fin n → ℕ)
    (valid : ∀ i, (w i:ℝ)/(2:ℝ)^b ≤ (μ (z i)).toReal) (f : ℤ → ℝ) (hf : ∀ x, f x ∈ Set.Icc 0 1) :
    |((∑ u : Fin (2^b), f (sample b z w u))/(2:ℝ)^b) - avg μ f| ≤ (error b w : ℝ) := by
  have denom : (0:ℝ) < (2:ℝ)^b := by positivity
  have B : ((∑ i, w i : ℕ):ℝ)/(2:ℝ)^b ≤ 1 := by
    have h := bounded_sum μ z _ valid (fun _ => 1) (fun _ => ⟨by norm_num,le_rfl⟩)
    have mass : ∑' t, (μ t).toReal = 1 := (AdaptiveNoise.mass_sum μ).tsum_eq
    simpa only [mul_one,← Finset.sum_div,avg,mass,Nat.cast_sum] using h
  have cap : ∑ i, w i ≤ 2^b := by
    have v := (div_le_iff₀ denom).mp B
    rw [one_mul] at v
    exact_mod_cast v
  let q := fun i => (w i:ℝ)/(2:ℝ)^b
  have low := bounded_sum μ z q valid f hf
  have other := bounded_sum μ z q valid (fun x => 1-f x) (fun x => ⟨sub_nonneg.mpr (hf x).2, sub_le_self _ (hf x).1⟩)
  rw [complement μ f hf] at other
  simp only [mul_sub,mul_one,Finset.sum_sub_distrib] at other
  have left : (∑ i, q i) = ((∑ i, w i : ℕ):ℝ)/(2:ℝ)^b := by simp only [q,← Finset.sum_div,Nat.cast_sum]
  have delta : (error b w:ℝ) = 1-∑ i, q i := by rw [left]; simp [error]
  have hs : (∑ u : Fin (2^b), f (sample b z w u))/(2:ℝ)^b = (∑ i, q i*f (z i))+(error b w:ℝ)*f 0 := by
    let xs := entries z w
    have wsum : (xs.map Prod.snd).sum = ∑ i, w i := by simp [xs,entries,List.map_ofFn,List.sum_ofFn,Function.comp_def]
    have sums := pick_sum xs f (2^b) (wsum ▸ cap)
    rw [wsum,Nat.cast_sub cap,Nat.cast_pow,Nat.cast_ofNat] at sums
    change (∑ u : Fin (2^b), f (pick xs u.val))/(2:ℝ)^b = _
    rw [Fin.sum_univ_eq_sum_range (fun u => f (pick xs u)) (2^b),sums,add_div]
    congr 1
    · simp [xs,entries,List.map_ofFn,List.sum_ofFn,Function.comp_def,q,Finset.sum_div,div_mul_eq_mul_div]
    · rw [delta,left]
      field_simp
  rw [hs,abs_le,delta]
  have remain : 0 ≤ 1-∑ i, q i := by rw [left]; linarith
  have zlo := mul_nonneg remain (hf 0).1
  have zhi := mul_le_of_le_one_right remain (hf 0).2
  constructor <;> linarith

/-- Exact integer sampler error at an arbitrary test output, including a
test that uses private randomness and a default output on failure. -/
theorem test_gap (μ : PMF ℤ) {n : ℕ} (b : ℕ) (z : Fin n ↪ ℤ) (w : Fin n → ℕ)
    (valid : ∀ i, (w i:ℝ)/(2:ℝ)^b ≤ (μ (z i)).toReal) (K : ℤ → PMF X) (x : X) :
    |(((law b z w).bind K) x).toReal - ((μ.bind K) x).toReal| ≤ (error b w : ℝ) := by
  have h := average μ b z w valid (fun a => (K a x).toReal)
    (fun a => ⟨ENNReal.toReal_nonneg, by simpa using ENNReal.toReal_mono (by simp : (1:ℝ≥0∞)≠⊤) ((K a).coe_le_one x)⟩)
  have mass : ((μ.bind K) x).toReal = avg μ (fun a => (K a x).toReal) := by
    rw [PMF.bind_apply,ENNReal.tsum_toReal_eq (fun a => ENNReal.mul_ne_top (μ.apply_ne_top a) ((K a).apply_ne_top x))]
    simp only [ENNReal.toReal_mul,avg]
  rw [mass,law,PMF.bind_map,PMF.bind_apply,tsum_fintype]
  simp only [Function.comp_apply]
  rw [ENNReal.toReal_sum
    (fun i _ => ENNReal.mul_ne_top ((PMF.uniformOfFintype (Fin (2^b))).apply_ne_top i) ((K (sample b z w i)).apply_ne_top x))]
  simpa only [PMF.uniformOfFintype_apply,Fintype.card_fin,ENNReal.toReal_mul,ENNReal.toReal_inv,
    ENNReal.toReal_natCast,ENNReal.toReal_pow,ENNReal.toReal_ofNat,Nat.cast_pow,Nat.cast_ofNat,
    ← Finset.mul_sum,div_eq_inv_mul,Function.comp_def] using h

end Frodo.Security.Figure5FiniteLookup
