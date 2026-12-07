import SecurityProofs.Lattice.FiniteGaussian

namespace Frodo.Security.Lattice.BDDFiniteGaussian
open MeasureTheory Set Figure5FiniteLookup Figure5FiniteGaussian NoiseMixture
open scoped ENNReal Classical
open private BDDFiniteGaussian.density_pos from SecurityProofs.Lattice.FiniteGaussian
open private Figure5FiniteLookup.pick_sum Figure5FiniteLookup.complement from SecurityProofs.Classical.Figure5.FiniteLookup
open private Figure5FiniteGaussian.count_le from SecurityProofs.Classical.Figure5.FiniteGaussian
noncomputable section
set_option maxHeartbeats 600000

/-- A second independent fair word generates one of the equally wide fine
cells in the selected coarse bin, including when the coarse sampler defaults. -/
def coins (H prec order r b j : ℕ) : PMF ℤ :=
  (PMF.uniformOfFintype (Fin (2^b))).bind fun w =>
    (PMF.uniformOfFintype (Fin (2^j))).map (sampleCode H prec order r b j w)

private def code (r j : ℕ) : Fin (2*r+1) × Fin (2^j) ↪ ℤ where
  toFun k := centers r k.1*(2:ℤ)^j+k.2.val
  inj' := by
    rintro ⟨i,u⟩ ⟨i',u'⟩ he
    have p : 0<(2:ℤ)^j := by positivity
    have hu : (u.val:ℤ)<(2:ℤ)^j := by exact_mod_cast u.isLt
    have hu' : (u'.val:ℤ)<(2:ℤ)^j := by exact_mod_cast u'.isLt
    change centers r i*(2:ℤ)^j+(u.val:ℤ)=centers r i'*(2:ℤ)^j+(u'.val:ℤ) at he
    have rem := congrArg (fun k : ℤ => k % (2:ℤ)^j) he
    simp only [Int.add_emod,Int.mul_emod_left,zero_add,Int.emod_emod,Int.emod_eq_of_lt (Int.natCast_nonneg _) hu,
      Int.emod_eq_of_lt (Int.natCast_nonneg _) hu'] at rem
    have us : u=u' := Fin.ext (by exact_mod_cast rem)
    subst u';simp only [add_left_inj,mul_left_inj' (ne_of_gt p)] at he
    exact Prod.ext ((centers r).injective he) rfl

private def weight (b r j : ℕ) (w : Fin (2*r+1) → ℕ) (i : Fin (2*r+1) × Fin (2^j)) : ℝ :=
  ((w i.1:ℝ)/(2:ℝ)^b)/(2:ℝ)^j

private theorem weight_sum (b r j : ℕ) (w : Fin (2*r+1) → ℕ) :
    ∑ i, weight b r j w i = ((∑ i,w i:ℕ):ℝ)/(2:ℝ)^b := by
  rw [Fintype.sum_prod_type]
  simp [weight,Finset.sum_div,Nat.cast_sum]
  apply Finset.sum_congr rfl;intro i _;field_simp

private theorem dominated {ι : Type} [Fintype ι] (μ : PMF ℤ) (c : ι ↪ ℤ) (w : ι → ℝ)
    (valid : ∀ i, w i ≤ (μ (c i)).toReal) (f : ℤ → ℝ) (range : ∀ k, f k ∈ Icc 0 1) :
    ∑ i, w i*f (c i) ≤ avg μ f := by
  classical
  calc
    _ ≤ ∑ i, (μ (c i)).toReal * f (c i) := Finset.sum_le_sum fun i _ =>
      mul_le_mul_of_nonneg_right (valid i) (range _).1
    _ = ∑ k ∈ Finset.univ.map c, (μ k).toReal*f k := by simp
    _ ≤ _ := (sum_bounded μ f range).summable.sum_le_tsum _ fun k _ => mul_nonneg ENNReal.toReal_nonneg (range k).1

private theorem shared_gap (μ ν : PMF ℤ) {ι : Type} [Fintype ι] (c : ι ↪ ℤ) (w : ι → ℝ)
    (hμ : ∀ i, w i ≤ (μ (c i)).toReal) (hν : ∀ i, w i ≤ (ν (c i)).toReal) (f : ℤ → ℝ) (hf : ∀ k, f k ∈ Icc 0 1) :
    |avg μ f-avg ν f| ≤ 1-∑ i,w i := by
  let g := fun k => 1-f k
  have hg (k) : g k ∈ Icc 0 1 := ⟨sub_nonneg.mpr (hf _).2,sub_le_self _ (hf _).1⟩
  have a := dominated μ c w hμ f hf
  have b := dominated ν c w hν g hg
  have d := dominated μ c w hμ g hg
  have e := dominated ν c w hν f hf
  simp only [g,Figure5FiniteLookup.complement _ f hf,mul_sub,mul_one,Finset.sum_sub_distrib] at b d
  rw [abs_le];constructor <;> linarith

private theorem coarse_atom {n : ℕ} (b : ℕ) (z : Fin n ↪ ℤ) (w : Fin n → ℕ) (cap : ∑ i,w i ≤ 2^b) (i : Fin n) :
    (w i:ℝ)/(2:ℝ)^b ≤ ((Figure5FiniteLookup.law b z w) (z i)).toReal := by
  classical
  let xs := entries z w
  have ss : (xs.map Prod.snd).sum = ∑ j,w j := by simp [xs,entries,List.map_ofFn,List.sum_ofFn,Function.comp_def]
  let f := fun k : ℤ => if k=z i then (1:ℝ) else 0
  have curr := Figure5FiniteLookup.pick_sum xs f (2^b) (ss ▸ cap)
  have exactSum : (xs.map fun x => (x.2:ℝ)*f x.1).sum = w i := by
    simp only [xs,entries,List.map_ofFn,List.sum_ofFn,Function.comp_apply,f,Function.Embedding.apply_eq_iff_eq]
    simp
  have L : (w i:ℝ) ≤ ∑ v : Fin (2^b), f (sample b z w v) := by
    change _ ≤ ∑ v : Fin (2^b), f (pick xs v.val)
    rw [Fin.sum_univ_eq_sum_range (fun v => f (pick xs v)) (2^b),curr,exactSum]
    apply le_add_of_nonneg_right;exact mul_nonneg (Nat.cast_nonneg _) (by dsimp [f];split <;> norm_num)
  rw [Figure5FiniteLookup.law,PMF.map_apply,tsum_fintype,ENNReal.toReal_sum (fun a _ => by split <;> simp)]
  apply (div_le_div_of_nonneg_right L (by positivity)).trans_eq
  rw [Finset.sum_div]
  apply Finset.sum_congr rfl; intro v _
  dsimp [f]
  by_cases e : sample b z w v=z i <;> simp [e,Ne.symm,eq_comm,PMF.uniformOfFintype_apply]

private theorem coins_atom (H prec order r b j : ℕ) (w : Fin (2*r+1) → ℕ)
    (hw : w=counts b r (lower H prec order)) (cap : ∑ i,w i ≤ 2^b) (i : Fin (2*r+1) × Fin (2^j)) :
    weight b r j w i ≤ ((coins H prec order r b j) (code r j i)).toReal := by
  let μ := Figure5FiniteLookup.law b (centers r) w
  let ν := PMF.uniformOfFintype (Fin (2^j))
  let f : ℤ → Fin (2^j) → ℤ := fun k a => k*2^j+a.val
  have eq : coins H prec order r b j=μ.bind (fun k => ν.map (f k)) := by
    dsimp only [μ];rw [coins,Figure5FiniteLookup.law,PMF.bind_map];subst w;rfl
  rw [eq,PMF.bind_apply]
  have term := ENNReal.le_tsum (f:=fun k => μ k*(ν.map (f k)) (code r j i)) (centers r i.1)
  have singleton : ν i.2 ≤ (ν.map (f (centers r i.1))) (code r j i) := by
    rw [PMF.map_apply]
    apply le_trans _ (ENNReal.le_tsum i.2)
    rw [if_pos (show code r j i = f (centers r i.1) i.2 from rfl)]
  have enn := (mul_le_mul_left' singleton (μ (centers r i.1))).trans term
  have top : (∑' k, μ k*(ν.map (f k)) (code r j i)) ≠ ⊤ := by rw [←PMF.bind_apply];exact PMF.apply_ne_top _ _
  apply le_trans _ (ENNReal.toReal_mono top enn)
  simp only [ENNReal.toReal_mul,ν,PMF.uniformOfFintype_apply,Fintype.card_fin,ENNReal.toReal_inv,
    ENNReal.toReal_natCast,Nat.cast_pow,Nat.cast_ofNat,weight,←div_eq_mul_inv]
  simp only [ENNReal.toReal_div,ENNReal.toReal_pow,ENNReal.toReal_ofNat]
  exact div_le_div_of_nonneg_right (coarse_atom b (centers r) w cap i.1) (by positivity)

/-- Statistical error for any bounded test on the normalized fine-grid index. -/
theorem grid_gap (H prec order r b j : ℕ) (hH : 0<H) (f : ℤ → ℝ) (hf : ∀ k, f k ∈ Icc 0 1) :
    |avg (coins H prec order r b j) f - avg (quantized (H*2^j)) f| ≤ (deficit H prec order r b:ℝ) := by
  let w := counts b r (lower H prec order)
  let μ := quantized (H*2^j)
  have hμ (i) : weight b r j w i ≤ (μ (code r j i)).toReal := by
    apply le_trans _ (fine_atom H prec order j hH (centers r i.1) i.2)
    apply div_le_div_of_nonneg_right _ (by positivity)
    exact Figure5FiniteGaussian.count_le b r _ (fun z => div_nonneg (BDDFiniteGaussian.density_pos H prec order z) (Nat.cast_nonneg _)) i.1
  have capR := dominated μ (code r j) _ hμ (fun _ => 1) (fun _ => ⟨zero_le_one,le_rfl⟩)
  have one : avg μ (fun _ => 1) = 1 := by simpa [avg,AdaptiveNoise.mass] using (AdaptiveNoise.mass_sum μ).tsum_eq
  simp only [mul_one,weight_sum,one] at capR
  have cap : ∑ i,w i ≤ 2^b := by
    have n := (div_le_iff₀ (by positivity : 0<(2:ℝ)^b)).mp capR
    rw [one_mul] at n
    exact_mod_cast n
  have out := shared_gap (coins H prec order r b j) μ (code r j) _ (coins_atom H prec order r b j w rfl cap) hμ f hf
  rw [weight_sum] at out
  simpa [deficit,discrepancy,Figure5FiniteLookup.error,w] using out

end
end Frodo.Security.Lattice.BDDFiniteGaussian
