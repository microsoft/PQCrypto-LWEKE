import SecurityProofs.GHSFrodo.SeedSpread

/-! A shared table with independent tags for keys and ciphertexts. First
fix the key part of the table and the actual public keys. Then the
ciphertext part remains uniform, so a union bound only pays for the
users whose keys were generated. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE DeferredSampling Finset
open scoped Classical
noncomputable section
set_option maxHeartbeats 400000
set_option synthInstance.maxSize 3000
set_option maxRecDepth 4000

private theorem failure_union {U : Type} [Fintype U] {u : ℕ} (good : U → Fin u → Prop)
    (b : ℝ) (h : ∀ i, mean (fun t => if good t i then (0:ℝ) else 1) ≤ b) :
    mean (fun t => if ∀ i, good t i then (0:ℝ) else 1) ≤ (u:ℝ) * b := by
  let f := fun t i => if good t i then (0:ℝ) else 1
  calc
    _ ≤ mean (fun t => ∑ i, f t i) := by
      apply div_le_div_of_nonneg_right _ (by positivity)
      apply sum_le_sum
      intro t _
      have pos (i : Fin u) (_ : i ∈ univ) : 0 ≤ f t i := by
        unfold f
        split <;> norm_num
      split
      · exact sum_nonneg pos
      next no =>
        obtain ⟨i, hi⟩ := not_forall.mp no
        simpa only [f, ite_eq_right hi] using single_le_sum pos (mem_univ i)
    _ = ∑ i, mean (fun t => f t i) := by
      unfold mean
      rw [sum_comm, sum_div]
    _ ≤ ∑ _i : Fin u, b := sum_le_sum fun i _ => h i
    _ = _ := by simp

/-- Conditioning on an independent key draw commutes with the mean
over the ciphertext part of the table. -/
private theorem shuffle {U V : Type} [Fintype U] [Fintype V] (μ : PMF V) (f : U → V → ℝ) :
    mean (fun t => Figure5MixtureSecurity.mean μ (f t)) =
      Figure5MixtureSecurity.mean μ (fun v => mean (fun t => f t v)) := by
  unfold mean Figure5MixtureSecurity.mean
  rw [sum_comm, sum_div]
  simp only [← mul_sum, mul_div_assoc]

variable {W I R : Type} [Fintype W] [Nonempty W] [Fintype I] [Nonempty I] [Fintype R]
  {d n : ℕ}

omit [Nonempty W] [Nonempty I] in
private theorem split_table (f : Table W I R n → ℝ) :
    mean f = mean (fun D : I → Cell W n =>
      mean (fun F : R → Cell W n => f (Sum.elim D F))) := by
  let e := (Equiv.sumArrowEquivProdArrow I R (Cell W n)).symm
  have h : mean f = mean (fun t => f (e t)) := by
    unfold mean
    rw [e.sum_comp, Fintype.card_congr e]
  rw [h, mean_prod]
  rfl

private theorem bound_keys (sample : W → Residue d) (u : ℕ)
    (good : Table W I R n → Design d n → Prop) (b : ℝ)
    (h : ∀ D X, mean (fun F : R → Cell W n =>
      if good (Sum.elim D F) X then (0:ℝ) else 1) ≤ b) :
    mean (fun T : Table W I R n => Figure5MixtureSecurity.mean (shortKeys sample T u)
      (fun ks => if ∀ i, good T (GHS5.pub ks i) then (0:ℝ) else 1)) ≤ (u:ℝ) * b := by
  rw [split_table]
  refine le_trans ?_ (mean_const (X := I → Cell W n) ((u:ℝ) * b)).le
  apply div_le_div_of_nonneg_right _ (by positivity)
  apply sum_le_sum
  intro D _
  let keys := Hybrid.inds u fun _ => (drawA d n).bind fun a =>
    (PMF.uniformOfFintype I).map fun k => keyPair sample a (D k).1
  change mean (fun F : R → Cell W n => Figure5MixtureSecurity.mean keys
    (fun ks => if ∀ i, good (Sum.elim D F) (GHS5.pub ks i) then (0:ℝ) else 1)) ≤ _
  rw [shuffle keys]
  refine le_trans ?_ (Figure5MixtureSecurity.const_mean keys ((u:ℝ) * b)).le
  apply Figure5MixtureSecurity.mean_mono
  intro ks _
  exact failure_union (fun F i => good (Sum.elim D F) (GHS5.pub ks i)) b
    (fun i => h D (GHS5.pub ks i))

/-- Probability that an actual user's public key fails the injectivity
test for the shared encryption table. The count is over users only. -/
theorem badKeys_mean (sample : W → Residue d) (u : ℕ) (p : ℝ)
    (bound : ∀ x, (((PMF.uniformOfFintype W).map sample) x).toReal ≤ p) :
    mean (fun T : Table W I R n => Figure5MixtureSecurity.mean (shortKeys sample T u)
      (fun ks => if ∀ i, goodKey sample T (GHS5.pub ks i) then (0:ℝ) else 1)) ≤
      (u:ℝ) * ((Fintype.card R).choose 2 : ℝ) * p^(8*(n+8)) := by
  rw [mul_assoc]
  exact bound_keys sample u (goodKey sample) _ (fun D X => badKey_mean sample D X p bound)

end
end Frodo.Security.GHSFrodo
