import SecurityProofs.GHSFrodo.SeedSetup
import SecurityProofs.GHSFrodo.Spread

/-! Spread for one public key after the expansion table is fixed.
Collisions of the zero-message bodies are the only obstruction to
injectivity for every message. We average over the encryption tag alone,
so the public key may already depend on the entire key-generation tag. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE DeferredSampling Finset
open private DeferredSampling.resample from SecurityProofs.Shared.DeferredSampling
open private body_inj row_bound repeated_bound uniform_hit injective_bound
  from SecurityProofs.GHSFrodo.Spread
open scoped Classical
noncomputable section
set_option maxHeartbeats 500000
set_option synthInstance.maxSize 3000

variable {W I R M : Type} {d n : ℕ}

def goodKey (sample : W → Residue d) (T : Table W I R n) (X : Design d n) : Prop :=
  Function.Injective (fun r : R => encrypt sample (fun _ : Unit => fun _ _ => 0) X () (T (.inr r)).2)

/-- A message just adds a fixed translation to the ciphertext body. -/
theorem goodKey_spread [Fintype I] [Nonempty I] [Fintype R]
    (sample : W → Residue d) (encode : M → Mat d 8 8) (decode : Mat d 8 8 → M)
    (T : Table W I R n) (X : Design d n) (good : goodKey sample T X) :
    GHS5.Spread (shortScheme sample encode decode T) X (1 / Fintype.card R) := by
  intro m ct
  apply div_le_div_of_nonneg_right _ (Nat.cast_nonneg _)
  norm_cast
  apply Finset.card_le_one.mpr
  intro r hr s hs
  simp only [Finset.mem_filter] at hr hs
  have he := hr.2.trans hs.2.symm
  have eq : rowsOf sample X (T (.inr r)).2 = rowsOf sample X (T (.inr s)).2 :=
    body_inj (encode m) he
  exact good (congrArg (fun t => body t (fun _ _ => 0)) eq)

private theorem mean_le {A : Type} [Fintype A] [Nonempty A] (f : A → ℝ) (p : ℝ)
    (h : ∀ a, f a ≤ p) : mean f ≤ p := by
  refine le_trans ?_ (mean_const (X:=A) p).le
  exact div_le_div_of_nonneg_right (sum_le_sum fun a _ => h a) (Nat.cast_nonneg _)

private theorem pair_mean {A B : Type} [Fintype A] [Nonempty A] [Fintype R] (g : A → B) (p : ℝ)
    (atom : ∀ b, mean (fun a => if g a = b then (1 : ℝ) else 0) ≤ p) (i j : R) (ne : i ≠ j) :
    mean (fun F : R → A => if g (F i) = g (F j) then (1 : ℝ) else 0) ≤ p := by
  have h := DeferredSampling.resample i (fun (F : R → A) y => if g y = g (F j) then (1 : ℝ) else 0)
  simp only [Function.update_of_ne ne.symm] at h
  rw [h, mean_comm]
  exact mean_le _ _ (fun F => atom (g (F j)))

private theorem noninj_mean {A B : Type} [Fintype A] [Nonempty A] [Fintype R] (g : A → B) (p : ℝ)
    (atom : ∀ b, mean (fun a => if g a = b then (1 : ℝ) else 0) ≤ p) :
    mean (fun F : R → A => if Function.Injective (fun i => g (F i)) then (0:ℝ) else 1) ≤
      ((Fintype.card R).choose 2 : ℝ) * p := by
  let P := (univ : Finset R).offDiag
  let hit (z : R × R) (F : R → A) := if g (F z.1) = g (F z.2) then (1:ℝ) else 0
  let bad (F : R → A) := if Function.Injective (fun i => g (F i)) then (0:ℝ) else 1
  have point (F : R → A) : 2 * bad F ≤ ∑ z ∈ P, hit z F := by
    unfold bad hit
    rw [Finset.sum_boole]
    split
    · simp
    next h =>
      simp only [Function.Injective, not_forall] at h
      obtain ⟨i,j,eq,ne⟩ := h
      let S := P.filter (fun z => g (F z.1) = g (F z.2))
      have lb : 1 < S.card := Finset.one_lt_card.mpr
        ⟨(i,j), mem_filter.mpr ⟨mem_offDiag.mpr ⟨mem_univ _,mem_univ _,ne⟩, eq⟩,
         (j,i), mem_filter.mpr ⟨mem_offDiag.mpr ⟨mem_univ _,mem_univ _,Ne.symm ne⟩, eq.symm⟩,
         fun h => ne (congrArg Prod.fst h)⟩
      rw [mul_one]
      exact_mod_cast (show 2 ≤ S.card from lb)
  have pairs : P.card = 2 * (Fintype.card R).choose 2 := by
    unfold P
    rw [offDiag_card, card_univ, mul_comm 2, Nat.choose_two_right, ← sum_range_id,
        sum_range_id_mul_two, Nat.mul_sub_left_distrib, Nat.mul_one]
  have first : 2 * mean bad ≤ ∑ z ∈ P, mean (hit z) := by
    unfold mean
    rw [← sum_div, sum_comm, ← mul_div_assoc, mul_sum]
    exact div_le_div_of_nonneg_right (sum_le_sum fun f _ => point f) (Nat.cast_nonneg _)
  have second : ∑ z ∈ P, mean (hit z) ≤ ∑ _z ∈ P, p :=
    sum_le_sum fun z hz => pair_mean g p atom z.1 z.2 (mem_offDiag.mp hz).2.2
  rw [sum_const, nsmul_eq_mul, pairs, Nat.cast_mul, Nat.cast_ofNat, mul_assoc] at second
  exact le_of_mul_le_mul_left (first.trans second) (by norm_num : (0:ℝ) < 2)

private theorem uniform_mean_hit {A B : Type} [Fintype A] [Nonempty A] (f : A → B) (b : B) :
    mean (fun a => if f a = b then (1 : ℝ) else 0) =
      (((PMF.uniformOfFintype A).map f) b).toReal := by
  rw [mean, sum_boole, uniform_hit]

/-- A union over unordered pairs of encryption seeds. The fixed key table
D is arbitrary, and the public key X need not have any particular law. -/
theorem badKey_mean [Fintype W] [Nonempty W] [Fintype R]
    (sample : W → Residue d) (D : I → Cell W n) (X : Design d n) (p : ℝ)
    (bound : ∀ x, (((PMF.uniformOfFintype W).map sample) x).toReal ≤ p) :
    DeferredSampling.mean (fun F : R → Cell W n =>
      if goodKey sample (Sum.elim D F) X then (0 : ℝ) else 1) ≤
      ((Fintype.card R).choose 2 : ℝ) * p^(8*(n+8)) := by
  let f := encrypt sample (fun _ : Unit => fun _ _ => 0) X ()
  let χ := (PMF.uniformOfFintype W).map sample
  have pos : 0 ≤ p := ENNReal.toReal_nonneg.trans (bound 0)
  refine le_trans ?_ (noninj_mean (R:=R) (fun a : Cell W n => f a.2) (p^(8*(n+8))) ?_)
  · apply le_of_eq
    apply congrArg mean
    funext F
    unfold goodKey
    congr 1
  intro ct
  rw [mean_prod]
  apply mean_le
  intro _
  refine le_trans (uniform_mean_hit f ct).le ?_
  have eq : (PMF.uniformOfFintype (Coins W n)).map f =
      (rowLaw χ X).map (fun r => body r (fun _ _ => 0)) := by
    rw [← rowsOf_law sample X, PMF.map_comp]
    rfl
  rw [eq, Nat.mul_comm 8, pow_mul]
  exact injective_bound _ _ (body_inj _) _ (pow_nonneg (pow_nonneg pos _) _)
    (repeated_bound _ _ (row_bound χ X p bound) 8) ct

end
end Frodo.Security.GHSFrodo
