import SecurityProofs.GHS.SurvivalAverage

/-! Independent real and auxiliary draws use the same joint key law.
Exchanging one full key pair from each list preserves every observation. -/
namespace Frodo.Security.GHS.Theorem7.Swap
open OracleComp UCCAAverage STEventTrace Function
open scoped Classical
noncomputable section

variable {PK SK : Type} [Fintype PK] [Fintype SK] {u v : ℕ}

private theorem product_law (d : ProbComp (PK × SK)) (f : (Fin u → PK × SK) → ℝ) :
    expect (keys d u) f = ∑ ks, (∏ i, (probOutput d (ks i)).toReal) * f ks := by
  induction u with
  | zero =>
    rw [keys, Survival.expect_pure, Fintype.sum_unique, Fin.prod_univ_zero, one_mul]
    exact congrArg f (funext fun i => i.elim0)
  | succ n ih =>
    let e := Fin.consEquiv (fun _ : Fin (n+1) => PK × SK)
    have eq (x : PK × SK) (xs : Fin n → PK × SK) : Fin.cases x xs = e (x,xs) := by
      funext i
      cases i using Fin.cases <;> simp [e]
    rw [keys, Survival.expect_bind, ← e.sum_comp, Fintype.sum_prod_type]
    simp only [Survival.expect_bind, Survival.expect_pure, ih]
    simp only [expect, Finset.mul_sum,
      ← eq, Fin.prod_univ_succ, Fin.cases_zero, Fin.cases_succ, mul_assoc]

private theorem product_update {X : Type} (w : X → ℝ) (ks : Fin u → X) (i : Fin u) (x : X) :
    (∏ a, w (update ks i x a)) = w x * ∏ a ∈ Finset.univ.erase i, w (ks a) := by
  rw [← Finset.mul_prod_erase _ _ (Finset.mem_univ i), update_self]
  congr 1
  apply Finset.prod_congr rfl
  intro a ha
  rw [update_of_ne (Finset.ne_of_mem_erase ha)]

private theorem uncurry_sum {X Y : Type} [Fintype X] [Fintype Y] (f : X → Y → ℝ) :
    (∑ x, ∑ y, f x y) = ∑ z : X × Y, f z.1 z.2 :=
  (Fintype.sum_prod_type (fun z : X × Y => f z.1 z.2)).symm

/-- One selected ordinary draw can trade places with one auxiliary draw,
even when the continuation depends on the two complete vectors. -/
theorem exchange (d : ProbComp (PK × SK)) (i : Fin u) (j : Fin v)
    (f : (Fin u → PK × SK) → (Fin v → PK × SK) → ℝ) :
    expect (keys d u) (fun ks => expect (keys d v) (fun ys =>
      f (update ks i (ys j)) (update ys j (ks i)))) =
    expect (keys d u) (fun ks => expect (keys d v) (fun ys => f ks ys)) := by
  let turn := fun z : (Fin u → PK × SK) × (Fin v → PK × SK) =>
    (update z.1 i (z.2 j), update z.2 j (z.1 i))
  have inv : Involutive turn := by
    intro z
    simp [turn]
  simp only [product_law, Finset.mul_sum]
  rw [uncurry_sum, uncurry_sum]
  apply Fintype.sum_equiv inv.toPerm
  rintro ⟨ks,ys⟩
  let w := fun x => (probOutput d x).toReal
  change (∏ a, w (ks a)) * ((∏ b, w (ys b)) * f (update ks i (ys j)) (update ys j (ks i))) =
    (∏ a, w (update ks i (ys j) a)) * ((∏ b, w (update ys j (ks i) b)) *
      f (update ks i (ys j)) (update ys j (ks i)))
  rw [product_update, product_update, ← Finset.mul_prod_erase _ _ (Finset.mem_univ i),
    ← Finset.mul_prod_erase _ _ (Finset.mem_univ j)]
  ac_rfl

/-- Average over the two independent key vectors. -/
def avg (d : ProbComp (PK × SK)) (f : (Fin u → PK × SK) → (Fin v → PK × SK) → ℝ) : ℝ :=
  expect (keys d u) (fun ks => expect (keys d v) (f ks))

theorem avg_sum {I : Type} [Fintype I] (d : ProbComp (PK × SK))
    (f : I → (Fin u → PK × SK) → (Fin v → PK × SK) → ℝ) :
    avg d (fun ks ys => ∑ i, f i ks ys) = ∑ i, avg d (f i) := by
  have step {X : Type} [Fintype X] (p : ProbComp X) (g : I → X → ℝ) :
      expect p (fun x => ∑ i, g i x) = ∑ i, expect p (g i) := by
    simp only [expect, Finset.mul_sum]
    rw [Finset.sum_comm]
  unfold avg
  simp_rw [fun ks => step (keys d v) (fun i ys => f i ks ys)]
  exact step (keys d u) (fun i ks => expect (keys d v) (f i ks))

theorem avg_add (d : ProbComp (PK × SK))
    (f g : (Fin u → PK × SK) → (Fin v → PK × SK) → ℝ) :
    avg d (fun ks ys => f ks ys + g ks ys) = avg d f + avg d g := by
  simp only [avg, expect, mul_add, Finset.sum_add_distrib]

theorem avg_le (d : ProbComp (PK × SK))
    (f g : (Fin u → PK × SK) → (Fin v → PK × SK) → ℝ)
    (h : ∀ ks ys, f ks ys ≤ g ks ys) : avg d f ≤ avg d g := by
  apply Finset.sum_le_sum
  intro ks _
  apply mul_le_mul_of_nonneg_left _ ENNReal.toReal_nonneg
  apply Finset.sum_le_sum
  intro ys _
  exact mul_le_mul_of_nonneg_left (h ks ys) ENNReal.toReal_nonneg

end
end Frodo.Security.GHS.Theorem7.Swap
