import SecurityProofs.GHS.PairMatched

/-! Exchange the two draws at the first matching position. The
private-only and real-only cases have equal measure, and the double
hit splits evenly. The first hit can therefore pay for stopping the
original solver while sharing its multi-user error budget. -/
namespace Frodo.Security.GHS.Theorem7.Pair
open OracleComp UCCAAverage Extract Swap Function
open scoped Classical
noncomputable section
variable {PK SK : Type} {u : ℕ}

/-- The prefix used in any comparison through j predates the updated key. -/
private theorem same_hit (ks : Fin u → PK × SK) (j k : Fin (u-1)) (le : k ≤ j)
    (x : PK × SK) (p : PK) :
    hit (pub (update ks (pos j) x)) k p ↔ hit (pub ks) k p := by
  have eq (i : Fin u) (hi : i < pos k) : pub (update ks (pos j) x) i = pub ks i := by
    have ne : i ≠ pos j := (lt_of_lt_of_le hi (show pos k ≤ pos j from Nat.succ_le_succ le)).ne
    simp [pub,update_of_ne ne]
  constructor
  · rintro ⟨i,hi,h⟩
    exact ⟨i,hi,(eq i hi).symm.trans h⟩
  · rintro ⟨i,hi,h⟩
    exact ⟨i,hi,(eq i hi).trans h⟩

private theorem first_swap (ks : Fin u → PK × SK) (ys : Fin (u-1) → PK × SK)
    (j : Fin (u-1)) :
    first (pub (update ks (pos j) (ys j))) (pub (update ys j (ks (pos j)))) j ↔
      first (pub ks) (pub ys) j := by
  let xs := update ks (pos j) (ys j)
  let zs := update ys j (ks (pos j))
  have now : clash (pub xs) (pub zs) j ↔ clash (pub ks) (pub ys) j := by
    simp only [clash,xs,zs,same_hit ks j j le_rfl,pub,update_self]
    exact or_comm
  have before (k : Fin (u-1)) (lt : k < j) :
      clash (pub xs) (pub zs) k ↔ clash (pub ks) (pub ys) k := by
    have ne : pos k ≠ pos j := (show pos k < pos j from Nat.succ_lt_succ lt).ne
    simp only [clash,xs,zs,same_hit ks j k lt.le,pub,update_of_ne ne,update_of_ne lt.ne]
  exact and_congr now (forall_congr' fun k => forall_congr' fun lt => not_congr (before k lt))

/-- The credit transferred from a private-only hit at j to its paired
real-only hit. The blind-guess credit β cancels in their sum. -/
private def credit (j : Fin (u-1)) (w : PK × SK → ℝ) (β : ℝ)
    (ks : Fin u → PK × SK) (ys : Fin (u-1) → PK × SK) : ℝ :=
  if first (pub ks) (pub ys) j ∧ ¬ hit (pub ks) j (ys j).1 then w (ks (pos j)) - β else 0

private theorem paired (j : Fin (u-1)) (w : PK × SK → ℝ) (β : ℝ)
    (ks : Fin u → PK × SK) (ys : Fin (u-1) → PK × SK) :
    credit j w β (update ks (pos j) (ys j)) (update ys j (ks (pos j))) =
      if first (pub ks) (pub ys) j ∧ ¬ hit (pub ks) j (pub ks (pos j)) then w (ys j) - β else 0 := by
  simp only [credit,first_swap,update_self,same_hit ks j j le_rfl]
  rfl

private def gain (j : Fin (u-1)) (w : PK × SK → ℝ) (β : ℝ)
    (ks : Fin u → PK × SK) (ys : Fin (u-1) → PK × SK) : ℝ :=
  (if first (pub ks) (pub ys) j ∧ hit (pub ks) j (ys j).1 then w (ys j) else 0) +
  ((if first (pub ks) (pub ys) j ∧ ¬ hit (pub ks) j (ys j).1 then β else 0) +
    credit j w β (update ks (pos j) (ys j)) (update ys j (ks (pos j))))

private theorem gain_zero (j : Fin (u-1)) (w : PK × SK → ℝ) (β : ℝ)
    (ks : Fin u → PK × SK) (ys : Fin (u-1) → PK × SK) (h : ¬ first (pub ks) (pub ys) j) :
    gain j w β ks ys = 0 := by
  simp [gain,paired,h]

private theorem paid_sum (w : PK × SK → ℝ) (β : ℝ) (ks : Fin u → PK × SK)
    (ys : Fin (u-1) → PK × SK) :
    (paid (pub ks) ys true w β + paid (pub ks) ys false w β)/2 =
      ∑ j, gain j w β ks ys := by
  by_cases hc : clear (pub ks) ys
  · rw [Finset.sum_eq_zero (fun j _ => gain_zero j w β ks ys (fun h => hc j h.1))]
    simp [paid,hc]
  simp only [paid,ite_eq_right hc,pick,dite_eq_right hc]
  set j := (exists_first (pub ks) ys hc).choose
  have hj : first (pub ks) (pub ys) j := (exists_first (pub ks) ys hc).choose_spec
  rw [Finset.sum_eq_single j]
  · rw [gain,paired j w β ks ys]
    by_cases y : hit (pub ks) j (ys j).1
    · have eq : pub ks y.choose = (ys j).1 := y.choose_spec.2
      by_cases x : hit (pub ks) j (pub ks (pos j))
      · simp [hj,select,y,x,eq]
      · simp [hj,select,y,x,eq]
        ring
    · have x : hit (pub ks) j (pub ks (pos j)) := hj.1.resolve_right y
      simp [hj,select,y,x]
  · intro k _ ne
    exact gain_zero k w β ks ys (fun h => ne (first_unique h hj))
  · simp

private theorem cost_sum (risk : (Fin u → PK × SK) → ℝ) (ks : Fin u → PK × SK)
    (ys : Fin (u-1) → PK × SK) :
    (if clear (pub ks) ys then 0 else 1 - risk ks) =
      ∑ j, if first (pub ks) (pub ys) j then 1 - risk ks else 0 := by
  by_cases hc : clear (pub ks) ys
  · rw [ite_eq_left hc]
    exact (Finset.sum_eq_zero fun j _ => ite_eq_right (fun h => hc j h.1)).symm
  obtain ⟨j,hj⟩ := exists_first _ _ hc
  rw [ite_eq_right hc,Finset.sum_eq_single j,ite_eq_left hj]
  · intro k _ ne
    exact ite_eq_right (fun h => ne (first_unique h hj))
  · simp

variable [Fintype PK] [Fintype SK]

private theorem gain_bound (d : ProbComp (PK × SK)) (j : Fin (u-1)) (w : PK × SK → ℝ)
    (risk : (Fin u → PK × SK) → ℝ) (h : ∀ ks i, 1 - risk ks ≤ w (ks i)) (β : ℝ) :
    avg d (fun (ks : Fin u → PK × SK) (ys : Fin (u-1) → PK × SK) =>
      if first (pub ks) (pub ys) j then 1 - risk ks else 0) ≤
      avg d (gain j w β) := by
  let missing (ks : Fin u → PK × SK) (ys : Fin (u-1) → PK × SK) :=
    first (pub ks) (pub ys) j ∧ ¬ hit (pub ks) j (ys j).1
  have split (ks : Fin u → PK × SK) (ys : Fin (u-1) → PK × SK) :
      (if first (pub ks) (pub ys) j then 1 - risk ks else 0) =
      (if first (pub ks) (pub ys) j ∧ hit (pub ks) j (ys j).1 then 1 - risk ks else 0) +
      (if missing ks ys then 1 - risk ks else 0) := by
    by_cases y : hit (pub ks) j (ys j).1 <;> simp [missing,y]
  have transfer :
      avg d (fun ks ys => credit j w β (update ks (pos j) (ys j)) (update ys j (ks (pos j)))) =
        avg d (credit j w β) := exchange d (pos j) j (credit j w β)
  simp_rw [split]
  unfold gain
  rw [avg_add,avg_add,avg_add d (fun ks ys => if missing ks ys then β else 0),transfer]
  refine add_le_add (matched d j w risk h) ?_
  rw [← avg_add]
  apply avg_le
  intro ks ys
  simp only [missing,credit]
  split
  · linarith only [h ks (pos j)]
  · simp

/-- Averaged over both lists and the independent tie-breaking bit,
the selected key's two tests cover every stopped execution up to its
share of the multi-user correctness loss. -/
theorem bound (d : ProbComp (PK × SK)) (w : PK × SK → ℝ) (risk : (Fin u → PK × SK) → ℝ)
    (h : ∀ ks i, 1 - risk ks ≤ w (ks i)) (β : ℝ) :
    expect (STEventTrace.keys d u) (fun ks => expect (STEventTrace.keys d (u-1)) (fun ys =>
      if clear (pub ks) ys then 0 else 1 - risk ks)) ≤
    expect (STEventTrace.keys d u) (fun ks => expect (STEventTrace.keys d (u-1)) (fun ys =>
      (paid (pub ks) ys true w β + paid (pub ks) ys false w β)/2)) := by
  simp_rw [cost_sum,paid_sum]
  let f (j : Fin (u-1)) (ks : Fin u → PK × SK) (ys : Fin (u-1) → PK × SK) :=
    if first (pub ks) (pub ys) j then 1 - risk ks else 0
  let g := fun j : Fin (u-1) => gain (u:=u) j w β
  change avg d (fun ks ys => ∑ j, f j ks ys) ≤ avg d (fun ks ys => ∑ j, g j ks ys)
  rw [avg_sum d f, avg_sum d g]
  exact Finset.sum_le_sum fun j _ => gain_bound d j w risk h β

end
end Frodo.Security.GHS.Theorem7.Pair
