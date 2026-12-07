import SecurityProofs.Shared.ProbCompLaws
import SecurityProofs.AppendixC.STEventTrace

/-! Exact ordered two-user marginals for independently generated base keys.
The continuation may use both public and secret parts of either key. -/
namespace Frodo.Security.UTwoKeys
open OracleComp OracleSpec STEventTrace
open scoped ENNReal Classical
noncomputable section
variable {PK SK X Y α : Type}
theorem keys_total (d : ProbComp (PK × SK)) (hd : probFailure d = 0) (u : ℕ) :
    probFailure (keys d u) = 0 := by
  induction u with
  | zero => simp [keys]
  | succ n ih =>
    apply ProbCompLaws.total_bind _ _ hd
    intro x
    apply ProbCompLaws.total_bind _ _ ih
    simp

theorem single_law (d : ProbComp (PK × SK)) (hd : probFailure d = 0) (i : Fin u)
    (f : (PK × SK) → ProbComp α) (a : α) :
    probOutput (keys d u >>= fun ks => f (ks i)) a = probOutput (d >>= f) a := by
  induction u with
  | zero => exact i.elim0
  | succ n ih =>
    refine Fin.cases ?_ (fun i => ?_) i <;> simp only [keys,bind_assoc,pure_bind,Fin.cases_zero,Fin.cases_succ]
    · exact ProbCompLaws.output_bind_congr _ _ fun x => ProbCompLaws.output_bind_discard _ (keys_total d hd n) _ _
    · rw [ProbCompLaws.output_bind_discard _ hd]; exact ih i

/-- The two selected coordinates have their ordered iid law, for any
possibly failing observation following key generation. -/
theorem pair_law (d : ProbComp (PK × SK)) (hd : probFailure d = 0) (i j : Fin u) (ne : i ≠ j)
    (f : (PK × SK) → (PK × SK) → ProbComp α) (a : α) :
    probOutput (keys d u >>= fun ks => f (ks i) (ks j)) a =
      probOutput (d >>= fun x => d >>= f x) a := by
  induction u with
  | zero => exact i.elim0
  | succ n ih =>
    revert ne
    refine Fin.cases ?_ (fun i => ?_) i <;> refine Fin.cases ?_ (fun j => ?_) j <;> intro ne
    · exact False.elim (ne rfl)
    · simp only [keys,bind_assoc,pure_bind,Fin.cases_zero,Fin.cases_succ]
      exact ProbCompLaws.output_bind_congr _ _ fun x => single_law d hd j (f x) a
    · simp only [keys,bind_assoc,pure_bind,Fin.cases_succ,Fin.cases_zero]
      rw [STChance.output_comm d d f a]
      exact ProbCompLaws.output_bind_congr _ _ fun y => single_law d hd i (fun x => f x y) a
    · simp only [keys,bind_assoc,pure_bind,Fin.cases_succ]
      rw [ProbCompLaws.output_bind_discard _ hd]; exact ih i j (fun e => ne (congrArg Fin.succ e))

private def expect [Fintype X] (d : ProbComp X) (f : X → ℝ) := ∑ x, (probOutput d x).toReal * f x

private theorem expect_bind [Fintype X] [Fintype Y] (d : ProbComp X) (k : X → ProbComp Y) (f : Y → ℝ) :
    expect (d >>= k) f = expect d (fun x => expect (k x) f) := by
  simp only [expect,probOutput_bind_eq_sum_fintype,ENNReal.toReal_sum (fun _ _ =>
    ENNReal.mul_ne_top probOutput_ne_top probOutput_ne_top),ENNReal.toReal_mul,Finset.sum_mul,Finset.mul_sum,mul_assoc]
  rw [Finset.sum_comm]

private theorem expect_ret [Fintype X] (z : X) (f : X → ℝ) : expect (pure z) f = f z := by
  simp [expect,probOutput_pure,apply_ite ENNReal.toReal,ite_mul]

/-- Finite real-valued expectation form of the same two-key marginal. -/
theorem pair_expect [Fintype PK] [Fintype SK] (d : ProbComp (PK × SK)) (hd : probFailure d = 0)
    (i j : Fin u) (ne : i ≠ j) (f : (PK × SK) → (PK × SK) → ℝ) :
    (∑ ks, (probOutput (keys d u) ks).toReal * f (ks i) (ks j)) =
      ∑ x, (probOutput d x).toReal * ∑ y, (probOutput d y).toReal * f x y := by
  let g := fun (p : (PK × SK) × (PK × SK)) => f p.1 p.2
  have mass (p) := pair_law d hd i j ne (fun x y => pure (x,y)) p
  have eq : expect (keys d u >>= fun ks => pure (ks i,ks j)) g =
      expect (d >>= fun x => d >>= fun y => pure (x,y)) g := by
    unfold expect; simp_rw [mass]
  simp only [expect_bind,expect_ret] at eq
  exact eq

end
end Frodo.Security.UTwoKeys
