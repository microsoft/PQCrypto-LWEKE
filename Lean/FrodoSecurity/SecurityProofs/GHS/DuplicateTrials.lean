import SecurityProofs.GHS.DuplicateKey

/-! Count the private KeyGen draws made by the duplicate-key solver.
The finite counter records every draw, including the successful one. -/
namespace Frodo.Security.GHS.Theorem8.Duplicate
open OracleComp UCCAAverage
open scoped Classical ENNReal
noncomputable section

variable {PK SK : Type} [DecidableEq PK]

def trials (d : ProbComp (PK × SK)) (p : PK) :
    (t : ℕ) → ProbComp (Option SK × Fin (t+1))
  | 0 => pure (none,0)
  | t+1 => do
    let k ← d
    if k.1 = p then pure (some k.2,1) else
      trials d p t >>= fun z => pure (z.1,z.2.succ)

variable [Fintype PK] [Fintype SK]

/-! First-step decomposition of the capped key-generation search. -/
theorem work_step (d : ProbComp (PK × SK)) (p : PK) (t : ℕ) :
    work d p (t+1) = 1 + (1 - mass d p) * work d p t := by
  simp only [work, Finset.sum_range_succ', pow_zero, pow_succ', Finset.mul_sum, add_comm]

theorem gain_step (d : ProbComp (PK × SK)) (total : probFailure d = 0) (p : PK)
    (t : ℕ) (win : PK × SK → ℝ) :
    gain d p (t+1) win = expect d (fun x => if x.1 = p then win x else gain d p t win) := by
  calc
    _ = expect d (fun x => if x.1 = p then win x else 0) +
        (1 - mass d p) * gain d p t win := by
      rw [gain, work_step, add_mul, one_mul, mul_assoc, gain]
    _ = _ := by
      rw [sub_mul, one_mul]
      nth_rw 1 [← expect_const d total (gain d p t win)]
      simp only [mass, expect, Finset.sum_mul, ← Finset.sum_sub_distrib, ← Finset.sum_add_distrib]
      apply Finset.sum_congr rfl
      intro x _
      split <;> simp

theorem trials_gain (d : ProbComp (PK × SK)) (total : probFailure d = 0)
    (p : PK) (t : ℕ) (win : PK × SK → ℝ) :
    gain d p t win = expect (trials d p t) (fun z => (z.1.map (fun sk => win (p,sk))).getD 0) := by
  induction t with
  | zero => simp [gain,work,trials,pure_expect]
  | succ t ih =>
    rw [gain_step d total, trials, bind_expect]
    apply congrArg (expect _)
    funext k
    split
    · rename_i e
      simp [pure_expect,← e]
    · simp only [bind_expect,pure_expect,ih]

omit [Fintype PK] [Fintype SK] in
private theorem trials_total (d : ProbComp (PK × SK)) (total : probFailure d = 0)
    (p : PK) (t : ℕ) : probFailure (trials d p t) = 0 := by
  induction t with
  | zero => simp [trials]
  | succ t ih =>
    rw [trials,probFailure_bind_eq_tsum]
    have stop (x : PK × SK) :
        probFailure (if x.1 = p then pure (some x.2,(1 : Fin (t+2))) else
          (trials d p t >>= fun z => pure (z.1,z.2.succ))) = 0 := by
      split <;> simp [ih]
    simp only [stop,total,mul_zero,tsum_zero,add_zero]

theorem trials_work (d : ProbComp (PK × SK)) (total : probFailure d = 0)
    (p : PK) (t : ℕ) :
    expect (trials d p t) (fun z => (z.2.val : ℝ)) = work d p t := by
  induction t with
  | zero => simp [trials,pure_expect,work]
  | succ t ih =>
    rw [trials,bind_expect,work_step]
    have cost :
        expect (trials d p t) (fun z => (z.2.succ.val : ℝ)) = work d p t + 1 := by
      simp only [Fin.val_succ, Nat.cast_add, Nat.cast_one]
      calc
        _ = expect (trials d p t) (fun z => (z.2.val:ℝ)) +
            expect (trials d p t) (fun _ => 1) := by
          simp only [expect,mul_add,Finset.sum_add_distrib]
        _ = _ := by rw [ih,expect_const _ (trials_total d total p t)]
    have eq : expect d (fun _ => 1 + work d p t) - mass d p * work d p t =
        1 + (1 - mass d p) * work d p t := by
      rw [expect_const _ total]
      ring
    rw [← eq]
    have reduce : ∀ f g : PK × SK → ℝ,
        expect d f - expect d g * work d p t =
          expect d (fun x => f x - g x * work d p t) := by
      intros
      simp only [expect,mul_sub,Finset.sum_sub_distrib,Finset.sum_mul,mul_assoc]
    rw [mass,reduce]
    apply congrArg (expect _)
    funext k
    split
    · simp [pure_expect]
    · simp only [bind_expect,pure_expect,cost]
      ring

/-- Expected KeyGen count over both the public key list and the actual
bounded search, assigning zero cost to a list without duplicates. -/
theorem trials_bound (d : ProbComp (PK × SK)) (total : probFailure d = 0)
    (u : ℕ) [NeZero u] (t : ℕ) :
    expect (STEventTrace.keys d u) (fun ks =>
      let p := Extract.pub ks
      if Function.Injective p then 0
      else expect (trials d (p (target p)) t) (fun z => (z.2.val : ℝ))) ≤ (u.choose 2:ℝ) := by
  simp only [trials_work d total]
  exact expected_work d total u t

end
end Frodo.Security.GHS.Theorem8.Duplicate
