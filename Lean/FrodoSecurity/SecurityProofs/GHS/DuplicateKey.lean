import SecurityProofs.GHS.Simultaneous
import SecurityProofs.GHS.FailureRate

/-! Rejection sampling for the repeated-public-key branch of Theorem 8.
A fresh KeyGen output is retained if its public key matches the selected
duplicate. The fixed cutoff bounds every execution. Averaged over the
public list, the number of calls is at most the number of user pairs. -/
namespace Frodo.Security.GHS.Theorem8.Duplicate

open OracleComp UCCAAverage SaltCollision Extract CorrectnessBudget
open scoped Classical ENNReal
noncomputable section
set_option maxHeartbeats 700000

variable {u : ℕ} {PK SK C M R : Type} [DecidableEq PK]

private def first (a : PairIndex u) : Fin u := ⟨a.2.val, lt_trans a.2.isLt a.1.isLt⟩

/-- Select an index from a repeated pair using only the public list. -/
def target [NeZero u] (p : Fin u → PK) : Fin u :=
  if h : ∃ a : PairIndex u, p (first a) = p a.1 then h.choose.1 else 0

variable [Fintype PK] [Fintype SK]

def mass (d : ProbComp (PK × SK)) (p : PK) : ℝ :=
  expect d (fun x => if x.1 = p then 1 else 0)

/-- Expected number of fresh KeyGen calls until a match, truncated at t. -/
def work (d : ProbComp (PK × SK)) (p : PK) (t : ℕ) : ℝ :=
  ∑ i ∈ Finset.range t, (1 - mass d p)^i

/-- Score of the first matching key, scoring an exhausted search as zero. -/
def gain (d : ProbComp (PK × SK)) (p : PK) (t : ℕ) (win : PK × SK → ℝ) : ℝ :=
  work d p t * expect d (fun x => if x.1 = p then win x else 0)

private theorem mass_nonneg (d : ProbComp (PK × SK)) (p : PK) : 0 ≤ mass d p :=
  Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg (by dsimp only; split <;> norm_num)

private theorem mass_le (d : ProbComp (PK × SK)) (total : probFailure d = 0)
    (p : PK) : mass d p ≤ 1 := by
  refine le_trans ?_ (expect_const d total 1).le
  apply Finset.sum_le_sum
  intro x _
  exact mul_le_mul_of_nonneg_left (by dsimp only; split <;> norm_num) ENNReal.toReal_nonneg

private theorem work_nonneg (d : ProbComp (PK × SK)) (total : probFailure d = 0)
    (p : PK) (t : ℕ) : 0 ≤ work d p t :=
  Finset.sum_nonneg fun _ _ => pow_nonneg (sub_nonneg.mpr (mass_le d total p)) _

private theorem matched (d : ProbComp (PK × SK)) (p : PK) (t : ℕ) :
    work d p t * mass d p = 1 - (1 - mass d p)^t := by
  induction t with
  | zero => simp [work]
  | succ n ih =>
    unfold work at ih ⊢
    rw [Finset.sum_range_succ,add_mul,ih,pow_succ]
    ring

private theorem matched_le (d : ProbComp (PK × SK)) (total : probFailure d = 0)
    (p : PK) (t : ℕ) : work d p t * mass d p ≤ 1 := by
  rw [matched]
  exact sub_le_self _ (pow_nonneg (sub_nonneg.mpr (mass_le d total p)) _)

private theorem miss_le (d : ProbComp (PK × SK)) (total : probFailure d = 0)
    (p : PK) (t : ℕ) :
    1 - work d p t * mass d p ≤ work d p (t+1) / ((t:ℝ)+1) := by
  rw [matched, sub_sub_cancel, le_div_iff₀ (by positivity), mul_comm]
  have nonneg := sub_nonneg.mpr (mass_le d total p)
  rw [show ((t:ℝ)+1) * (1-mass d p)^t =
    ∑ _ ∈ Finset.range (t+1), (1-mass d p)^t by simp [nsmul_eq_mul]]
  apply Finset.sum_le_sum
  intro i hi
  exact pow_le_pow_of_le_one nonneg (sub_le_self _ (mass_nonneg d p)) (Nat.le_of_lt_succ (Finset.mem_range.mp hi))

omit [Fintype PK] in
private theorem repeated [NeZero u] (p : Fin u → PK) (bad : ¬ Function.Injective p) :
    ∃ a : PairIndex u, p (first a) = p a.1 ∧ target p = a.1 := by
  have dup : ∃ a : PairIndex u, p (first a) = p a.1 := by
    by_contra! h
    apply bad
    intro i j eq
    by_contra ne
    rcases lt_or_gt_of_ne ne with lt | gt
    · exact h ⟨j,⟨i.val,lt⟩⟩ eq
    · exact h ⟨i,⟨j.val,gt⟩⟩ eq.symm
  exact ⟨dup.choose, dup.choose_spec, dite_eq_left dup⟩

/-- Expected KeyGen calls, charging repetitions only once. A pair with
shared public key p has mass proportional to the square of its frequency,
while the expected work until a match is at most its reciprocal. -/
theorem expected_work (d : ProbComp (PK × SK)) (total : probFailure d = 0)
    (u : ℕ) [NeZero u] (t : ℕ) :
    expect (STEventTrace.keys d u) (fun ks =>
      let p := pub ks
      if Function.Injective p then 0 else work d (p (target p)) t) ≤ (u.choose 2:ℝ) := by
  let cost (x y : PK × SK) := if x.1 = y.1 then work d y.1 t else 0
  let term (a : PairIndex u) (ks : Fin u → PK × SK) := cost (ks (first a)) (ks a.1)
  have nonneg (ks) (a) (_ : a ∈ Finset.univ) : 0 ≤ term a ks := by
    unfold term cost
    split
    · exact work_nonneg d total _ _
    · exact le_rfl
  have one (a : PairIndex u) : expect (STEventTrace.keys d u) (term a) ≤ 1 := by
    refine (UTwoKeys.pair_expect d total (first a) a.1 (ne_of_lt a.2.isLt) cost).trans_le ?_
    refine le_trans ?_ (expect_const d total 1).le
    apply Finset.sum_le_sum
    intro x _
    apply mul_le_mul_of_nonneg_left _ ENNReal.toReal_nonneg
    convert matched_le d total x.1 t using 1
    simp only [mass, expect, Finset.mul_sum]
    apply Finset.sum_congr rfl
    intro y _
    by_cases h : x.1 = y.1
    · simp [cost,h,mul_comm]
    · simp [cost,h,Ne.symm h]
  have count : Fintype.card (PairIndex u) = u.choose 2 := by
    rw [Fintype.card_sigma]
    simp only [Fintype.card_fin]
    rw [Fin.sum_univ_eq_sum_range (fun i => i), Finset.sum_range_id, Nat.choose_two_right]
  calc
    _ ≤ expect (STEventTrace.keys d u) (fun ks => ∑ a, term a ks) := by
      apply Finset.sum_le_sum
      intro ks _
      apply mul_le_mul_of_nonneg_left _ ENNReal.toReal_nonneg
      dsimp only
      split
      · exact Finset.sum_nonneg (nonneg ks)
      · rename_i bad
        obtain ⟨a,hit,eq⟩ := repeated (pub ks) bad
        refine le_trans ?_ (Finset.single_le_sum (nonneg ks) (Finset.mem_univ a))
        rw [eq]
        exact le_of_eq (ite_eq_left hit).symm
    _ = ∑ a, expect (STEventTrace.keys d u) (term a) := by
      simp only [expect, Finset.mul_sum]
      rw [Finset.sum_comm]
    _ ≤ ∑ _a : PairIndex u, (1:ℝ) := Finset.sum_le_sum fun a _ => one a
    _ = _ := by simp [count]

theorem bind_expect [Fintype X] [Fintype Y] (d : ProbComp X)
    (k : X → ProbComp Y) (f : Y → ℝ) :
    expect (d >>= k) f = expect d (fun x => expect (k x) f) := by
  simp only [bind_mass, expect, Finset.sum_mul, Finset.mul_sum, mul_assoc]
  rw [Finset.sum_comm]

theorem pure_expect [Fintype X] (x : X) (f : X → ℝ) :
    expect (pure x) f = f x := by
  simp [expect, probOutput_pure, apply_ite ENNReal.toReal, ite_mul]

private theorem commute [Fintype X] [Fintype Y] (d : ProbComp X) (e : ProbComp Y)
    (f : X → Y → ℝ) :
    expect d (fun x => expect e (f x)) = expect e (fun y => expect d (fun x => f x y)) := by
  simp only [expect, Finset.mul_sum]
  rw [Finset.sum_comm]
  exact Finset.sum_congr rfl fun _ _ => Finset.sum_congr rfl fun _ _ => mul_left_comm _ _ _

omit [DecidableEq PK] in
private theorem exchange (d : ProbComp (PK × SK)) (j : Fin u)
    (f : (Fin u → PK × SK) → PK × SK → ℝ) :
    expect (STEventTrace.keys d u) (fun ks => expect d (f ks)) =
    expect (STEventTrace.keys d u) (fun ks =>
      expect d (fun x => f (Function.update ks j x) (ks j))) := by
  induction u with
  | zero => exact j.elim0
  | succ n ih =>
    refine Fin.cases ?_ (fun i => ?_) j
    · have update (a : PK × SK) (ks : Fin n → PK × SK) (b : PK × SK) :
          Function.update (Fin.cases (motive:=fun _ => PK × SK) a ks) (0 : Fin (n+1)) b =
          (fun j => Fin.cases b ks j) := by
        funext i; cases i using Fin.cases <;> simp
      simp only [STEventTrace.keys,bind_expect,pure_expect,update,Fin.cases_zero]
      rw [commute d (STEventTrace.keys d n),commute d (STEventTrace.keys d n)]
      apply congrArg (expect (STEventTrace.keys d n))
      funext ks
      have e := commute d d (fun a => f (fun j => Fin.cases a ks j))
      simpa only using e
    · have update (a : PK × SK) (ks : Fin n → PK × SK) (b : PK × SK) :
          Function.update (Fin.cases (motive:=fun _ => PK × SK) a ks) i.succ b =
          (fun j => Fin.cases a (Function.update ks i b) j) := by
        funext l
        cases l using Fin.cases with
        | zero => simp [Function.update_of_ne (Fin.succ_ne_zero _).symm]
        | succ l =>
          by_cases h : l = i
          · subst l; simp
          · simp [Function.update_of_ne h, Function.update_of_ne (fun e => h (Fin.succ_injective _ e))]
      simp only [STEventTrace.keys,bind_expect,pure_expect,update,Fin.cases_succ]
      apply congrArg (expect d)
      funext a
      have e := ih i (fun ks => f (fun j => Fin.cases a ks j))
      simpa only using e

/-- The fresh secret conditional on the selected public key has the same
law as the original secret there. Selection may use the whole public list. -/
private theorem replace_score (d : ProbComp (PK × SK)) (choose : (Fin u → PK) → Fin u)
    (w : (Fin u → PK) → ℝ) (win : PK × SK → ℝ) :
    expect (STEventTrace.keys d u) (fun ks =>
      w (pub ks) * expect d (fun x => if x.1 = pub ks (choose (pub ks)) then win x else 0)) =
    expect (STEventTrace.keys d u) (fun ks =>
      w (pub ks) * mass d (pub ks (choose (pub ks))) * win (ks (choose (pub ks)))) := by
  let f (j : Fin u) (ks : Fin u → PK × SK) (x : PK × SK) :=
    if choose (pub ks) = j then
      w (pub ks) * (if x.1 = pub ks j then win x else 0) else 0
  let g (j : Fin u) (ks : Fin u → PK × SK) (x : PK × SK) :=
    if choose (pub ks) = j then
      w (pub ks) * (if x.1 = pub ks j then 1 else 0) * win (ks j) else 0
  have swap (j : Fin u) (ks : Fin u → PK × SK) (x : PK × SK) :
      f j (Function.update ks j x) (ks j) = g j ks x := by
    by_cases h : x.1 = pub ks j
    · have same : pub (Function.update ks j x) = pub ks := by
        funext i
        by_cases e : i = j
        · subst i; simpa [pub] using h
        · simp [pub,Function.update_of_ne e]
      simp [f,g,same,h,show (ks j).1 = pub ks j from rfl]
    · have ne : (ks j).1 ≠ x.1 := Ne.symm h
      have upd : pub (Function.update ks j x) j = x.1 := by simp [pub]
      simp [f,g,upd,ne,h]
  have point (j : Fin u) :
      expect (STEventTrace.keys d u) (fun ks => expect d (f j ks)) =
      expect (STEventTrace.keys d u) (fun ks => expect d (g j ks)) := by
    rw [exchange d j (f j)]
    simp_rw [swap]
  have add (h : Fin u → (Fin u → PK × SK) → PK × SK → ℝ) :
      (∑ j, expect (STEventTrace.keys d u) (fun ks => expect d (h j ks))) =
      expect (STEventTrace.keys d u) (fun ks => expect d (fun x => ∑ j, h j ks x)) := by
    simp only [expect,Finset.mul_sum]
    rw [Finset.sum_comm]
    exact Finset.sum_congr rfl fun _ _ => Finset.sum_comm
  have eq := Finset.sum_congr (s₁:=Finset.univ) rfl (fun i _ => point i)
  rw [add f, add g] at eq
  simp only [f,g,Finset.sum_ite_eq,Finset.mem_univ,ite_true] at eq
  convert eq using 1
  · apply congrArg (expect _)
    funext ks
    simp only [expect,Finset.mul_sum]
    exact Finset.sum_congr rfl fun _ _ => mul_left_comm _ _ _
  · apply congrArg (expect _)
    funext ks
    simp only [mass,expect,Finset.mul_sum,Finset.sum_mul]
    exact Finset.sum_congr rfl fun _ _ => by ring

omit [DecidableEq PK] in
private theorem key_prob (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u : ℕ) (ks : Fin u → PK × SK) :
    probOutput (STEventTrace.keys P.keygen u) ks = sampleKeys (STSecret.keyLaw P total) u ks := by
  induction u with
  | zero => simp [STEventTrace.keys,sampleKeys,PMF.pure_apply,probOutput_pure]
  | succ u ih =>
    simp only [STEventTrace.keys, sampleKeys, probOutput_bind_eq_tsum, probOutput_pure, PMF.bind_apply,
      PMF.map_apply, STSecret.keyLaw, PMF.ofFintype_apply, mul_ite,mul_one,mul_zero,ih]
    have hc (x : PK × SK) (v : Fin u → PK × SK) :
        (fun i => Fin.cases x v i) = Fin.cons x v := by
      funext i; refine Fin.cases ?_ (fun j => ?_) i <;> simp
    simp only [hc]
    apply tsum_congr
    intro a
    congr 1
    apply tsum_congr
    intro v
    by_cases e : ks = Fin.cons a v <;> simp [e]

variable [Fintype M] [DecidableEq M] [Fintype R] [Nonempty R]

abbrev risk (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) : ℝ≥0∞ :=
  setupFailure P ks

omit [DecidableEq PK] [Fintype PK] [Fintype SK] in
theorem risk_le (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) :
    risk P ks ≤ 1 :=
  setupFailure_le_one P ks

omit [DecidableEq PK] in
theorem risk_mean (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u : ℕ) : delta P total u = expect (STEventTrace.keys P.keygen u) (fun ks => (risk P ks).toReal) := by
  rw [delta, setupFailure_mean]
  simp only [← key_prob P total, expect, risk]

omit [DecidableEq M] [Fintype M] [Fintype R] [Nonempty R] in
private theorem fixed_gain (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (ks : Fin u → PK × SK) (j : Fin u) (t : ℕ) (win : PK × SK → ℝ)
    (e : ℝ) (he : 0 ≤ e) (lower : 1 - e ≤ win (ks j)) :
    1 - e - work P.keygen (pub ks j) (t+1) / ((t:ℝ)+1) ≤
      work P.keygen (pub ks j) t * mass P.keygen (pub ks j) * win (ks j) := by
  let a := work P.keygen (pub ks j) t * mass P.keygen (pub ks j)
  have hi : a ≤ 1 := matched_le _ total _ _
  have nonneg : 0 ≤ a := mul_nonneg (work_nonneg _ total _ _) (mass_nonneg _ _)
  have miss : 1 - a ≤ work P.keygen (pub ks j) (t+1) / ((t:ℝ)+1) := miss_le _ total _ _
  calc
    _ ≤ a - e := by linarith only [miss]
    _ ≤ a - a * e := sub_le_sub_left (mul_le_of_le_one_left he hi) _
    _ = a * (1 - e) := by ring
    _ ≤ _ := mul_le_mul_of_nonneg_left lower nonneg

omit [DecidableEq M] [Fintype R] [Nonempty R] in
/-- Only lists with repeated public keys need a lower bound on recovery.
The error charge may therefore vanish on every distinct list. -/
theorem gain_bound [Nonempty M] (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u : ℕ) [NeZero u] (t : ℕ) (win : PK × SK → ℝ)
    (err : (Fin u → PK × SK) → ℝ) (herr : ∀ ks, 0 ≤ err ks)
    (hwin : ∀ ks j, ¬Function.Injective (pub ks) → 1 - err ks ≤ win (ks j)) :
    keyCollision P u - expect (STEventTrace.keys P.keygen u) err - (u.choose 2 : ℝ) / ((t:ℝ)+1) ≤
      expect (STEventTrace.keys P.keygen u) (fun ks =>
        let p := pub ks
        if Function.Injective p then 0 else gain P.keygen (p (target p)) t win) := by
  rw [keyCollision, ← expect_collision]
  let weight := fun p : Fin u → PK =>
    if Function.Injective p then 0 else work P.keygen (p (target p)) t
  have comparison := replace_score P.keygen target weight win
  simp only [weight, ite_mul, zero_mul] at comparison
  refine le_trans ?_ comparison.ge
  refine le_trans (sub_le_sub_left
    (div_le_div_of_nonneg_right (expected_work P.keygen total u (t+1)) (by positivity)) _) ?_
  simp only [expect, Finset.sum_div, ← Finset.sum_sub_distrib]
  apply Finset.sum_le_sum
  intro ks _
  rw [mul_div_assoc, ← mul_sub, ← mul_sub]
  apply mul_le_mul_of_nonneg_left _ ENNReal.toReal_nonneg
  by_cases e : Function.Injective (pub ks)
  · simp [e, herr ks]
  · simpa only [ite_eq_right e] using fixed_gain P total ks (target (pub ks)) t win
      (err ks) (herr ks) (hwin ks _ e)

/-- Repeated public keys can be handled with a bounded, independent
resampling procedure. The cap t is chosen without knowing the key law.
The expected error contributes the paper's multi-user correctness term. -/
theorem gain_uniform [Nonempty M] (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u : ℕ) [NeZero u] (t : ℕ) (win : PK × SK → ℝ)
    (hwin : ∀ x, 1 - (worstMessage (AdaptivePCO.loss P (PMF.uniformOfFintype R)) x).toReal ≤ win x) :
    keyCollision P u - delta P total u - (u.choose 2 : ℝ) / ((t:ℝ)+1) ≤
      expect (STEventTrace.keys P.keygen u) (fun ks =>
        let p := pub ks
        if Function.Injective p then 0 else gain P.keygen (p (target p)) t win) := by
  rw [risk_mean]
  refine gain_bound P total u t win _ (fun _ => ENNReal.toReal_nonneg) ?_
  intro ks j _
  refine le_trans (sub_le_sub_left ?_ _) (hwin (ks j))
  exact ENNReal.toReal_mono (setupFailure_ne_top P ks) (worstMessage_le_setup P ks j)

end
end Frodo.Security.GHS.Theorem8.Duplicate
