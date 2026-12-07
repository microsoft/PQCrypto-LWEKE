import SecurityProofs.Figure5.UserHybrid
import SecurityProofs.Figure5.UserSetup

/-! Embed the external receiver among the independently generated Figure 4
keys. The setup and the adaptive game use the same joint random oracle. -/
namespace Frodo.Security.Figure5UserHybrid
open Games OracleSpec OracleComp JointROM Figure5UserSetup
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 900000
variable {I PK SK C K : Type} {H : OracleSpec I}
  [DecidableEq C] [Fintype K] [Nonempty K]

def game (P : KEM H PK SK C K) (u cap : ℕ) (branch : Fin u → Bool) (A : Attack u H PK C K) :
    PublicComp H Bool := do
  let ks ← drawKeys P.keygen u
  run P ks branch (A fun i => (ks i).1) (Hist.empty : Hist u cap C)

def reduction (P : KEM H PK SK C K) (cap : ℕ) (j : Fin u) (A : Attack u H PK C K) :
    Attack 1 H PK C K := fun pub => do
  let os ← inject (drawOthers P.keygen j)
  let view := insert j (pub 0) (fun i neq => (os i neq).1)
  emulate P j os (A view) (Hist.empty : Hist u cap C)

def before (n : ℕ) (i : Fin u) := decide (i.val < n)

theorem adjacent (j : Fin u) (b : Bool) : branchAt j b = before (if b then j.val+1 else j.val) := by
  funext i
  by_cases e : i=j
  · subst i; cases b <;> simp [branchAt,before]
  · have ne : i.val ≠ j.val := fun eq => e (Fin.ext eq)
    cases b <;> simp only [branchAt,before,if_neg e,Bool.false_eq_true,if_false,if_true]
    simp only [decide_eq_decide]; omega

private theorem pub_insert (j : Fin u) (v : PK×SK) (os : Others j (PK×SK)) :
    (fun i => (insert j v os i).1) = insert j v.1 (fun i hi => (os i hi).1) := by
  funext i
  by_cases e : i=j
  · subst i; simp
  · simp [insert_other _ _ _ _ e]

/-- Before reordering the setup, the two games already agree as open ROM
programs at every outcome of the target and local key generators. -/
theorem target_first (P : KEM H PK SK C K) (cap : ℕ) (j : Fin u) (A : Attack u H PK C K) (b : Bool) :
    game P 1 cap (fun _ => b) (reduction P cap j A) =
    (P.keygen >>= fun v => drawOthers P.keygen j >>= fun os =>
      let ks := insert j v os
      run P ks (branchAt j b) (A fun i => (ks i).1) (Hist.empty : Hist u cap C)) := by
  simp only [game,drawKeys,bind_assoc,pure_bind]
  congr 1
  funext v
  unfold reduction
  rw [run_inject]
  congr 1
  funext os
  rw [pub_insert]
  exact emulate_run P j os (insert j v os)
    (fun i hi => (insert_other j v os i hi).symm)
    (Fin.cases (motive:=fun _ => PK×SK) v Fin.elim0) (by simp) b _ _ _ rfl

variable [DecidableEq I] [H.DecidableEq] [Fintype I]
  [∀ i, Fintype (H.range i)] [∀ i, Nonempty (H.range i)] [∀ i, SelectableType (H.range i)]

theorem branch_law (P : KEM H PK SK C K) (cap : ℕ) (j : Fin u) (A : Attack u H PK C K) (b y : Bool) :
    probOutput (runROM (game P 1 cap (fun _ => b) (reduction P cap j A))) y =
    probOutput (runROM (game P u cap (before (if b then j.val+1 else j.val)) A)) y := by
  rw [target_first,← adjacent j b]
  apply ROMExt.probOutput_congr
  intro T
  exact fixed_insert P.keygen j T (fun ks =>
    run P ks (branchAt j b) (A fun i => (ks i).1) (Hist.empty : Hist u cap C)) y

private theorem triangle (f : ℕ → ℝ) (u : ℕ) :
    |f 0 - f u| ≤ ∑ j : Fin u, |f j.val - f (j.val+1)| := by
  induction u with
  | zero => simp
  | succ n ih =>
    rw [Fin.sum_univ_castSucc]
    simpa using (abs_sub_le (f 0) (f n) (f (n+1))).trans (add_le_add_left ih _)

/-- The raw distinguishing gap for the original users is at most the sum
of the explicit one-user gaps, without legality assumptions on the hybrid
attackers. Each term retains the full per-receiver challenge cap. -/
theorem raw_bound (P : KEM H PK SK C K) (u cap : ℕ) (A : Attack u H PK C K) :
    |(probOutput (runROM (game P u cap (fun _ => false) A)) true).toReal -
      (probOutput (runROM (game P u cap (fun _ => true) A)) true).toReal| ≤
    ∑ j : Fin u, |(probOutput (runROM (game P 1 cap (fun _ => false) (reduction P cap j A))) true).toReal -
      (probOutput (runROM (game P 1 cap (fun _ => true) (reduction P cap j A))) true).toReal| := by
  let f := fun n => (probOutput (runROM (game P u cap (before n) A)) true).toReal
  have start : (before 0 : Fin u → Bool) = fun _ => false := by funext i; simp [before]
  have finish : (before u : Fin u → Bool) = fun _ => true := by funext i; simp [before,i.isLt]
  simp only [branch_law,Bool.false_eq_true,if_false,if_true]
  simpa only [f,start,finish] using triangle f u

end
end Frodo.Security.Figure5UserHybrid
