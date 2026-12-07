import SecurityProofs.Figure5.SlotHybrid
import SecurityProofs.Figure5.UserHybrid

/-! Switch the challenge key in a single numbered slot. The endpoints are
the genuine Figure 4 branches even when the attacker stops early or aborts. -/
namespace Frodo.Security.Figure5SlotHybrid
open Games OracleComp OracleSpec
open scoped Classical ENNReal
noncomputable section
set_option maxHeartbeats 1000000
set_option linter.unusedSectionVars false
variable {I PK SK C K X : Type} {H : OracleSpec I} [DecidableEq C] [Fintype K] [Nonempty K]

def reduction (P : KEM H PK SK C K) (cap slot : ℕ) (A : Att H PK C K) : Att H PK C K :=
  fun pub => embed P pub slot (A pub) (Hist.empty : Hist 1 cap C)

def branch (P : KEM H PK SK C K) (cap : ℕ) (b : Bool) (A : Att H PK C K) : PublicComp H Bool := do
  let ks ← drawKeys P.keygen 1
  eval P ks b (A fun i => (ks i).1) (Hist.empty : Hist 1 cap C)

def hybrid (P : KEM H PK SK C K) (cap n : ℕ) (A : Att H PK C K) : PublicComp H Bool := do
  let ks ← drawKeys P.keygen 1
  script P ks (fun k => decide (k<n)) (A fun i => (ks i).1) (Hist.empty : Hist 1 cap C)

private theorem mode_adj (n : ℕ) (b : Bool) :
    mode n b = fun k => decide (k < (if b then n+1 else n)) := by
  funext k
  by_cases e : k=n
  · subst k; cases b <;> simp [mode]
  · cases b <;> simp [mode,e]
    omega

theorem branch_law (P : KEM H PK SK C K) (cap slot : ℕ) (b : Bool) (A : Att H PK C K) :
    branch P 1 b (reduction P cap slot A) = hybrid P cap (if b then slot+1 else slot) A := by
  unfold branch hybrid reduction
  apply congrArg (drawKeys P.keygen 1).bind
  funext ks
  rw [embed_law,mode_adj]
  simp [Tracks,Hist.empty]

private theorem script_congr (P : KEM H PK SK C K) (ks : Fin 1 → PK×SK) (l r : ℕ → Bool)
    (ok : ∀ k < cap, l k = r k) (A : OracleComp (Src H C K) X) (h : Hist 1 cap C) :
    script P ks l A h = script P ks r A h := by
  induction A using OracleComp.inductionOn generalizing h with
  | pure | failure => rfl
  | query_bind i x k ih =>
    rcases i with j | (uj | uj)
    · exact congrArg _ (funext fun y => ih y h)
    · cases uj
      change (if room : _ then _ else _) = (if room : _ then _ else _)
      by_cases room : (h.entries x).length < cap
      · rw [dif_pos room,dif_pos room,ok _ room]
        exact congrArg _ (funext fun y => ih y _)
      · simp only [room,dif_neg,not_false_eq_true]
    · cases uj; obtain ⟨j,c⟩ := x
      exact congrArg (fun cont => allowedDecaps P (fun i => (ks i).2) h j c >>= cont) (funext fun y => ih y h)

theorem endpoints (P : KEM H PK SK C K) (cap : ℕ) (A : Att H PK C K) (b : Bool) :
    hybrid P cap (if b then cap else 0) A = branch P cap b A := by
  unfold hybrid branch
  apply congrArg (drawKeys P.keygen 1).bind
  funext ks
  rw [actual]
  apply script_congr
  intro k hk
  cases b <;> simp [hk]

variable [DecidableEq I] [H.DecidableEq] [∀ i, SelectableType (H.range i)]

def gap (P : KEM H PK SK C K) (cap : ℕ) (A : Att H PK C K) : ℝ :=
  (runROM (branch P cap false A)).advantage₂' (runROM (branch P cap true A))

theorem raw_bound (P : KEM H PK SK C K) (cap : ℕ) (A : Att H PK C K) :
    gap P cap A ≤ ∑ j : Fin cap, gap P 1 (reduction P cap j.val A) := by
  let f := fun n => (probOutput (runROM (hybrid P cap n A)) true).toReal
  have tri (n : ℕ) : |f 0-f n| ≤ ∑ j : Fin n, |f j.val-f (j.val+1)| := by
    induction n with
    | zero => simp
    | succ n ih =>
      rw [Fin.sum_univ_castSucc]
      simpa using (abs_sub_le (f 0) (f n) (f (n+1))).trans (add_le_add_left ih _)
  unfold gap ProbComp.advantage₂'
  simp only [branch_law,Bool.false_eq_true,if_false,if_true]
  rw [← endpoints P cap A false,← endpoints P cap A true]
  exact tri cap

end
end Frodo.Security.Figure5SlotHybrid
