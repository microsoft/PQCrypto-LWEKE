import SecurityProofs.Figure5.GameProgram
import SecurityProofs.AppendixC.UScoring

/-! Normalize the challenge bit in Figure 4 without assuming that the
adversary or the key generation succeeds on every path separately. -/
namespace Frodo.Security.Figure5Game
open OracleComp OracleSpec Games SimOracle
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

variable {I : Type} {H : OracleSpec I} [DecidableEq I] [H.DecidableEq]
  [∀ i, SelectableType (H.range i)] {α β : Type}

private theorem private_run (p : ProbComp α) :
    simulateQ (idOracle ++ₛₒ randomOracle : QueryImpl (PublicOracles H) (StateT H.QueryCache ProbComp))
      (liftM p : PublicComp H α) = (liftM p : StateT H.QueryCache ProbComp α) := by
  induction p using OracleComp.inductionOn with
  | pure => simp
  | failure => simp
  | query_bind n t k ih =>
    change simulateQ _ ((liftM (query (spec:=PublicOracles H) (.inl n) t)) >>= fun v => (liftM (k v) : PublicComp H α)) = _
    rw [simulateQ_query_bind]
    change ((liftM (liftM (query (spec:=unifSpec) n t) : ProbComp _) : StateT H.QueryCache ProbComp _) >>=
      fun v => simulateQ _ (liftM (k v) : PublicComp H α)) = _
    simp only [ih,monadLift_bind]

private theorem closed_draw (p : ProbComp α) (k : α → PublicComp H β) :
    runROM ((liftM p : PublicComp H α) >>= k) = (p >>= fun v => runROM (k v)) := by
  simp only [runROM,simulateQ_bind,StateT.run'_eq,StateT.run_bind,Function.comp_apply,private_run,
    StateT.run_monadLift,bind_map_left,map_bind,bind_assoc]
  rfl

private abbrev mass (p : ProbComp Bool) (y : Bool) := (probOutput p y).toReal

private theorem mix (q : Bool → ProbComp Bool) (y : Bool) :
    2*mass (uniform Bool >>= fun b => (q b >>= fun v => pure (v == b))) y =
      mass (q false) (if y then false else true) + mass (q true) (if y then true else false) := by
  have h := UScoring.fair (fun b => q b >>= fun v => pure (v == b)) y
  have f := UScoring.score_bit (q false) false y
  have t := UScoring.score_bit (q true) true y
  exact h.trans (congrArg₂ (· + ·) f t)

private theorem normalize (q : Bool → ProbComp Bool) (g : ProbComp Bool)
    (law : g = (uniform Bool >>= fun b => q b >>= fun v => pure (v == b))) (ok : probFailure g = 0) :
    indAdvantage g ok = |mass (q false) true - mass (q true) true| := by
  have f := mix q false
  have t := mix q true
  rw [← law] at f t
  change 2 * mass g false = mass (q false) true + mass (q true) false at f
  change 2 * mass g true = mass (q false) false + mass (q true) true at t
  have total := UScoring.bool_total g
  change mass g false + mass g true + (probFailure g).toReal = 1 at total
  rw [ok,ENNReal.toReal_zero,add_zero] at total
  have sub (b : Bool) : mass (q b) false + mass (q b) true ≤ 1 := by
    have h := UScoring.bool_total (q b)
    change mass (q b) false + mass (q b) true + (probFailure (q b)).toReal = 1 at h
    linarith [ENNReal.toReal_nonneg (a:=probFailure (q b))]
  have signed : 2*(mass g true-1/2) = mass (q true) true - mass (q false) true := by
    linarith [sub false,sub true]
  rw [Games.indAdvantage_eq]
  change 2*|mass g true-1/2| = _
  calc _ = |2*(mass g true-1/2)| := by rw [abs_mul,abs_of_pos (by norm_num : (0:ℝ)<2)]
       _ = _ := by rw [signed,abs_sub_comm]

variable {PK SK C M R D K SS Salt S : Type}
  [DecidableEq C] [DecidableEq Salt] [Fintype M] [Nonempty M] [Fintype Salt] [Nonempty Salt]
  [Fintype S] [Nonempty S] [Fintype SS] [Nonempty SS]
  [(hashSpec D R K SS).DecidableEq] [∀ i, SelectableType ((hashSpec D R K SS).range i)]

/-- Exact signed-branch scoring identity for Figure 4 applied to Figure 5. -/
theorem normalizedWith (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (decap : Decap PK SK C Salt S D R K SS)
    (u cap : ℕ) (A : Attack u PK D R K SS C Salt)
    (ok : probFailure (runROM (indCCA (withDecap P w decap) u cap A)) = 0) :
    indAdvantage (runROM (indCCA (withDecap P w decap) u cap A)) ok =
      |(probOutput (runROM (restore false (markedWith P w decap u cap A))) true).toReal -
       (probOutput (runROM (restore true (markedWith P w decap u cap A))) true).toReal| := by
  apply normalize (fun b => runROM (restore b (markedWith P w decap u cap A))) _ _ ok
  unfold indCCA
  rw [closed_draw]
  apply congrArg (uniform Bool).bind; funext b
  rw [fixed_branchWith]
  exact runROM_post (restore b (markedWith P w decap u cap A)) (fun v => some (v == b))

/-- Exact signed-branch scoring identity for Figure 4 applied to Figure 5. -/
theorem normalized (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S)
    (u cap : ℕ) (A : Attack u PK D R K SS C Salt)
    (ok : probFailure (runROM (indCCA (saltedFO P w) u cap A)) = 0) :
    indAdvantage (runROM (indCCA (saltedFO P w) u cap A)) ok =
      |(probOutput (runROM (restore false (marked P w u cap A))) true).toReal -
       (probOutput (runROM (restore true (marked P w u cap A))) true).toReal| :=
  normalizedWith P w (sfoDecAt P w) u cap A ok

end
end Frodo.Security.Figure5Game
