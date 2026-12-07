import SecurityProofs.AppendixC.UCandidateSolverLaw
import SecurityProofs.AppendixC.UCandidateSelect
import SecurityProofs.AppendixC.UCandidateAverage

/-! A one-user Figure 6 solver checks each public final-hash query as it
answers it. It retains the accepted addresses, then selects the first whose
ciphertext is in the target user's visible challenge history. -/
namespace Frodo.Security.USelectSolver
open OracleComp OracleSpec Games UChallengeGame UAfterChallengeST UKeySeparation UCandidateSolverLaw
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK M S C R K α : Type} [DecidableEq C] [DecidableEq M] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType K]

/-- A single plaintext-check reply supplies both the row index for the hash
and the acceptance bit retained by the extractor. -/
def readPublic (T : UEmbedSolver.Rows M C S K) (a : Address M C S) (xs : List (Address M C S))
    (next : K → List (Address M C S) → OracleComp (Short M S C R) Y) : OracleComp (Short M S C R) Y := do
  let yes : Bool ← OracleComp.lift (query (spec:=Short M S C R) (.inr (.inr ())) ((0 : Fin 1),a))
  next (T (a.2,if yes then none else some a.1)) (if yes then a::xs else xs)

def record (P : STU.Base PK SK C M R) (target : Fin u) (ks : Keys u PK SK M)
    (T : UEmbedSolver.Rows M C S K) (A : OracleComp (Source u M S C R K) α) :
    Hist u cap (C × S) → List (Address M C S) →
      OracleComp (Short M S C R) (List (Address M C S) × Hist u cap (C × S)) :=
  UEmbedSolver.recordWith P target ks (fun {_} p => p) (UEmbedSolver.known T) (fun ct => pure (T (ct,none)))
    (readPublic T) (fun h xs => (xs,h)) A

variable [Fintype C] [Fintype K] [Nonempty K]

def solverAt (P : STU.Base PK SK C M R) (target : Fin u) (cap : ℕ)
    (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (pub : Fin 1 → PK) :
    OracleComp (Short M S C R) (Fin 1 × M) := do
  let ks ← privateDraw (STEventTrace.keys (keyDraw P) u)
  let T ← privateDraw (Games.uniform (UEmbedSolver.Rows M C S K))
  let (xs,h) ← record P target ks T (A (UKeyEmbed.publicKeys ks target (pub 0))) (Hist.empty : Hist u cap (C × S)) []
  return (0,((xs.find? (UCandidateSelect.inTargets (h.entries target))).map Prod.fst).getD dummy)

def solver {u : ℕ} [NeZero u] (P : STU.Base PK SK C M R) (cap : ℕ)
    (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (pub : Fin 1 → PK) :
    OracleComp (Short M S C R) (Fin 1 × M) := do
  let target ← privateDraw (Games.uniform (Fin u))
  solverAt P target cap dummy A pub

def endGame (P : STU.Base PK SK C M R) (G : M × S → R)
    (x : PK × SK) (j : Fin u) (ks : Keys u PK SK M) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (cap : ℕ)
    (T : UEmbedSolver.Rows M C S K) : ProbComp Bool :=
  let d := STU.checked P (fun m s => G (m,s)) x.1 x.2
  UCandidateRows.rows d T
    (UCandidateMachine.run P G j (UKeyEmbed.replace ks j x dummy) (A (UKeyEmbed.publicKeys ks j x.1))
      (Hist.empty : Hist u cap (Address M C S)) []) >>= fun z => pure (decide (UCandidateSelect.recovered dummy d j z))

/-- Exact program equality, including aborting source adversaries and
plaintext-check replies on public guesses before the matching challenge. -/
theorem fixed_target_program (P : STU.Base PK SK C M R) (G : M × S → R)
    (j : Fin u) (cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) :
    UChallenge.fixed G (STSecret.game P true 1 cap (solverAt P j cap dummy A)) =
      (do let x ← P.keygen
          let ks ← STEventTrace.keys (keyDraw P) u
          let T ← Games.uniform (UEmbedSolver.Rows M C S K)
          endGame P G x j ks dummy A cap T) := by
  rw [fixed_one_game]
  apply congrArg P.keygen.bind; funext x
  simp only [solverAt,see_draw]
  apply congrArg (STEventTrace.keys (keyDraw P) u).bind; funext ks
  apply congrArg (Games.uniform (UEmbedSolver.Rows M C S K)).bind; funext T
  let d := STU.checked P (fun m s => G (m,s)) x.1 x.2
  let finish := fun z : List (Address M C S) × Hist u cap (C × S) =>
    (pure ((0:Fin 1),((z.1.find? (UCandidateSelect.inTargets (z.2.entries j))).map Prod.fst).getD dummy) :
      OracleComp (Short M S C R) _)
  have read (a : Address M C S) (l : List (Address M C S)) (next : K → List (Address M C S) →
        OracleComp (Short M S C R) (List (Address M C S) × Hist u cap (C × S))) (hist : Hist 1 cap M) :
      see P G x (readPublic T a (l.filter (UCandidateSelect.accepts d)) next >>= finish) hist =
      see P G x (next (T (a.2,if d a.2 = some a.1 then none else some a.1))
        ((a::l).filter (UCandidateSelect.accepts d)) >>= finish) hist := by
    rw [readPublic,bind_assoc,see_pco]
    by_cases yes : d a.2 = some a.1
    · have h : UCandidateSelect.accepts d a = true := by simp [UCandidateSelect.accepts,yes]
      simp only [show STU.checked P (fun m s => G (m,s)) x.1 x.2 = d from rfl,yes,decide_true,if_true,List.filter_cons,h]
    · have h : UCandidateSelect.accepts d a = false := by simp [UCandidateSelect.accepts,yes]
      simp only [show STU.checked P (fun m s => G (m,s)) x.1 x.2 = d from rfl,yes,decide_false,Bool.false_eq_true,if_false,List.filter_cons,h]
  have eq := recordWith_rows P G x j ks (UKeyEmbed.replace ks j x dummy)
    (by simp) (fun i ne => (UKeyEmbed.replace_other ks j i x dummy ne).symm) T
    (readPublic T) (fun l => l.filter (UCandidateSelect.accepts d)) (fun h l => (l,h)) finish read
    (A (UKeyEmbed.publicKeys ks j x.1)) (Hist.empty : Hist u cap (Address M C S)) []
  apply eq.trans
  unfold endGame
  congr 1
  funext z
  change (pure (decide (UCandidateSelect.pick dummy d j z ∈ (z.2.entries j).map Prod.fst)) : ProbComp Bool) =
    pure (decide (UCandidateSelect.recovered dummy d j z))
  by_cases h : UCandidateSelect.recovered dummy d j z <;> simp_all [UCandidateSelect.recovered]

theorem fixed_target [Fintype PK] [Fintype SK]
    (P : STU.Base PK SK C M R) (G : M × S → R) (j : Fin u) (cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) :
    (probOutput (UChallenge.fixed G (STSecret.game P true 1 cap (solverAt P j cap dummy A))) true).toReal =
      UCCAAverage.expect P.keygen (fun x => UCCAAverage.expect (STEventTrace.keys (keyDraw P) u) (fun ks =>
        DeferredSampling.mean (fun T => (probOutput (endGame P G x j ks dummy A cap T) true).toReal))) := by
  rw [fixed_target_program,UCCAAverage.bind_mass]
  apply congrArg (UCCAAverage.expect P.keygen); funext x
  rw [UCCAAverage.bind_mass]
  apply congrArg (UCCAAverage.expect (STEventTrace.keys (keyDraw P) u)); funext ks
  exact UCCAAverage.uniform_mass _ _

def atUser (P : STU.Base PK SK C M R) (g : M × S → R) (j : Fin u)
    (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) :=
  (probOutput (UChallenge.fixed g (STSecret.game P true 1 cap (solverAt P j cap dummy A))) true).toReal

variable [Fintype PK] [Fintype SK] [Fintype R] [Nonempty R] [DecidableEq R]
  [SelectableType R] [∀ j, SelectableType ((STU.Oracles M S C R K).range j)]

theorem mean_targets {u : ℕ} [NeZero u] (P : STU.Base PK SK C M R) (cap : ℕ)
    (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) :
    DeferredSampling.mean (fun g => ∑ j, atUser P g j cap dummy A) =
      (u:ℝ) * searchAdvantage (runROM (owPCA (STU.st (K:=K) P) 1 cap
        (fun pub => STSecret.withG (solver P cap dummy A pub)))) :=
  UCandidateAverage.sum_choices (K:=K) P cap (fun j => solverAt P j cap dummy A)

end
end Frodo.Security.USelectSolver
