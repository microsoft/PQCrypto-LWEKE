import SecurityProofs.AppendixC.UEmbedLazySearch
import SecurityProofs.AppendixC.USelectSolver

/-! A Figure 6 solver selecting from checked public addresses while sampling
its private row table on demand. The address, plaintext-check answer, and
challenge blacklist agree with the full-table selector. -/
namespace Frodo.Security.USelectLazy
open Games OracleComp OracleSpec UAfterChallengeST UChallengeGame UKeySeparation
open UEmbedPrivate UCCAAverage UChallenge UCandidateSolverLaw
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK M S C R K α Y : Type}

/-- The same plaintext-check reply controls the row address and the
decision to retain the public candidate. -/
def readPublic (a : Address M C S) (xs : List (Address M C S))
    (next : K → List (Address M C S) → OracleComp (Extra M S C R K) Y) :
    OracleComp (Extra M S C R K) Y := do
  let yes ← liftShort (check a)
  let v ← UEmbedPrivate.read (a.2,if yes then none else some a.1)
  next v (if yes then a::xs else xs)

variable [DecidableEq C] [DecidableEq S] [DecidableEq M] [Fintype M] [Nonempty M]
  [Fintype S] [Nonempty S] [SelectableType K]

abbrev record (P : STU.Base PK SK C M R) (j : Fin u) (ks : Keys u PK SK M)
    (A : OracleComp (Source u M S C R K) α) :
    Hist u cap (C × S) → List (Address M C S) →
      OracleComp (Extra M S C R K) (List (Address M C S) × Hist u cap (C × S)) :=
  UEmbedSolver.recordWith P j ks (fun {_} p => liftShort p) UEmbedPrivate.known (fun ct => UEmbedPrivate.read (ct,none))
    readPublic (fun h l => (l,h)) A

theorem eager_record (P : STU.Base PK SK C M R) (j : Fin u) (ks : Keys u PK SK M)
    (T : UEmbedSolver.Rows M C S K) (A : OracleComp (Source u M S C R K) α)
    (h : Hist u cap (C × S)) (xs : List (Address M C S)) :
    eager T (record P j ks A h xs) = USelectSolver.record P j ks T A h xs := by
  apply eager_recordWith P j ks T _ _ (eager_known T) _ _ (fun c => eager_read T (c,none))
  intro a l k k' ih
  simp only [readPublic,USelectSolver.readPublic,eager_bind,eager_lift,eager_read,pure_bind,ih]
  rfl

def body (P : STU.Base PK SK C M R) (j : Fin u) (ks : Keys u PK SK M)
    (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool)
    (pub : Fin 1 → PK) : OracleComp (Extra M S C R K) (Fin 1 × M) := do
  let (xs,h) ← record P j ks (A (UKeyEmbed.publicKeys ks j (pub 0))) (Hist.empty : Hist u cap (C × S)) []
  return (0,((xs.find? (UCandidateSelect.inTargets (h.entries j))).map Prod.fst).getD dummy)

theorem eager_body (P : STU.Base PK SK C M R) (j : Fin u) (ks : Keys u PK SK M)
    (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (pub : Fin 1 → PK)
    (T : UEmbedSolver.Rows M C S K) :
    eager T (body P j ks cap dummy A pub) =
    (do let (xs,h) ← USelectSolver.record P j ks T (A (UKeyEmbed.publicKeys ks j (pub 0)))
          (Hist.empty : Hist u cap (C × S)) []
        return ((0 : Fin 1),((xs.find? (UCandidateSelect.inTargets (h.entries j))).map Prod.fst).getD dummy)) := by
  simp only [body,eager_bind,eager_record]
  rfl

variable [Fintype K] [Nonempty K]

def solverAt (P : STU.Base PK SK C M R) (j : Fin u) (cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (pub : Fin 1 → PK) :
    OracleComp (Short M S C R) (Fin 1 × M) := do
  let ks ← privateDraw (STEventTrace.keys (keyDraw P) u)
  lazy (body P j ks cap dummy A pub) (fun _ => none)

def solver [NeZero u] (P : STU.Base PK SK C M R) (cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (pub : Fin 1 → PK) :
    OracleComp (Short M S C R) (Fin 1 × M) := do
  let j ← privateDraw (Games.uniform (Fin u))
  solverAt P j cap dummy A pub

variable [Fintype PK] [Fintype SK] [Fintype C]

theorem at_target (P : STU.Base PK SK C M R) (G : M × S → R) (x : PK × SK)
    (j : Fin u) (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool)
    (pub : Fin 1 → PK) (h : Hist 1 cap M) :
    (probOutput (see P G x (solverAt P j cap dummy A pub) h) true).toReal =
      (probOutput (see P G x (USelectSolver.solverAt P j cap dummy A pub) h) true).toReal := by
  unfold solverAt USelectSolver.solverAt
  rw [see_draw,see_draw,bind_mass,bind_mass]
  apply congrArg (expect (STEventTrace.keys (keyDraw P) u)); funext ks
  dsimp only
  simpa only [eager_body] using UEmbedLazySearch.table_agree P G x (body P j ks cap dummy A pub) h

theorem fixed_game [NeZero u] (P : STU.Base PK SK C M R) (G : M × S → R)
    (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) :
    (probOutput (fixed G (STSecret.game P true 1 cap (solver P cap dummy A))) true).toReal =
      (probOutput (fixed G (STSecret.game P true 1 cap (USelectSolver.solver P cap dummy A))) true).toReal := by
  simp only [fixed_one_game,bind_mass]
  apply congrArg (expect P.keygen); funext x
  simp only [solver,USelectSolver.solver,see_draw,uniform_mass]
  apply congrArg DeferredSampling.mean; funext j
  exact at_target P G x j cap dummy A _ _

theorem search_eq [NeZero u] [Fintype R] [DecidableEq R] [Nonempty R] [SelectableType R]
    [∀ i, SelectableType ((STU.Oracles M S C R K).range i)]
    (P : STU.Base PK SK C M R) (cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) :
    searchAdvantage (runROM (owPCA (STU.st (K:=K) P) 1 cap (fun pub => STSecret.withG (solver P cap dummy A pub)))) =
      searchAdvantage (runROM (owPCA (STU.st (K:=K) P) 1 cap
        (fun pub => STSecret.withG (USelectSolver.solver P cap dummy A pub)))) :=
  UEmbedLazySearch.search_congr P cap _ _ (fun G => fixed_game P G cap dummy A)

end
end Frodo.Security.USelectLazy
