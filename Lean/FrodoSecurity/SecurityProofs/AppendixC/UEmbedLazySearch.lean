import SecurityProofs.AppendixC.UEmbedLazySolver
import SecurityProofs.AppendixC.UEmbedLazyLaw

/-! Replacing the embedded solver's full row table by a private cache preserves
its winning probability in the actual Figure 6 experiment. -/
namespace Frodo.Security.UEmbedLazySearch
open Games OracleSpec OracleComp UCCAAverage DeferredSampling UChallenge UAfterChallengeST
open UChallengeGame UKeySeparation UCandidateSolverLaw
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 750000
variable {u cap q : ℕ} {PK SK M S C R K : Type} [NeZero q]
  [DecidableEq M] [DecidableEq C] [DecidableEq S] [Fintype M] [Fintype S] [Fintype C]
  [Fintype K] [Fintype PK] [Fintype SK] [Nonempty K] [Nonempty M] [Nonempty S]
  [SelectableType K]

/-- The empty cache gives the same score as drawing the complete private
table immediately before interpreting any live participant, from any history. -/
theorem table_agree (P : STU.Base PK SK C M R) (G : M × S → R) (x : PK × SK)
    (p : OracleComp (UEmbedPrivate.Extra M S C R K) (Fin 1 × M)) (h : Hist 1 cap M) :
    (probOutput (see P G x (UEmbedPrivate.lazy p (fun _ => none)) h) true).toReal =
      (probOutput (see P G x (privateDraw (Games.uniform (UEmbedSolver.Rows M C S K)) >>=
        fun T => UEmbedPrivate.eager T p) h) true).toReal := by
  rw [see_draw,uniform_mass]
  exact UEmbedLazyLaw.fixed_lazy P G x p h

theorem at_target (P : STU.Base PK SK C M R) (G : M × S → R) (x : PK × SK)
    (j : Fin u) (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool)
    (pub : Fin 1 → PK) (h : Hist 1 cap M) :
    (probOutput (see P G x (UEmbedPrivate.solverAt (q:=q) P j cap dummy A pub) h) true).toReal =
    (probOutput (see P G x (UEmbedSolver.solverAt (q:=q) P j cap dummy A pub) h) true).toReal := by
  unfold UEmbedPrivate.solverAt UEmbedSolver.solverAt
  rw [see_draw,see_draw,bind_mass,bind_mass]
  apply congrArg (expect (STEventTrace.keys (keyDraw P) u)); funext ks
  rw [see_draw,uniform_mass]
  simpa only [UEmbedPrivate.eager_body] using
    UEmbedLazyLaw.fixed_lazy P G x (UEmbedPrivate.body (q:=q) P j ks cap dummy A pub) h

/-- The choice of target user, generation of private user records, the final
guess, and the external key generation all retain their actual laws. -/
theorem fixed_game [NeZero u] (P : STU.Base PK SK C M R) (G : M × S → R)
    (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) :
    (probOutput (fixed G (STSecret.game P true 1 cap (UEmbedPrivate.solver (q:=q) P cap dummy A))) true).toReal =
    (probOutput (fixed G (STSecret.game P true 1 cap (UEmbedSolver.solver (q:=q) P cap dummy A))) true).toReal := by
  simp only [fixed_one_game,bind_mass]
  apply congrArg (expect P.keygen); funext x
  simp only [UEmbedPrivate.solver,UEmbedSolver.solver,see_draw,uniform_mass]
  apply congrArg mean; funext j
  exact at_target P G x j cap dummy A _ _

/-- Any two embedded programs with equal mass for every fixed G table
have equal winning probability in the Figure 6 game with the shared ROM. -/
theorem search_congr [Fintype R] [DecidableEq R] [Nonempty R] [SelectableType R]
    [∀ i, SelectableType ((STU.Oracles M S C R K).range i)]
    (P : STU.Base PK SK C M R) (cap : ℕ)
    (a b : (Fin 1 → PK) → OracleComp (Short M S C R) (Fin 1 × M))
    (law : ∀ G : M × S → R, (probOutput (fixed G (STSecret.game P true 1 cap a)) true).toReal =
      (probOutput (fixed G (STSecret.game P true 1 cap b)) true).toReal) :
    searchAdvantage (runROM (owPCA (STU.st (K:=K) P) 1 cap (fun pub => STSecret.withG (a pub)))) =
    searchAdvantage (runROM (owPCA (STU.st (K:=K) P) 1 cap (fun pub => STSecret.withG (b pub)))) := by
  rw [STSecret.game_secret,STSecret.game_secret]
  unfold searchAdvantage
  exact (MixedROM.runROM_as_mean (STSecret.game P true 1 cap a) true).trans
    ((congrArg mean (funext law)).trans (MixedROM.runROM_as_mean (STSecret.game P true 1 cap b) true).symm)

/-- Exact equality of actual Figure 6 OW-PCA success scores with lazy public
G, using the memory of previously read private rows in the left game. -/
theorem search_eq [NeZero u] [Fintype R] [DecidableEq R] [Nonempty R]
    [SelectableType R] [∀ i, SelectableType ((STU.Oracles M S C R K).range i)]
    (P : STU.Base PK SK C M R) (cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) :
    searchAdvantage (runROM (owPCA (STU.st (K:=K) P) 1 cap
      (fun pub => STSecret.withG (UEmbedPrivate.solver (q:=q) P cap dummy A pub)))) =
    searchAdvantage (runROM (owPCA (STU.st (K:=K) P) 1 cap
      (fun pub => STSecret.withG (UEmbedSolver.solver (q:=q) P cap dummy A pub)))) := by
  exact search_congr P cap _ _ (fun G => fixed_game P G cap dummy A)

end
end Frodo.Security.UEmbedLazySearch
