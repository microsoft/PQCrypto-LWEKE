import SecurityProofs.AppendixC.USelectLazy
import SecurityProofs.AppendixC.USelectBudget
import SecurityProofs.AppendixC.UEmbedLazyBudget

/-! Pathwise external oracle charges for the lazy, checking-based selector. -/
namespace Frodo.Security.USelectLazy
open Games OracleComp USimulation UAfterChallengeST UChallengeGame
open scoped Classical
noncomputable section
variable {PK SK C M S R K : Type} [DecidableEq C] [DecidableEq M] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype K] [Nonempty K] [SelectableType K]

theorem solver_budget {u : ℕ} [NeZero u] (P : STU.Base PK SK C M R) (cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (pub : Fin 1 → PK)
    (g p d n : ℕ) (enough : u≠1 → g+p≤d)
    (ha : ∀ pk, Within (UEmbedSolver.adaptiveWeight g p d) (A pk) n) :
    Within (targetCost g p) (solver P cap dummy A pub) (n+(u-1)*cap*g) := by
  apply UEmbedPrivate.strategy_budget P (fun j ks => body P j ks cap dummy A pub) g p
  intro j ks T
  rw [eager_body]
  exact (Within.bind (USelectSolver.record_empty_budget P j ks T _ g p d n cap enough (ha _))
    (m:=0) (fun _ => by trivial)).mono (by simp)

theorem solver_g_budget {u : ℕ} [NeZero u] (P : STU.Base PK SK C M R)
    (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (pub : Fin 1 → PK)
    (qG qD : ℕ) (hg : ∀ pk, Within UQueryExtraction.gCost (A pk) qG)
    (hd : ∀ pk, Within UQueryExtraction.dCost (A pk) qD) :
    Within STEventTrace.hashCost (solver P cap dummy A pub) (qG+(if u=1 then 0 else qD)+(u-1)*cap) := by
  have eq : targetCost 1 0 = STEventTrace.hashCost := by
    funext i; rcases i with (n|⟨⟩)|(⟨⟩|⟨⟩) <;> rfl
  simpa only [eq,Nat.mul_one] using solver_budget P cap dummy A pub 1 0 _ _
    (fun hu => by simp [hu]) (fun pk => USelectSolver.source_g u qG qD _ (hg pk) (hd pk))

theorem solver_p_budget {u : ℕ} [NeZero u] (P : STU.Base PK SK C M R)
    (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (pub : Fin 1 → PK)
    (qF qD : ℕ) (hf : ∀ pk, Within UQueryExtraction.fCost (A pk) qF)
    (hd : ∀ pk, Within UQueryExtraction.dCost (A pk) qD) :
    Within pcoCost (solver P cap dummy A pub) (UCandidateMachine.knownLimit u qF qD) := by
  have eq : targetCost 0 1 = pcoCost (ι:=Unit) := by
    funext i; rcases i with (n|⟨⟩)|(⟨⟩|⟨⟩) <;> rfl
  simpa only [eq,Nat.mul_zero,Nat.add_zero] using solver_budget P cap dummy A pub 0 1 _ _
    (fun hu => by simp [hu]) (fun pk => USelectSolver.source_p u qF qD _ (hf pk) (hd pk))

end
end Frodo.Security.USelectLazy
