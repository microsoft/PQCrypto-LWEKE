import SecurityProofs.AppendixC.UEmbedLazySolver

/-! Transferring the G and plaintext-check budgets of the uniform-slot
solver to its on-demand private-row implementation. -/
namespace Frodo.Security.UEmbedPrivate
open Games OracleComp USimulation UAfterChallengeST UKeySeparation UChallengeGame
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M S K R : Type} [DecidableEq M] [DecidableEq C] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype K] [Nonempty K]

theorem strategy_budget {u : ℕ} [NeZero u] (P : STU.Base PK SK C M R)
    (strategy : Fin u → Keys u PK SK M → OracleComp (Extra M S C R K) Y) (g p b : ℕ)
    (he : ∀ j ks T, Within (targetCost g p) (eager T (strategy j ks)) b) :
    Within (targetCost g p) (do
      let j ← privateDraw (Games.uniform (Fin u))
      let ks ← privateDraw (STEventTrace.keys (keyDraw P) u)
      lazy (strategy j ks) (fun _ => none)) b := by
  apply (Within.bind (freeDraw (M:=M) (S:=S) (C:=C) (R:=R) (Games.uniform (Fin u)) g p)
    (m:=b) (fun j => ?_)).mono (by simp)
  exact (Within.bind (freeDraw (M:=M) (S:=S) (C:=C) (R:=R) (STEventTrace.keys (keyDraw P) u) g p)
    (fun ks => lazy_budget _ g p b (he j ks))).mono (by simp)

variable [Fintype C] [SelectableType K]

theorem solver_budget {u q : ℕ} [NeZero u] [NeZero q] (P : STU.Base PK SK C M R)
    (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (pub : Fin 1 → PK)
    (g p n : ℕ) (ha : ∀ pk, Within (UEmbedSolver.weight g p) (A pk) n) :
    Within (targetCost g p) (solver (q:=q) P cap dummy A pub) (n+(u-1)*cap*g) := by
  apply strategy_budget P (fun j ks => body (q:=q) P j ks cap dummy A pub) g p
  intro j ks T
  rw [eager_body]
  apply (Within.bind (UEmbedSolver.record_empty_budget P j ks T _ g p n cap (ha _))
    (m:=0) (fun xs => ?_)).mono (by simp)
  exact Within.bind (freeDraw (M:=M) (S:=S) (C:=C) (R:=R) (Games.uniform (Fin q)) g p)
    (m:=0) (fun _ => by trivial)

theorem solver_g_budget {u q : ℕ} [NeZero u] [NeZero q] (P : STU.Base PK SK C M R)
    (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (pub : Fin 1 → PK)
    (qG qD : ℕ) (hg : ∀ pk, Within UQueryExtraction.gCost (A pk) qG)
    (hd : ∀ pk, Within UQueryExtraction.dCost (A pk) qD) :
    Within STEventTrace.hashCost (solver (q:=q) P cap dummy A pub) (qG+qD+(u-1)*cap) := by
  have w : UEmbedSolver.weight 1 0 = fun i => UQueryExtraction.gCost i + UQueryExtraction.dCost i := by
    funext i; rcases i with (n|(⟨⟩|⟨⟩))|(⟨⟩|⟨⟩) <;> rfl
  have eq : targetCost 1 0 = STEventTrace.hashCost := by
    funext i; rcases i with (n|⟨⟩)|(⟨⟩|⟨⟩) <;> rfl
  simpa only [eq,Nat.mul_one] using solver_budget (q:=q) P cap dummy A pub 1 0 (qG+qD)
    (fun pk => w ▸ UEmbedSolver.within_add _ _ _ _ _ (hg pk) (hd pk))

theorem solver_p_budget {u q : ℕ} [NeZero u] [NeZero q] (P : STU.Base PK SK C M R)
    (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (pub : Fin 1 → PK)
    (qD : ℕ) (hf : ∀ pk, Within UQueryExtraction.fCost (A pk) q)
    (hd : ∀ pk, Within UQueryExtraction.dCost (A pk) qD) :
    Within pcoCost (solver (q:=q) P cap dummy A pub) (q+qD) := by
  have w : UEmbedSolver.weight 0 1 = fun i => UQueryExtraction.fCost i + UQueryExtraction.dCost i := by
    funext i; rcases i with (n|(⟨⟩|⟨⟩))|(⟨⟩|⟨⟩) <;> rfl
  have eq : targetCost 0 1 = pcoCost (ι:=Unit) := by
    funext i; rcases i with (n|⟨⟩)|(⟨⟩|⟨⟩) <;> rfl
  simpa only [eq,Nat.mul_zero,Nat.add_zero] using solver_budget (q:=q) P cap dummy A pub 0 1 (q+qD)
    (fun pk => w ▸ UEmbedSolver.within_add _ _ _ _ _ (hf pk) (hd pk))

end
end Frodo.Security.UEmbedPrivate
