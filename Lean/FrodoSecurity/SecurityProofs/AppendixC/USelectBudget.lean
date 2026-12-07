import SecurityProofs.AppendixC.USelectSolver
import SecurityProofs.AppendixC.UEmbedBudget

/-! Selector oracle costs. A single-user simulation answers every permitted
decapsulation from the target row, so its decapsulation count imposes no G
or plaintext-check overhead. -/
namespace Frodo.Security.USelectSolver
open OracleComp Games OracleSpec UChallengeGame UKeySeparation UAfterChallengeST USimulation
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M S K R α : Type} [DecidableEq M] [DecidableEq C] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType K]

theorem source_g (u g d : ℕ) (A : OracleComp (Source u M S C R K) α)
    (hg : Within UQueryExtraction.gCost A g) (hd : Within UQueryExtraction.dCost A d) :
    Within (UEmbedSolver.adaptiveWeight 1 0 (if u=1 then 0 else 1)) A
      (g+if u=1 then 0 else d) := by
  by_cases hu : u=1
  · have eq : UEmbedSolver.adaptiveWeight 1 0 0 = UQueryExtraction.gCost := by
      funext i; rcases i with (n|(⟨⟩|⟨⟩))|(⟨⟩|⟨⟩) <;> rfl
    simpa only [hu,if_true,Nat.add_zero,eq] using hg
  · have eq : UEmbedSolver.adaptiveWeight 1 0 1 = fun i => UQueryExtraction.gCost i + UQueryExtraction.dCost i := by
      funext i; rcases i with (n|(⟨⟩|⟨⟩))|(⟨⟩|⟨⟩) <;> rfl
    simpa only [hu,if_false,eq] using UEmbedSolver.within_add _ _ A g d hg hd

theorem source_p (u f d : ℕ) (A : OracleComp (Source u M S C R K) α)
    (hf : Within UQueryExtraction.fCost A f) (hd : Within UQueryExtraction.dCost A d) :
    Within (UEmbedSolver.adaptiveWeight 0 1 (if u=1 then 0 else 1)) A
      (UCandidateMachine.knownLimit u f d) := by
  by_cases hu : u=1
  · have eq : UEmbedSolver.adaptiveWeight 0 1 0 = UQueryExtraction.fCost := by
      funext i; rcases i with (n|(⟨⟩|⟨⟩))|(⟨⟩|⟨⟩) <;> rfl
    simpa only [UCandidateMachine.knownLimit,hu,if_true,Nat.add_zero,eq] using hf
  · have eq : UEmbedSolver.adaptiveWeight 0 1 1 = fun i => UQueryExtraction.fCost i + UQueryExtraction.dCost i := by
      funext i; rcases i with (n|(⟨⟩|⟨⟩))|(⟨⟩|⟨⟩) <;> rfl
    simpa only [UCandidateMachine.knownLimit,hu,if_false,eq] using UEmbedSolver.within_add _ _ A f d hf hd

theorem record_empty_budget (P : STU.Base PK SK C M R) (j : Fin u) (ks : Keys u PK SK M)
    (T : UEmbedSolver.Rows M C S K) (A : OracleComp (Source u M S C R K) α)
    (g p d n cap : ℕ) (enough : u≠1 → g+p≤d) (ha : Within (UEmbedSolver.adaptiveWeight g p d) A n) :
    Within (targetCost g p) (record P j ks T A (Hist.empty : Hist u cap (C × S)) [])
      (n+(u-1)*cap*g) := by
  apply UEmbedSolver.record_with_empty_budget P j ks T A g p d n cap enough (readPublic T) _ _ [] ha
  intro a l k b hk
  exact ⟨Nat.le_add_right _ _, fun yes => (hk _ _).mono (by change b ≤ p+b-p; omega)⟩

variable [Fintype C] [Fintype K] [Nonempty K]

theorem solver_budget {u : ℕ} [NeZero u] (P : STU.Base PK SK C M R)
    (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (pub : Fin 1 → PK)
    (g p d n : ℕ) (enough : u≠1 → g+p≤d) (ha : ∀ pk, Within (UEmbedSolver.adaptiveWeight g p d) (A pk) n) :
    Within (targetCost g p) (solver P cap dummy A pub) (n+(u-1)*cap*g) := by
  let b := n+(u-1)*cap*g
  apply (Within.bind (freeDraw (M:=M) (S:=S) (C:=C) (R:=R) (Games.uniform (Fin u)) g p)
    (m:=b) (fun j => ?_)).mono (by simp [b])
  apply (Within.bind (freeDraw (M:=M) (S:=S) (C:=C) (R:=R) (STEventTrace.keys (keyDraw P) u) g p)
    (m:=b) (fun ks => ?_)).mono (by simp)
  apply (Within.bind (freeDraw (M:=M) (S:=S) (C:=C) (R:=R) (Games.uniform (UEmbedSolver.Rows M C S K)) g p)
    (m:=b) (fun T => ?_)).mono (by simp)
  exact (Within.bind (record_empty_budget P j ks T _ g p d n cap enough (ha _))
    (m:=0) (fun _ => by trivial)).mono (by simp [b])

theorem solver_g_budget {u : ℕ} [NeZero u] (P : STU.Base PK SK C M R)
    (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (pub : Fin 1 → PK)
    (qG qD : ℕ) (hg : ∀ pk, Within UQueryExtraction.gCost (A pk) qG)
    (hd : ∀ pk, Within UQueryExtraction.dCost (A pk) qD) :
    Within STEventTrace.hashCost (solver P cap dummy A pub) (qG+(if u=1 then 0 else qD)+(u-1)*cap) := by
  have eq : targetCost 1 0 = STEventTrace.hashCost := by
    funext i; rcases i with (n|⟨⟩)|(⟨⟩|⟨⟩) <;> rfl
  simpa only [eq,Nat.mul_one] using solver_budget P cap dummy A pub 1 0 _ _
    (fun hu => by simp [hu]) (fun pk => source_g u qG qD _ (hg pk) (hd pk))

theorem solver_p_budget {u : ℕ} [NeZero u] (P : STU.Base PK SK C M R)
    (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (pub : Fin 1 → PK)
    (qF qD : ℕ) (hf : ∀ pk, Within UQueryExtraction.fCost (A pk) qF)
    (hd : ∀ pk, Within UQueryExtraction.dCost (A pk) qD) :
    Within pcoCost (solver P cap dummy A pub) (UCandidateMachine.knownLimit u qF qD) := by
  have eq : targetCost 0 1 = pcoCost (ι:=Unit) := by
    funext i; rcases i with (n|⟨⟩)|(⟨⟩|⟨⟩) <;> rfl
  simpa only [eq,Nat.mul_zero,Nat.add_zero] using solver_budget P cap dummy A pub 0 1 _ _
    (fun hu => by simp [hu]) (fun pk => source_p u qF qD _ (hf pk) (hd pk))

end
end Frodo.Security.USelectSolver
