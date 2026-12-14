import SecurityProofs.AppendixC.Lemma4PaperBound

/-! Joint plaintext-check and hash-query bounds for the same Lemma 4 witness. -/
namespace Frodo.Security.Lemma4
open OracleSpec OracleComp Games USimulation STCoinReplace UChallengeGame
open Lemma4Reduction Lemma4MultiUser UKeySeparation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

variable {PK SK C M S R K : Type}

open private inRow inRow_score onOutcome chooseSolver choose_score from
  SecurityProofs.AppendixC.Lemma4PaperBound

private theorem inRow_budget (j : Fin u) (a : OracleComp (Full 1 M S C R) (Fin 1 × M))
    {cost : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) → ℕ}
    (n left : ℕ) (h : Within cost a n) : Within cost (inRow j a left) n := by
  induction a using OracleComp.inductionOn generalizing n left with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨hq,hk⟩ := h
    rcases i with i | (⟨⟩ | ⟨⟩)
    · exact ⟨hq,fun y => ih y _ left (hk y)⟩
    · by_cases zero : left=0
      · subst left; trivial
      · change Within cost (if left=0 then failure else _ >>= _) n
        rw [ite_eq_right zero]
        exact ⟨hq,fun y => ih y _ _ (hk y)⟩
    · rcases x with ⟨_,m,ct⟩
      exact ⟨hq,fun y => ih y _ left (hk y)⟩

variable [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R] [Fintype K]
  [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty M] [Nonempty S] [Nonempty R] [Nonempty K] [SelectableType R] [SelectableType K]
  [∀ j, SelectableType ((STU.Oracles M S C R K).range j)]

/-- The private draw selects a single component solver. Each component
uses only the designated user's challenge and plaintext-check interfaces. -/
private def combined (j : Fin u) (cap : ℕ) (a b : Lemma2.Attacker 1 PK M S C R) :
    Lemma2.Attacker u PK M S C R :=
  chooseSolver (cap*(u-1))
    (fun pk => inRow j (a (fun _ => pk j)) cap)
    (fun pk => inRow j (b (fun _ => pk j)) 1)

private theorem combined_budget (j : Fin u) (cap : ℕ) (a b : Lemma2.Attacker 1 PK M S C R)
    (cost : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) → ℕ) (free : ∀ n, cost (.inl (.inl n)) = 0)
    (q : ℕ) (ha : ∀ pub, Within cost (a pub) q) (hb : ∀ pub, Within cost (b pub) q)
    (pk : Fin u → PK) : Within cost (combined j cap a b pk) q := by
  unfold combined chooseSolver
  refine ⟨by rw [free]; exact Nat.zero_le _, fun i => ?_⟩
  rw [free, Nat.sub_zero]
  change Within cost (onOutcome _ (fun pk => inRow j (a (fun _ => pk j)) cap)
    (fun pk => inRow j (b (fun _ => pk j)) 1) i pk) q
  unfold onOutcome
  split
  · exact inRow_budget j _ q cap (ha _)
  · exact inRow_budget j _ q 1 (hb _)

private theorem combined_bound {u : ℕ} [NeZero u] (P : STU.Base PK SK C M R)
    (total : probFailure P.keygen = 0) (cap qF qD : ℕ) (hc : 0 < cap)
    (dummy : M) (A : Attack u PK M S C R K)
    (hf : ∀ pub, Within UQueryExtraction.fCost (A pub) qF)
    (hd : ∀ pub, Within UQueryExtraction.dCost (A pub) qD)
    (ok : probFailure (runROM (indCCA (STU.u (STU.st P)) u cap A)) = 0) :
    let p := UCandidateMachine.knownLimit u qF qD
    let N := u * cap
    let B := combined (0 : Fin u) cap (USelectLazy.solver P cap dummy A) (pairSolver (S:=S) P)
    (∀ pub, Within pcoCost (B pub) p) ∧
    indAdvantage (runROM (indCCA (STU.u (STU.st P)) u cap A)) ok ≤
        ((u + cap*u*(u-1) : ℕ) : ℝ) *
          searchAdvantage (runROM (owPCA (STU.st (K:=K) P) u cap (fun pk => STSecret.withG (B pk)))) +
        ((u*p : ℕ) : ℝ) / Fintype.card M + (N : ℝ) * (STSecret.oneKeyFailure P total).toReal +
        guessingTerm u cap qD (Fintype.card M) (Fintype.card S) := by
  dsimp only
  let j : Fin u := 0
  let sel := USelectLazy.solver P cap dummy A
  let pair := pairSolver (S:=S) P
  let liftB (m : ℕ) (B : Lemma2.Attacker 1 PK M S C R) : Lemma2.Attacker u PK M S C R :=
    fun pk => inRow j (B (fun _ => pk j)) m
  let score (B : Lemma2.Attacker u PK M S C R) :=
    searchAdvantage (runROM (owPCA (STU.st (K:=K) P) u cap (fun pk => STSecret.withG (B pk))))
  have selScore : score (liftB cap sel) = ow (K:=K) P cap sel := inRow_score P total j _ _ le_rfl sel
  have pairScore : score (liftB 1 pair) = ow (K:=K) P 1 pair := inRow_score P total j _ _ hc pair
  let n := cap*(u-1)
  let B := combined j cap sel pair
  constructor
  · exact combined_budget j cap sel pair pcoCost (fun _ => rfl) _
      (fun pub => USelectLazy.solver_p_budget P cap dummy A pub qF qD hf hd)
      (fun pub => (pairSolver_budget (S:=S) P pub).2.1.mono (Nat.zero_le _))
  · have weighted := choose_score (K:=K) P cap n (liftB cap sel) (liftB 1 pair)
    change ((n : ℝ)+1) * score B = score (liftB cap sel) + (n : ℝ) * score (liftB 1 pair) at weighted
    rw [selScore,pairScore] at weighted
    apply (multiuser_to_owPCA P total cap qF qD dummy A hf hd ok).trans_eq
    apply congrArg (· + _); apply congrArg (· + _); apply congrArg (· + _)
    change (u : ℝ)*ow (K:=K) P cap sel + ((cap*u*(u-1) : ℕ) : ℝ)*ow (K:=K) P 1 pair =
      ((u+cap*u*(u-1) : ℕ) : ℝ)*score B
    dsimp [n] at weighted
    push_cast at weighted ⊢
    linear_combination -(u : ℝ)*weighted

/-- The same randomized witness satisfies both query bounds on every
branch. The cross-user solver needs one G query and no plaintext checks. -/
theorem exists_multiuser_owPCA_budgets {u : ℕ} [NeZero u] (P : STU.Base PK SK C M R)
    (total : probFailure P.keygen = 0) (cap qF qD qG : ℕ) (hc : 0 < cap)
    (dummy : M) (A : Attack u PK M S C R K)
    (hf : ∀ pub, Within UQueryExtraction.fCost (A pub) qF)
    (hd : ∀ pub, Within UQueryExtraction.dCost (A pub) qD)
    (hg : ∀ pub, Within UQueryExtraction.gCost (A pub) qG)
    (ok : probFailure (runROM (indCCA (STU.u (STU.st P)) u cap A)) = 0) :
    let p := UCandidateMachine.knownLimit u qF qD
    let g := qG + (if u = 1 then 0 else qD) + (u-1)*cap
    let N := u * cap
    ∃ B : Lemma2.Attacker u PK M S C R,
      (∀ pub, Within pcoCost (B pub) p) ∧
      (∀ pub, Within STEventTrace.hashCost (B pub) (max g 1)) ∧
      indAdvantage (runROM (indCCA (STU.u (STU.st P)) u cap A)) ok ≤
        ((u + cap*u*(u-1) : ℕ) : ℝ) *
          searchAdvantage (runROM (owPCA (STU.st (K:=K) P) u cap (fun pk => STSecret.withG (B pk)))) +
        ((u*p : ℕ) : ℝ) / Fintype.card M + (N : ℝ) * (STSecret.oneKeyFailure P total).toReal +
        guessingTerm u cap qD (Fintype.card M) (Fintype.card S) := by
  obtain ⟨hp,score⟩ := combined_bound P total cap qF qD hc dummy A hf hd ok
  refine ⟨_, hp, ?_, score⟩
  exact combined_budget (0 : Fin u) cap (USelectLazy.solver P cap dummy A) (pairSolver (S:=S) P)
    STEventTrace.hashCost (fun _ => rfl) _
    (fun pub => (USelectLazy.solver_g_budget P cap dummy A pub qG qD hg hd).mono (le_max_left _ _))
    (fun pub => (pairSolver_budget (S:=S) P pub).1.mono (le_max_right _ _))

end
end Frodo.Security.Lemma4
