import SecurityProofs.AppendixC.UKeySeparationBound
import SecurityProofs.AppendixC.STSecretSemantics
import SecurityProofs.AppendixC.STEventBudget

/-! A Figure 6 participant samples its own receiver key and fallback, and
applies the receiver's decryption rule to a challenge for the target key. -/
namespace Frodo.Security.UKeySeparation
open Games OracleSpec OracleComp USimulation UChallenge STU DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M S R K : Type} [DecidableEq C] [DecidableEq M]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]

private abbrev T (M S C R : Type) := STCoinReplace.Full 1 M S C R
private abbrev Ext (PK SK M : Type) := PK × (SK × PK) × M

private def privateDraw (p : ProbComp X) : OracleComp (T M S C R) X :=
  simulateQ ⟨fun | query n x => OracleComp.lift (query (spec:=T M S C R) (.inl (.inl n)) x)⟩ p

private def candidate (P : Base PK SK C M R) (y : Ext PK SK M) (c : C) := (P.dec y.2.1.1 c).getD y.2.2

/-- One target challenge and one G read. With an absent decryption candidate,
both branches return the sampled fallback. -/
def pairSolver (P : Base PK SK C M R) (_pub : Fin 1 → PK) : OracleComp (T M S C R) (Fin 1 × M) := do
  let y ← privateDraw (keyDraw P)
  let ct ← OracleComp.lift (query (spec:=T M S C R) (.inr (.inl ())) (0:Fin 1))
  let v := candidate P y ct.1
  let r ← OracleComp.lift (query (spec:=T M S C R) (.inl (.inr ())) (v,ct.2))
  return (0, if ct.1 = P.enc y.2.1.2 v r then v else y.2.2)

private theorem privateDraw_budget (w : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) → ℕ)
    (zero : ∀ n, w (.inl (.inl n)) = 0) (d : ProbComp X) :
    Within w (privateDraw (M:=M) (S:=S) (C:=C) (R:=R) d) 0 := by
  induction d using OracleComp.inductionOn with
  | pure | failure => simp only [privateDraw,simulateQ_pure,simulateQ_failure]; trivial
  | query_bind n t k ih =>
    simp only [privateDraw,simulateQ_query_bind]
    exact ⟨(zero n).le, fun v => by rw [zero, Nat.sub_zero]; exact ih v⟩

def pairChallengeCost : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) → ℕ
  | .inr (.inl ()) => 1
  | _ => 0

private theorem cost (P : Base PK SK C M R) (pub : Fin 1 → PK)
    (w : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) → ℕ) (zero : ∀ n, w (.inl (.inl n)) = 0) :
    Within w (pairSolver (S:=S) P pub) (w (.inr (.inl ())) + w (.inl (.inr ()))) := by
  unfold pairSolver
  nth_rewrite 1 [← Nat.zero_add (w (.inr (.inl ())) + w (.inl (.inr ())))]
  apply Within.bind (privateDraw_budget w zero _)
  intro y
  apply Within.bind (Within.one ..)
  intro ct
  exact Within.bind (m:=0) (Within.one ..) fun _ => trivial

theorem pairSolver_budget (P : Base PK SK C M R) (pub : Fin 1 → PK) :
    Within STEventTrace.hashCost (pairSolver (S:=S) P pub) 1 ∧
    Within pcoCost (pairSolver (S:=S) P pub) 0 ∧
    Within pairChallengeCost (pairSolver (S:=S) P pub) 1 :=
  ⟨cost P pub _ (fun _ => rfl),cost P pub _ (fun _ => rfl),cost P pub _ (fun _ => rfl)⟩

private def route : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) → ((ℕ ⊕ (Unit ⊕ Unit)) ⊕ (Unit ⊕ Unit))
  | .inl (.inl n) => .inl (.inl n)
  | .inl (.inr ()) => .inl (.inr (.inl ()))
  | .inr j => .inr j

private theorem routed (w : ((ℕ ⊕ (Unit ⊕ Unit)) ⊕ (Unit ⊕ Unit)) → ℕ)
    (p : OracleComp (T M S C R) X) (n : ℕ) (h : Within (w ∘ route) p n) :
    Within w (STSecret.withG (K:=K) p) n := by
  induction p using OracleComp.inductionOn generalizing n with
  | pure | failure => trivial
  | query_bind j x k ih =>
    rcases j with (v|⟨⟩)|(⟨⟩|⟨⟩) <;> exact ⟨h.1,fun y => ih y _ (h.2 y)⟩

/-- Weighted pathwise accounting directly on the two-oracle Figure 6
participant. In order, the four weights count G, F, challenge and PCO calls. -/
def pairOracleCost (g f challenge pco : ℕ) : ((ℕ ⊕ (Unit ⊕ Unit)) ⊕ (Unit ⊕ Unit)) → ℕ
  | .inl (.inl _) => 0
  | .inl (.inr (.inl ())) => g
  | .inl (.inr (.inr ())) => f
  | .inr (.inl ()) => challenge
  | .inr (.inr ()) => pco

theorem pairSolver_two_budget (P : Base PK SK C M R) (pub : Fin 1 → PK) (g f challenge pco : ℕ) :
    Within (pairOracleCost g f challenge pco) (STSecret.withG (K:=K) (pairSolver (S:=S) P pub)) (challenge+g) :=
  routed _ _ _ (cost P pub (pairOracleCost g f challenge pco ∘ route) (fun _ => rfl))

private theorem same_response (P : Base PK SK C M R) (G : M → S → R) (y : Ext PK SK M) (c : C) (s : S) :
    (if c = P.enc y.2.1.2 (candidate P y c) (G (candidate P y c) s) then candidate P y c else y.2.2) =
      (checked P G y.2.1.2 y.2.1.1 (c,s)).getD y.2.2 := by
  cases h : P.dec y.2.1.1 c with
  | none => simp [candidate,checked,h]
  | some v =>
    simp only [candidate,checked,h,Option.getD_some,Option.bind]
    split <;> simp_all

private theorem play_private (P : Base PK SK C M R) (ks : Fin 1 → PK × SK) (h : Hist 1 1 M)
    (d : ProbComp X) (k : X → OracleComp (T M S C R) (Fin 1 × M)) :
    STSecret.play P true ks (privateDraw d >>= k) h =
      (liftM d >>= fun y => STSecret.play P true ks (k y) h) := by
  induction d using OracleComp.inductionOn with
  | pure x =>
    rw [show privateDraw (M:=M) (S:=S) (C:=C) (R:=R) (pure x) = pure x from simulateQ_pure _ x,
      pure_bind, show (liftM (pure x : ProbComp X) : PublicComp (STCoinReplace.H M S R) X) = pure x from liftComp_pure _ _,
      pure_bind]
  | failure =>
    rw [show privateDraw (M:=M) (S:=S) (C:=C) (R:=R) (failure : ProbComp X) = failure from simulateQ_failure _,
      failure_bind, show (liftM (failure : ProbComp X) : PublicComp (STCoinReplace.H M S R) X) = failure from liftComp_failure _,
      failure_bind]
    rfl
  | query_bind n t f ih =>
    simp only [privateDraw,simulateQ_query_bind,bind_assoc,monadLift_bind]
    change (OracleComp.lift (query (spec:=PublicOracles (STCoinReplace.H M S R)) (.inl n) t) >>= _) =
      (OracleComp.lift (query (spec:=PublicOracles (STCoinReplace.H M S R)) (.inl n) t) >>= _)
    congr 1; funext z; exact ih z

def pairOutcome (P : Base PK SK C M R) (g : M × S → R) (pk : PK) (y : Ext PK SK M)
    (m : M) (s : S) := decide ((checked P (fun v t => g (v,t)) y.2.1.2 y.2.1.1
      (P.enc pk m (g (m,s)),s)).getD y.2.2 = m)

private theorem single_play (P : Base PK SK C M R) (g : M × S → R) (ks : Fin 1 → PK × SK) :
    fixed g (STSecret.play P true ks (pairSolver P fun i => (ks i).1) (Hist.empty : Hist 1 1 M)) =
    (do let y ← keyDraw P; let m ← Games.uniform M; let s ← Games.uniform S
        return pairOutcome P g (ks 0).1 y m s) := by
  simp only [pairSolver,play_private,fixed,simulateQ_bind,UChallengeGame.unif_forward,Function.comp_def]
  apply congrArg (keyDraw P).bind; funext y
  change simulateQ (idOracle ++ₛₒ fixedHandler g : QueryImpl _ ProbComp) (do
    let m ← (liftM (Games.uniform M) : PublicComp (STCoinReplace.H M S R) M)
    let s ← (liftM (Games.uniform S) : PublicComp (STCoinReplace.H M S R) S)
    let r ← UChallenge.read (m,s)
    let c := P.enc (ks 0).1 m r
    let v := candidate P y c
    let r' ← UChallenge.read (v,s)
    pure (decide ((if c = P.enc y.2.1.2 v r' then v else y.2.2) ∈ [m]))) = _
  simp only [simulateQ_bind,UChallengeGame.unif_forward,Function.comp_def,UChallenge.read,simulateQ_query,pure_bind,simulateQ_pure]
  apply congrArg (Games.uniform M).bind; funext m
  apply congrArg (Games.uniform S).bind; funext s
  let c := P.enc (ks 0).1 m (g (m,s))
  let v := candidate P y c
  change (pure (decide ((if c = P.enc y.2.1.2 v (g (v,s)) then candidate P y c else y.2.2) ∈ [m])) : ProbComp Bool) = _
  rw [same_response P (fun v t => g (v,t))]
  simp [pairOutcome,c]

theorem pairSolver_fixed (P : Base PK SK C M R) (g : M × S → R) :
    fixed g (STSecret.game P true 1 1 (pairSolver P)) =
    (do let x ← P.keygen; let y ← keyDraw P; let m ← Games.uniform M; let s ← Games.uniform S
        return pairOutcome P g x.1 y m s) := by
  simp only [STSecret.game,drawKeys,fixed,simulateQ_bind,UChallengeGame.unif_forward,
    simulateQ_pure,Function.comp_def,bind_assoc,pure_bind]
  apply congrArg P.keygen.bind; funext x
  exact single_play P g _

end
end Frodo.Security.UKeySeparation
