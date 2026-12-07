import SecurityProofs.AppendixC.STBaseIND
import SecurityProofs.AppendixC.UCCAAverage

/-! Recovering a uniformly sampled PKE message gives an ordinary one-user,
one-challenge Figure 3 participant. It submits a fixed dummy and its random
target message, uses the given recovery program on the challenge ciphertext,
and compares the guess with that target. -/
namespace Frodo.Security.Figure5RevealIND
open Games OracleComp OracleSpec STChallenge
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 750000
variable {PK SK C M R X : Type} [Fintype M] [Nonempty M] [DecidableEq M] [SelectableType R]

abbrev Attack (PK C M : Type) := PK → C → ProbComp M

/-- The baseline recovery experiment with the ordinary base encryption coins. -/
def recover (P : ExplicitPKE PK SK C M R) (A : Attack PK C M) : ProbComp Bool := do
  let k ← P.keygen
  let m ← Games.uniform M
  let r ← $ᵗ R
  let guess ← A k.1 (P.encrypt k.1 m r)
  return decide (guess = m)

def repair (dummy : X) (p : ProbComp X) : ProbComp X :=
  p.construct' pure (fun n t _ k => OracleComp.lift (query (spec:=unifSpec) n t) >>= k) (pure dummy)

theorem repair_total (dummy : X) (p : ProbComp X) : probFailure (repair dummy p) = 0 := by
  induction p using OracleComp.inductionOn with
  | pure | failure => exact probFailure_pure _
  | query_bind n t k ih =>
    change probFailure (OracleComp.lift (query (spec:=unifSpec) n t) >>= fun v => repair dummy (k v)) = 0
    simp [probFailure_bind_eq_tsum,ih]
    exact probFailure_query n t

theorem repair_larger (dummy : X) (p : ProbComp X) (v : X) :
    probOutput p v ≤ probOutput (repair dummy p) v := by
  induction p using OracleComp.inductionOn with
  | pure => exact le_rfl
  | failure => simp
  | query_bind n t k ih =>
    change probOutput (liftM (query (spec:=unifSpec) n t) >>= k) v ≤
      probOutput (liftM (query (spec:=unifSpec) n t) >>= fun w => repair dummy (k w)) v
    simp only [probOutput_bind_eq_tsum]
    exact ENNReal.tsum_le_tsum (fun w => mul_le_mul_left' (ih w) _)

abbrev Env (M C : Type) := PublicOracles STBaseIND.Trivial ++ₒ cpaSpec 1 M C

def privateDraw (d : ProbComp X) : OracleComp (Env M C) X :=
  simulateQ ⟨fun | query n t => OracleComp.lift (query (spec:=Env M C) (.inl (.inl n)) t)⟩ d

def adversary (dummy : M) (A : Attack PK C M) (pub : Fin 1 → PK) : OracleComp (Env M C) Bool := do
  let m ← privateDraw (Games.uniform M)
  let c ← OracleComp.lift (query (spec:=Env M C) (.inr ()) ((0 : Fin 1),dummy,m))
  let guess ← privateDraw (repair dummy (A (pub 0) c))
  return decide (guess = m)

private def branch (P : ExplicitPKE PK SK C M R) (dummy : M) (A : Attack PK C M) (b : Bool) : ProbComp Bool := do
  let k ← P.keygen
  let m ← Games.uniform M
  let r ← $ᵗ R
  let guess ← repair dummy (A k.1 (P.encrypt k.1 (if b then m else dummy) r))
  return decide (guess = m)

theorem play_draw (P : Games.PKE STBaseIND.Trivial PK SK C M) (pub : Fin 1 → PK) (b : Bool)
    (d : ProbComp X) (k : X → OracleComp (Env M C) Bool) (h : Hist 1 1 Unit) :
    play (cpaHandler P pub b) (privateDraw d >>= k) h =
      ((liftM d : PublicComp STBaseIND.Trivial X) >>= fun x => play (cpaHandler P pub b) (k x) h) := by
  induction d using OracleComp.inductionOn with
  | pure x =>
    rw [show privateDraw (M:=M) (C:=C) (pure x) = pure x from simulateQ_pure _ x,
      pure_bind, show (liftM (pure x : ProbComp X) : PublicComp STBaseIND.Trivial X) = pure x from liftComp_pure _ _,
      pure_bind]
  | failure =>
    rw [show privateDraw (M:=M) (C:=C) (failure : ProbComp X) = failure from simulateQ_failure _,
      failure_bind, show (liftM (failure : ProbComp X) : PublicComp STBaseIND.Trivial X) = failure from liftComp_failure _,
      failure_bind]
    simp [play, StateT.run_failure', StateT.run_failure]
  | query_bind n t f ih =>
    simp only [privateDraw, simulateQ_query_bind, bind_assoc, Function.comp_def, STChallenge.play_public, monadLift_bind]
    exact congrArg (fun g => OracleComp.lift (query (spec:=PublicOracles STBaseIND.Trivial) (.inl n) t) >>= g) (funext ih)

def first : Hist 1 1 Unit := (Hist.empty : Hist 1 1 Unit).record 0 () (by decide)

private theorem play_adversary (P : ExplicitPKE PK SK C M R) (pub : Fin 1 → PK) (b : Bool)
    (dummy : M) (A : Attack PK C M) :
    play (cpaHandler (STBaseIND.plain (STU.ofFrodo P)) pub b) (adversary dummy A pub) (Hist.empty : Hist 1 1 Unit) =
      (do let m ← (liftM (Games.uniform M) : PublicComp STBaseIND.Trivial M)
          let r ← liftM ($ᵗ R)
          let v ← liftM (repair dummy (A (pub 0) (P.encrypt (pub 0) (if b then m else dummy) r)))
          return (decide (v = m),first)) := by
  unfold adversary
  rw [play_draw]
  congr 1; funext m
  rw [STChallenge.play_challenge _ _ _ _ _ _ _ (by decide)]
  simp only [STBaseIND.plain,STU.ofFrodo,PKE.enc,STU.Base.enc,bind_assoc,pure_bind,play_draw]
  rfl

theorem closed (P : ExplicitPKE PK SK C M R) (dummy : M) (A : Attack PK C M) :
    runROM (Games.indCPA (STBaseIND.plain (STU.ofFrodo P)) 1 1 (adversary dummy A)) =
      STChallenge.bitGame (branch P dummy A) := by
  have kg : (STBaseIND.plain (STU.ofFrodo P)).keygen = liftM P.keygen := rfl
  rw [STChallenge.rom_eq]
  simp only [Games.indCPA,drawKeys,bind_assoc,pure_bind,kg,play_adversary,STChallenge.bitGame,branch,
    STChallenge.close_bind,STChallenge.close_coin,STChallenge.close_pure]
  rfl

private theorem branch_ok (P : ExplicitPKE PK SK C M R) (total : probFailure P.keygen = 0)
    (dummy : M) (A : Attack PK C M) (b : Bool) : probFailure (branch P dummy A b) = 0 := by
  simp [branch,probFailure_bind_eq_tsum,repair_total,Games.uniform,total]

theorem complete (P : ExplicitPKE PK SK C M R) (total : probFailure P.keygen = 0)
    (dummy : M) (A : Attack PK C M) :
    probFailure (runROM (Games.indCPA (STBaseIND.plain (STU.ofFrodo P)) 1 1 (adversary dummy A))) = 0 := by
  rw [closed]
  simp [STChallenge.bitGame,probFailure_bind_eq_tsum,branch_ok P total,Games.uniform]

theorem lift_le (d : ProbComp X) (f g : X → ProbComp Bool)
    (h : ∀ x, probOutput (f x) true ≤ probOutput (g x) true) :
    probOutput (d >>= f) true ≤ probOutput (d >>= g) true := by
  simp only [probOutput_bind_eq_tsum]
  exact ENNReal.tsum_le_tsum fun x => mul_le_mul_left' (h x) _

private theorem repaired (P : ExplicitPKE PK SK C M R) (dummy : M) (A : Attack PK C M) :
    searchAdvantage (recover P A) ≤ searchAdvantage (branch P dummy A true) := by
  apply ENNReal.toReal_mono probOutput_ne_top
  apply lift_le; intro k
  apply lift_le; intro m
  apply lift_le; intro r
  simp only [probOutput_bind_eq_tsum]
  exact ENNReal.tsum_le_tsum (fun v => mul_le_mul_right' (repair_larger dummy _ v) _)

private theorem guessing (P : ExplicitPKE PK SK C M R) (dummy : M) (A : Attack PK C M) :
    searchAdvantage (branch P dummy A false) ≤ 1 / (Fintype.card M : ℝ) := by
  apply STChance.bounded_continuation _ _ _ (by positivity)
  intro k
  let p := ($ᵗ R) >>= fun r => repair dummy (A k.1 (P.encrypt k.1 dummy r))
  change (probOutput (Games.uniform M >>= fun m => ($ᵗ R) >>= fun r =>
    repair dummy (A k.1 (P.encrypt k.1 dummy r)) >>= fun v => pure (decide (v = m))) true).toReal ≤ _
  have swap := STChance.output_comm (Games.uniform M) p (fun m v => pure (decide (v = m))) true
  simp only [p,bind_assoc] at swap
  rw [swap]
  apply STChance.bounded_continuation _ _ _ (by positivity)
  intro r
  apply STChance.bounded_continuation _ _ _ (by positivity)
  intro v
  rw [UCCAAverage.uniform_mass]
  classical
  simp [DeferredSampling.mean,probOutput_pure,apply_ite ENNReal.toReal]

/-- A uniform-message recovery attack yields a legal one-user, one-challenge
ordinary IND-CPA adversary and a single random-message guessing term. -/
theorem to_indCPA (P : ExplicitPKE PK SK C M R) (total : probFailure P.keygen = 0)
    (dummy : M) (A : Attack PK C M) :
    searchAdvantage (recover P A) ≤
      indAdvantage (runROM (Games.indCPA (STBaseIND.plain (STU.ofFrodo P)) 1 1 (adversary dummy A)))
        (complete P total dummy A) + 1 / (Fintype.card M : ℝ) := by
  let tr := branch P dummy A
  have ok : probFailure (bitGame tr) = 0 := (closed P dummy A) ▸ complete P total dummy A
  have h := STChallenge.bit_game_bound tr ok
  simp only [Games.indAdvantage_eq] at h ⊢
  rw [closed]
  exact (repaired P dummy A).trans (h.trans (add_le_add_right (guessing P dummy A) _))

end
end Frodo.Security.Figure5RevealIND
