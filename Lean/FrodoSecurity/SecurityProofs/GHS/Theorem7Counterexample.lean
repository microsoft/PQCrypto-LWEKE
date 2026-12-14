import SecurityProofs.AppendixC.Lemma2Law
import SecurityProofs.AppendixC.STEventIND
import SecurityProofs.AppendixC.UChallengeGame
import SecurityProofs.GHS.PointGame

/-! Published GHS Theorem 7, Appendix A. If q counts only the adversary's
direct queries to G, one plaintext check already violates the stated bound.
The example uses one public key and any nonempty finite salt space. We
score the message in Figure 12. With a single challenge the solver can
append the public salt if the target is a message and salt pair.
The argument makes no claim about a budget charging plaintext checks to q. -/
namespace Frodo.Security.GHS.Theorem7Counterexample
open Games OracleComp OracleSpec DeferredSampling UChallenge
open scoped Classical
noncomputable section

variable (S : Type)

abbrev Address := (Unit × Bool) × S
abbrev Hash := Address S →ₒ Bool
abbrev Interface := Theorem7.Source 1 Unit Bool S Bool Bool

/-- Figure 6 specialized to the independent-ciphertext base example. The base
decoder returns the ciphertext bit, so reencryption queries G at (pk,c,salt). -/
abbrev salted [Fintype S] [Nonempty S] : PKE (Hash S) Unit (Unit × Unit) (Bool × S) Bool :=
  Theorem7.st Lemma2Model.base

/-- Output the ciphertext bit when it passes the check, its complement otherwise. -/
def solver (_ : Fin 1 → Unit) : OracleComp (Interface S) (Fin 1 × Bool) := do
  let ct ← liftM (query (spec:=Interface S) (.inr (.inl ())) (0 : Fin 1))
  let yes : Bool ← liftM (query (spec:=Interface S) (.inr (.inr ())) ((0 : Fin 1), ct.1, ct))
  return (0, if yes then ct.1 else !ct.1)

/-- Removing the unique public-key prefix bijects *entire* oracle tables,
including entries read by both encryption and the plaintext check. -/
def untag : (Address S → Bool) ≃ (Bool × S → Bool) where
  toFun G x := G (((), x.1), x.2)
  invFun g a := g (a.1.2, a.2)
  left_inv _ := rfl
  right_inv _ := rfl

variable [Fintype S] [Nonempty S]

private def trial : PublicComp (Hash S) Bool := do
  let m ← liftM (Games.uniform Bool)
  let s ← liftM (Games.uniform S)
  let c ← read (((), m), s)
  let d ← read (((), c), s)
  return (if c = d then c else !c) == m

private theorem game_eq_trial : Games.owPCA (salted S) 1 1 (solver S) = trial S := by
  have room : ((Hist.empty : Hist 1 1 Bool).entries 0).length < 1 := by decide
  simp only [Games.owPCA, owPCATrace, drawKeys, solver, salted, Theorem7.st, STU.Base.enc,
    Lemma2Model.base, pure_bind, play,
    simulateQ_query_bind, StateT.run_bind, Function.comp_apply, simulateQ_pure,
    StateT.run_pure, bind_assoc]
  change ((challenge (H:=Hash S) (0:Fin 1) _ (Hist.empty : Hist 1 1 Bool)) >>= _) = _
  simp only [challenge, Games.PKE.enc, dite_eq_left room, bind_assoc, pure_bind]
  unfold trial
  congr 1
  funext m
  congr 1
  funext s
  congr 1
  funext c
  change (((salted S).dec ((),()) (c,s) >>= fun dec =>
    pure (decide (dec = some c), (Hist.empty : Hist 1 1 Bool).record 0 m room)) >>= _) = _
  simp only [salted, Theorem7.st, Games.PKE.dec, Lemma2Model.base, STU.Base.dec, STU.Base.enc, bind_assoc, pure_bind]
  congr 1
  funext d
  cases m <;> cases c <;> cases d <;> rfl

open STEventIND in
theorem total : probFailure (runROM (Games.owPCA (salted S) 1 1 (solver S))) = 0 := by
  rw [game_eq_trial, STChallenge.rom_eq (H:=Hash S) (trial S)]
  have h : Total (M := Unit × Bool) (S := S) (R := Bool) (trial S) :=
    total_bind _ _ (total_coin _ (by simp [Games.uniform])) fun _ =>
    total_bind _ _ (total_coin _ (by simp [Games.uniform])) fun _ =>
    total_bind _ _ (total_read _) fun _ =>
    total_bind _ _ (total_read _) fun _ => total_pure _
  simp only [probFailure_bind_eq_tsum,probFailure_pure,mul_zero,tsum_zero,add_zero]
  exact h ∅

private theorem fixed_trial (G : Address S → Bool) :
    fixed G (trial S) = (do
      let m ← Games.uniform Bool
      let s ← Games.uniform S
      return Lemma2Model.wins (fun b => untag S G (b,s)) m) := by
  unfold trial fixed
  rw [simulateQ_bind, UChallengeGame.unif_forward]
  congr 1
  funext m
  rw [Function.comp_apply, simulateQ_bind, UChallengeGame.unif_forward]
  congr 1
  funext s
  change fixed G (read (((), m), s) >>= _) = _
  rw [MixedROM.fixed_read, MixedROM.fixed_read]
  simp only [fixed, simulateQ_pure, Lemma2Model.wins, untag, Equiv.coe_fn_mk]
  have h (x y : Bool) : (if x = y then x else !x) = (if y == x then x else !x) := by
    cases x <;> cases y <;> rfl
  rw [h]
  rfl

private theorem avg [Fintype X] [Nonempty X] (f : X → ProbComp Bool) :
    (probOutput (Games.uniform X >>= f) true).toReal =
      mean (fun x => (probOutput (f x) true).toReal) := by
  let := STChallenge.finiteSampler X
  exact uniform_then f true

/-- Exact score in the lazy tagged random-oracle game. -/
theorem success : searchAdvantage (runROM (Games.owPCA (salted S) 1 1 (solver S))) = 3/4 := by
  rw [game_eq_trial, searchAdvantage]
  refine (MixedROM.runROM_as_mean (D:=Address S) (K:=Bool) (trial S) true).trans ?_
  simp_rw [fixed_trial, avg]
  let score := fun g : Bool × S → Bool => mean (fun s : S =>
    mean (fun m : Bool => if Lemma2Model.wins (fun b => g (b,s)) m then (1:ℝ) else 0))
  calc
    _ = mean (fun G => score (untag S G)) := by
      apply congrArg mean
      funext G
      rw [mean_comm]
      simp [score, probOutput_pure, apply_ite ENNReal.toReal]
    _ = mean score := by unfold mean; rw [(untag S).sum_comp, Fintype.card_congr (untag S)]
    _ = 3/4 := Lemma2Model.uniform_search

/-- All hypotheses with q=0 direct G calls, one PCO call, one challenge, and
t=1. The base scheme has zero IND advantage for every complete tester. -/
theorem external_budget_fails :
    (∀ u, CorrectnessBudget.multiUserFailure (PMF.pure ((),()))
      (CorrectnessBudget.failAt
        (fun k m => (PMF.uniformOfFintype Bool).map (Lemma2Model.base.enc k.1 m))
        (fun k c => Lemma2Model.base.dec k.2 c)) u ≤ 1/2) ∧
    (∀ (tape : Fin 1 → S) (s : S),
      (Finset.univ.filter (fun i => tape i = s)).card ≤ 1) ∧
    (∀ pk, USimulation.Within STEventTrace.hashCost (solver S pk) 0 ∧
      USimulation.Within USimulation.pcoCost (solver S pk) 1 ∧
      USimulation.Within (fun i => if i = .inr (.inl ()) then 1 else 0) (solver S pk) 1) ∧
    probFailure (runROM (Games.owPCA (salted S) 1 1 (solver S))) = 0 ∧
    (∀ (B : (Fin 1 → Unit) → OracleComp (PublicOracles (Hash S) ++ₒ cpaSpec 1 Bool Bool) Bool)
       (ok : probFailure (runROM (Games.indCPA (Lemma2Model.asPKE (Hash S)) 1 1 B)) = 0),
      Theorem7.paperBound 0 1 1 (Fintype.card Bool) (1/2)
        (advantage (runROM (Games.indCPA (Lemma2Model.asPKE (Hash S)) 1 1 B)) ok) <
      searchAdvantage (runROM (Games.owPCA (salted S) 1 1 (solver S)))) := by
  refine ⟨Lemma2Model.delta_correct, ?_, ?_, total S, ?_⟩
  · intro tape s
    simpa using Finset.card_filter_le (Finset.univ : Finset (Fin 1)) (fun i => tape i = s)
  · intro pk
    exact ⟨⟨by decide, fun _ => ⟨by decide, fun _ => trivial⟩⟩,
      ⟨by decide, fun _ => ⟨by decide, fun _ => trivial⟩⟩,
      ⟨by decide, fun _ => ⟨by decide, fun _ => trivial⟩⟩⟩
  · intro B ok
    have zero := Lemma2Model.ind_zero (H:=Hash S) 1 1 B ok
    rw [← twice_advantage] at zero
    rw [success, (mul_eq_zero.mp zero).resolve_left (by norm_num)]
    norm_num [Theorem7.paperBound]

end
end Frodo.Security.GHS.Theorem7Counterexample
