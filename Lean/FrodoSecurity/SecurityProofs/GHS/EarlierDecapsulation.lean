import SecurityProofs.GHS.Theorem8Game
import SecurityProofs.AppendixC.UQueryExtraction
import SecurityProofs.GHS.PointGame
import SecurityProofs.AppendixC.UJointGame
import SecurityProofs.AppendixC.UCCAAverage

/-! A test of the last game hop of published Theorem 8. One earlier
decapsulation can correlate with the challenge key even when there is
no public hash query. The plaintext is public in this example, so its
OW success is one. The example isolates the game hop. -/
namespace Frodo.Security.GHS.Theorem8.Earlier
open Games OracleComp OracleSpec DeferredSampling UChallengeGame UCCAAverage
open scoped Classical
noncomputable section
set_option maxHeartbeats 800000

variable {M S : Type} [DecidableEq M] [DecidableEq S]

def identityPKE (M : Type) : STU.Base Unit Unit M M Bool where
  keygen := pure ((),())
  encrypt _ m _ := m
  decrypt _ m := some m

/-- Guess the independent-key branch exactly on a matching ciphertext
whose key disagrees with the previous decapsulation. -/
def observer (x : M × S) : Attack 1 Unit M S M Bool Bool := fun _ => do
  let old ← liftM (query (spec:=Source 1 Unit M S M Bool Bool)
    (.inr (.inr ())) ((0:Fin 1),x))
  let result ← liftM (query (spec:=Source 1 Unit M S M Bool Bool)
    (.inr (.inl ())) (0:Fin 1))
  return decide (result.1 = x ∧ old ≠ some result.2)

variable [Fintype M] [Fintype S] [Nonempty M] [Nonempty S]

abbrev H (M S : Type) := STU.Oracles (Unit × M) S M Bool Bool

local instance selectable (i : Unit ⊕ Unit) : SelectableType ((H M S).range i) := by
  rcases i with ⟨⟩ | ⟨⟩ <;> exact inferInstanceAs (SelectableType Bool)

def game (x : M × S) : PublicComp (H M S) Bool :=
  indCCA (kem (identityPKE M)) 1 1 (observer x)

private def outcome (x y : M × S) (old fresh b : Bool) : Bool :=
  if b then decide (y = x ∧ old ≠ fresh) else true

private theorem fixed (x : M × S) (g : Unit × M → S → Bool) (f : Unit × M → M × S → Bool) :
    STU.evaluate g f (game x) = (do
      let b ← uniform Bool
      let _ ← uniform M
      let m ← uniform M
      let s ← uniform S
      let fresh ← uniform Bool
      return outcome x (m,s) (f ((),x.1) x) fresh b) := by
  have room : ((Hist.empty : Hist 1 1 (M × S)).entries 0).length < 1 := by simp [Hist.empty]
  simp only [game,indCCA,indCCAFixed,drawKeys,observer,play,
    simulateQ_query_bind, StateT.run_bind, Function.comp_apply, simulateQ_pure,
    StateT.run_pure,bind_assoc,pure_bind,STU.eval_bind,STU.eval_pure]
  have gen : STU.evaluate g f (kem (identityPKE M)).keygen =
      (do let z ← uniform M; return ((),((),()),z)) := by
    simp only [kem,identityPKE,STU.eval_bind,STU.eval_coin,STU.eval_pure,pure_bind]
  simp only [gen,bind_assoc,pure_bind]
  congr 1
  · exact unif_forward (STU.handler g f) (uniform Bool)
  funext b
  congr 1
  funext z
  change ((STU.evaluate g f (do
    let r ← allowedDecaps (kem (identityPKE M)) (fun _ : Fin 1 => (((),()),z))
      (Hist.empty : Hist 1 1 (M × S)) 0 x
    return (r,(Hist.empty : Hist 1 1 (M × S)))) >>= _) = _)
  have empty : x ∉ (Hist.empty : Hist 1 1 (M × S)).entries 0 := by simp [Hist.empty]
  simp only [allowedDecaps,ite_eq_right empty,map_eq_bind_pure_comp,STU.eval_bind,STU.eval_pure,
    decaps_eval,bind_assoc,Function.comp_apply,pure_bind]
  change (STU.evaluate g f (Games.challenge (0:Fin 1) _
    (Hist.empty : Hist 1 1 (M × S))) >>= _) = _
  simp only [Games.challenge,dite_eq_left room,STU.eval_bind,STU.eval_pure,encaps_eval,bind_assoc,pure_bind]
  congr 1
  funext m
  congr 1
  funext s
  congr 1
  · exact unif_forward (STU.handler g f) (uniform Bool)
  funext fresh
  cases b <;> by_cases eq : (m,s) = x
  all_goals try subst x
  all_goals simp [outcome,STU.checked,identityPKE,STU.Base.enc,STU.Base.dec, *]
  exact ⟨fun e => Option.some.inj e, congrArg some⟩

omit [Fintype M] [Fintype S] [Nonempty M] [Nonempty S] in
private theorem fresh_score (x y : M × S) (old b r : Bool) :
    mean (fun fresh : Bool => (probOutput (pure (outcome x y old fresh b) : ProbComp Bool) r).toReal) =
      (if y = x then (if b then (if r then 1/2 else -1/2) else 0) else 0) +
      (if b == r then 0 else 1) := by
  by_cases eq : y = x <;> cases b <;> cases r <;> cases old <;>
    norm_num [mean, Fintype.sum_bool, outcome, eq,probOutput_pure]

private theorem mass (x : M × S) (g : Unit × M → S → Bool)
    (f : Unit × M → M × S → Bool) (r : Bool) :
    (probOutput (STU.evaluate g f (game x)) r).toReal =
      1/2 + (if r then 1 else -1) / (4 * Fintype.card M * Fintype.card S : ℝ) := by
  rw [fixed]
  simp only [uniform_mass,mean_const,fresh_score]
  have avg (b : Bool) :
      mean (fun m : M => mean (fun s : S =>
        (if (m,s) = x then (if b then (if r then (1:ℝ)/2 else -1/2) else 0) else 0) +
          (if b == r then 0 else 1))) =
      (if b then (if r then (1:ℝ)/2 else -1/2) else 0) /
        ((Fintype.card M:ℝ)*Fintype.card S) + (if b == r then 0 else 1) := by
    rw [← mean_prod (fun y : M × S =>
      (if y = x then (if b then (if r then (1:ℝ)/2 else -1/2) else 0) else 0) +
        (if b == r then 0 else 1)), mean_add_const]
    simp [mean]
  simp_rw [avg]
  cases r <;> norm_num [mean,Fintype.sum_bool,div_eq_mul_inv] <;> ring

private theorem score (x : M × S) (r : Bool) :
    (probOutput (runROM (game x)) r).toReal =
      1/2 + (if r then 1 else -1) / (4 * Fintype.card M * Fintype.card S : ℝ) := by
  refine (UJointGame.averageG (M:=Unit × M) (Salt:=S) (C:=M) (R:=Bool) (K:=Bool) (game x) r).trans ?_
  simp_rw [MixedROM.runROM_as_mean, fixed_fixG, mass, mean_const]

theorem total (x : M × S) : probFailure (runROM (game x)) = 0 := by
  have h := congrArg ENNReal.toReal (probFailure_add_tsum_probOutput (runROM (game x)))
  rw [tsum_fintype,Fintype.sum_bool,ENNReal.toReal_add probFailure_ne_top
    (ENNReal.add_ne_top.mpr ⟨probOutput_ne_top,probOutput_ne_top⟩),
    ENNReal.toReal_add probOutput_ne_top probOutput_ne_top,ENNReal.toReal_one,
    score,score] at h
  apply (ENNReal.toReal_eq_toReal_iff' probFailure_ne_top ENNReal.zero_ne_top).mp
  simp only [ite_true, Bool.false_eq_true, ite_false, neg_div] at h
  rw [ENNReal.toReal_zero]
  linarith

/-- The one-challenge game has positive bias despite perfect correctness
and zero direct G or H calls. The same formula holds at every salt size. -/
theorem bias (x : M × S) :
    (∀ m r, (identityPKE M).dec () ((identityPKE M).enc () m r) = some m) ∧
    (∀ p, USimulation.Within (UQueryExtraction.gCost + UQueryExtraction.fCost) (observer x p) 0 ∧
      USimulation.Within UQueryExtraction.dCost (observer x p) 1) ∧
    advantage (runROM (game x)) (total x) = 1 / (4 * Fintype.card M * Fintype.card S : ℝ) := by
  refine ⟨fun _ _ => rfl, fun _ => ⟨?_, ?_⟩, ?_⟩
  · exact ⟨by decide, fun _ => ⟨by decide, fun _ => trivial⟩⟩
  · exact ⟨by decide, fun _ => ⟨by decide, fun _ => trivial⟩⟩
  · rw [advantage, score, add_sub_cancel_left, abs_of_nonneg]
    · rfl
    · simp only [ite_true]
      positivity

end
end Frodo.Security.GHS.Theorem8.Earlier
