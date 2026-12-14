import SecurityProofs.GHS.Theorem8Game
import SecurityProofs.AppendixC.UKeySeparationBound
import SecurityProofs.AppendixC.UCCAAverage

/-! In the public-key-addressed IND-CCA game one can play a fixed guess
on duplicate public keys. Its conditional win probability there is 1/2,
so the normalized advantage costs at most the probability of a duplicate. -/
namespace Frodo.Security.GHS.Theorem8
open Games OracleComp UKeySeparation
open scoped Classical ENNReal
noncomputable section

variable {PK SK M S C R K : Type} {u : ℕ}

/-- Continue the attacker only when its list of public keys is injective. -/
def skip [DecidableEq PK] (A : Attack u PK M S C R K) : Attack u PK M S C R K :=
  fun pub => if Function.Injective pub then A pub else pure false

theorem skip_budget [DecidableEq PK] (A : Attack u PK M S C R K) (pub : Fin u → PK)
    (cost : ((ℕ ⊕ (Unit ⊕ Unit)) ⊕ (Unit ⊕ Unit)) → ℕ)
    (q : ℕ) (h : USimulation.Within cost (A pub) q) :
    USimulation.Within cost (skip A pub) q := by
  unfold skip
  split
  · exact h
  · trivial

private theorem failure_mono {X : Type} [Fintype X] (d : ProbComp X)
    (f g : X → ProbComp Bool) (h : ∀ x, probFailure (g x) ≤ probFailure (f x)) :
    probFailure (d >>= g) ≤ probFailure (d >>= f) := by
  rw [probFailure_bind_eq_sum_fintype, probFailure_bind_eq_sum_fintype]
  exact add_le_add le_rfl (Finset.sum_le_sum fun x _ => mul_le_mul' le_rfl (h x))

private theorem fixed_guess :
    (probOutput (Games.uniform Bool >>= fun b => pure (false == b)) true).toReal = 1/2 := by
  rw [UCCAAverage.uniform_mass]
  simp [DeferredSampling.mean, probOutput_pure]

/-- Condition first on the key draw, then average over the hidden bit. -/
private theorem gap {X : Type} [Fintype X] (d : ProbComp X) (good : X → Prop)
    (f g : Bool → X → ProbComp Bool)
    (same : ∀ x, good x → ∀ b, g b x = f b x)
    (stop : ∀ x, ¬good x → ∀ b, g b x = pure (false == b)) :
    2 * |(probOutput (Games.uniform Bool >>= fun b => d >>= f b) true).toReal -
         (probOutput (Games.uniform Bool >>= fun b => d >>= g b) true).toReal| ≤
      (probEvent d (fun x => ¬ good x)).toReal := by
  rw [STChance.output_comm _ _ f, STChance.output_comm _ _ g, UCCAAverage.bind_mass,
    UCCAAverage.bind_mass, probEvent_eq_sum_fintype_ite,
    ENNReal.toReal_sum (fun _ _ => by split <;> simp [probOutput_ne_top])]
  unfold UCCAAverage.expect
  rw [← Finset.sum_sub_distrib]
  apply (mul_le_mul_of_nonneg_left (Finset.abs_sum_le_sum_abs _ _) (by norm_num : (0:ℝ) ≤ 2)).trans
  rw [Finset.mul_sum]
  apply Finset.sum_le_sum
  intro x _
  by_cases h : good x
  · simp [same x h,h]
  · simp only [stop x h, ite_eq_left h, fixed_guess, ← mul_sub, abs_mul,
      abs_of_nonneg ENNReal.toReal_nonneg]
    rw [mul_left_comm]
    apply mul_le_of_le_one_right ENNReal.toReal_nonneg
    let t := Games.uniform Bool >>= fun b => f b x
    have hi : (probOutput t true).toReal ≤ 1 :=
      (ENNReal.toReal_mono ENNReal.one_ne_top probOutput_le_one).trans_eq ENNReal.toReal_one
    have lo : 0 ≤ (probOutput t true).toReal := ENNReal.toReal_nonneg
    change 2 * |(probOutput t true).toReal - 1/2| ≤ 1
    rw [mul_comm, ← le_div_iff₀ (by norm_num : (0:ℝ) < 2), abs_le]
    constructor <;> linarith

variable [DecidableEq C] [DecidableEq PK] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype K] [Nonempty K]
  [∀ j, SelectableType ((STU.Oracles (PK × M) S C R K).range j)]

/-- Use the same oracle lift for private sampling and the shared key-draw law. -/
private def coin {ι X : Type} (H : OracleSpec ι) (d : ProbComp X) : PublicComp H X :=
  liftM d

private theorem coin_bind {ι X Y : Type} (H : OracleSpec ι) (d : ProbComp X) (f : X → ProbComp Y) :
    coin H (d >>= f) = (coin H d >>= fun a => coin H (f a)) :=
  OracleComp.liftComp_bind (PublicOracles H) d f

private theorem stu_coin {X M S C R K : Type} (d : ProbComp X) :
    STU.coins (M:=M) (Salt:=S) (C:=C) (R:=R) (K:=K) d = coin (STU.Oracles M S C R K) d := by
  induction d using OracleComp.inductionOn with
  | pure => rfl
  | failure => rfl
  | query_bind n t k ih =>
    let q := OracleComp.lift (OracleSpec.query (spec:=PublicOracles (STU.Oracles M S C R K))
      (Sum.inl n) t)
    change (q >>= fun x => STU.coins (k x)) = (q >>= fun x => coin _ (k x))
    simp only [ih]

private theorem coin_keys {ι X Y : Type} (H : OracleSpec ι) (d : ProbComp (X × Y)) (u : ℕ) :
    drawKeys (coin H d) u = coin H (STEventTrace.keys d u) :=
  STEventTrace.lift_keys d u

private def branch (P : STU.Base PK SK C M R) (cap : ℕ) (A : Attack u PK M S C R K)
    (b : Bool) (ks : Keys u PK SK M) : ProbComp Bool :=
  runROM (do
    let (guess, _) ← play (ccaHandler (kem P) ks b) (A (fun j => (ks j).1))
      (Hist.empty : Hist u cap (C × S))
    return guess == b)

private theorem closed (P : STU.Base PK SK C M R) (cap : ℕ) (A : Attack u PK M S C R K) :
    runROM (indCCA (kem P) u cap A) =
      (Games.uniform Bool >>= fun b => STEventTrace.keys (keyDraw P) u >>= fun ks =>
        branch P cap A b ks) := by
  have keys : (kem (S:=S) (K:=K) P).keygen = coin (STU.Oracles (PK × M) S C R K) (keyDraw P) := by
    simp only [kem,keyDraw,coin_bind,stu_coin]
    rfl
  simp only [indCCA,indCCAFixed,keys,coin_keys]
  simp only [coin,branch,
    STChallenge.rom_eq,STChallenge.close_bind,STChallenge.close_coin,bind_assoc,pure_bind]

/-- Duplicated public keys cost at most their actual probability under
independent key generation. All challenge caps and aborts are respected. -/
theorem skip_bound [Fintype PK] [Fintype SK] (P : STU.Base PK SK C M R)
    (cap : ℕ) (A : Attack u PK M S C R K)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0) :
    ∃ legal : probFailure (runROM (indCCA (kem P) u cap (skip A))) = 0,
      indAdvantage (runROM (indCCA (kem P) u cap A)) ok ≤
        indAdvantage (runROM (indCCA (kem P) u cap (skip A))) legal +
        (probEvent (STEventTrace.keys (keyDraw P) u)
          (fun ks => ¬ Function.Injective (fun i => (ks i).1))).toReal := by
  let good := fun ks : Keys u PK SK M => Function.Injective (fun i => (ks i).1)
  let f := branch P cap A
  let g := branch P cap (skip A)
  have same (ks) (h : good ks) (b) : g b ks = f b ks := by
    unfold good at h
    simp only [f,g,branch,skip,ite_eq_left h]
  have stop (ks) (h : ¬good ks) (b) : g b ks = pure (false == b) := by
    unfold good at h
    simp [g,branch,skip,h,play,STChallenge.rom_eq,STChallenge.close_pure]
  have legal : probFailure (runROM (indCCA (kem P) u cap (skip A))) = 0 := by
    apply le_antisymm _ bot_le
    apply le_trans _ ok.le
    rw [closed, closed]
    apply failure_mono
    intro b
    apply failure_mono
    intro ks
    by_cases h : good ks
    · exact (congrArg probFailure (same ks h b)).le
    · change probFailure (g b ks) ≤ _
      rw [stop ks h b, probFailure_pure]
      exact bot_le
  refine ⟨legal, ?_⟩
  rw [indAdvantage_eq, indAdvantage_eq, closed, closed]
  have diff := gap (STEventTrace.keys (keyDraw P) u) good f g same stop
  have tri := abs_sub_le
    (probOutput (Games.uniform Bool >>= fun b => STEventTrace.keys (keyDraw P) u >>= f b) true).toReal
    (probOutput (Games.uniform Bool >>= fun b => STEventTrace.keys (keyDraw P) u >>= g b) true).toReal
    (1/2)
  linarith only [diff,tri]

end
end Frodo.Security.GHS.Theorem8
