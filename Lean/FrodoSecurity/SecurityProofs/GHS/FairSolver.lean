import SecurityProofs.GHS.PointSolver

/-! A private fair coin chooses one of two OW-PCA solvers, before the
first query. Even for partial solvers the success probabilities average. -/
namespace Frodo.Security.GHS.Theorem8
open Games OracleComp UChallenge USimulation UCCAAverage DeferredSampling
open scoped Classical
noncomputable section

variable {PK SK C M S R : Type} {u : ℕ}

/-- Both branches see the same public-key list. -/
def mix (B D : Theorem7.Attack u PK M S C R) : Theorem7.Attack u PK M S C R :=
  fun p => Theorem7.draw (uniform Bool) fun b => if b then B p else D p

theorem mix_budget (B D : Theorem7.Attack u PK M S C R)
    (w : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) → ℕ) (coins : ∀ n, w (.inl (.inl n)) = 0)
    (p : Fin u → PK) (q : ℕ) (hb : Within w (B p) q) (hd : Within w (D p) q) :
    Within w (mix B D p) q := by
  apply Theorem7.draw_budget _ coins
  intro b
  cases b
  · exact hd
  · exact hb

variable [Fintype PK] [Fintype SK] [Fintype M] [Fintype S] [Fintype R]
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S]
  [Nonempty M] [Nonempty S] [Nonempty R] [SelectableType R]

theorem mix_game (P : STU.Base PK SK C M R) (cap : ℕ)
    (B D : Theorem7.Attack u PK M S C R) :
    searchAdvantage (runROM (owPCA (Theorem7.st P) u cap (mix B D))) =
      (searchAdvantage (runROM (owPCA (Theorem7.st P) u cap B)) +
       searchAdvantage (runROM (owPCA (Theorem7.st P) u cap D))) / 2 := by
  let : SelectableType (PK → R) := STChallenge.finiteSampler _
  rw [Theorem7.game_law P cap (mix B D), Theorem7.game_law P cap B, Theorem7.game_law P cap D]
  have law (A : Theorem7.Attack u PK M S C R) :=
    MixedROM.runROM_as_mean (STSecret.game (tagged P) true u cap (Theorem7.encode A)) true
  unfold searchAdvantage
  erw [law (mix B D), law B, law D]
  simp only [STSecret.game, STEventTrace.lift_keys, UQueryExtraction.fixed_draw, bind_mass]
  simp only [Theorem7.encode, mix, Theorem7.draw_fixed, uniform_mass]
  simp only [mean, expect, Fintype.sum_bool, Fintype.card_bool, Nat.cast_ofNat, ite_true,
    Bool.false_eq_true, ite_false, ← mul_div_assoc, mul_add, ← Finset.sum_div,
    Finset.sum_add_distrib, ← add_div, div_right_comm]

end
end Frodo.Security.GHS.Theorem8
