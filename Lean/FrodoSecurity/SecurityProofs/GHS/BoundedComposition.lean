import SecurityProofs.GHS.BoundedKeygen
import SecurityProofs.GHS.WatchTrace

/-! Compose Theorems 8 and 7 at the first public visit to a challenged
address. This includes candidates rejected by the plaintext checker.
Only the simulation of public points needs a correctness allowance. -/
namespace Frodo.Security.GHS.Theorem8
open Games OracleComp USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1000000

variable {PK SK C M S R K : Type} {u : ℕ} [NeZero u]
  [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R] [Fintype K]
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty PK] [Nonempty M] [Nonempty S] [Nonempty R] [Nonempty K]
  [SelectableType K] [SelectableType R]
  [∀ j, SelectableType ((STU.Oracles (PK × M) S C R K).range j)]

private theorem touch_hop (P : STU.Base PK SK C M R) (cap q : ℕ) (dummy : M)
    (A : Attack u PK M S C R K) (ks : Fin u → PK × SK)
    (cost : Within Theorem7.jointCost (Extract.solver cap dummy A (Extract.pub ks)) q)
    (inj : Function.Injective (Extract.pub ks)) :
    let a := Extract.solver cap dummy A (Extract.pub ks)
    Extract.touchScore P cap A ks ≤ Theorem7.score P cap ks a +
      Theorem7.hit P cap ks dummy true a + (q:ℝ) * (Theorem7.keyLoss P ks).toReal := by
  refine (Extract.touchScore_le_watch P cap dummy A ks).trans ?_
  have fin : Theorem7.keyLoss P ks ≠ ⊤ :=
    setupFailure_ne_top P ks
  have fee : (q:ℝ≥0∞) * Theorem7.keyLoss P ks ≠ ⊤ := by finiteness
  have h := ENNReal.toReal_mono (ENNReal.add_ne_top.mpr
    ⟨ENNReal.add_ne_top.mpr ⟨probOutput_ne_top,probOutput_ne_top⟩,fee⟩)
    (Theorem7.watch_bound P ks dummy _ cap q cost inj)
  rw [ENNReal.toReal_add (ENNReal.add_ne_top.mpr ⟨probOutput_ne_top,probOutput_ne_top⟩) fee,
    ENNReal.toReal_add probOutput_ne_top probOutput_ne_top, ENNReal.toReal_mul,
    ENNReal.toReal_natCast] at h
  exact h

/-- Direct reduction with no batch correctness penalty. The same counted
tester uses at most one check per H query and bounded key preprocessing.
No assumption on the spread of the ciphertext distribution is needed. -/
theorem direct_to_indCPA (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap q qH qD t : ℕ) (hc : 0 < cap) (hq : 0 < q) (dummy : M) (A : Attack u PK M S C R K)
    (queries : ∀ p, Within (UQueryExtraction.gCost + UQueryExtraction.fCost) (A p) q)
    (hf : ∀ p, Within UQueryExtraction.fCost (A p) qH)
    (hd : ∀ p, Within UQueryExtraction.dCost (A p) qD)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0) :
    let B := Theorem7.countedTest cap dummy P (Extract.solver cap dummy A)
    ∃ (b : Bool) (legal : probFailure (Lemma2.experiment P cap (B b)) = 0),
      Theorem7.preprocessing PK SK u ∧
      2 * advantage (runROM (indCCA (kem P) u cap A)) ok ≤
        4 * advantage (Lemma2.experiment P cap (B b)) legal + (cap:ℝ)/Fintype.card M +
        Theorem7.saltCost u cap q t (Fintype.card M) (Fintype.card S) +
        (q:ℝ) * delta P total u + (qH:ℝ)/Fintype.card M +
        replay u cap qD (Fintype.card M) (Fintype.card S) := by
  let value := fun ks : Fin u → PK × SK =>
    if Function.Injective (Extract.pub ks) then Extract.touchScore P cap A ks else (1:ℝ)
  have budget (p) : Within Theorem7.jointCost (Extract.solver cap dummy A p) q := by
    apply Extract.budget _ _ _ _ (fun _ => rfl) rfl
    rw [Theorem7.jointCost, Extract.charge_joint]
    exact queries p
  have one (ks) : value ks ≤ 1 := by
    unfold value
    split
    · exact Extract.touchScore_le_one P cap A ks
    · exact le_rfl
  obtain ⟨b, legal, bound⟩ := Theorem7.paired_score_bound P total cap q t hc hq dummy
    (Extract.solver cap dummy A) value budget one (fun ks inj => by
      rw [show value ks = Extract.touchScore P cap A ks from ite_eq_left inj]
      exact touch_hop P cap q dummy A ks (budget _) inj)
  dsimp only
  refine ⟨b, ?_⟩
  rw [Theorem7.counted_eq]
  exact ⟨legal, Theorem7.preprocessing_bound PK SK u,
    (cca_touch P total cap qH qD A hf hd ok).trans (add_le_add_left (add_le_add_left bound _) _)⟩

/-- Compatibility with the earlier bound obtained by extracting one plaintext. -/
theorem bounded_to_indCPA (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap q qH qD t : ℕ) (hc : 0 < cap) (hq : 0 < q) (dummy : M) (A : Attack u PK M S C R K)
    (queries : ∀ p, Within (UQueryExtraction.gCost + UQueryExtraction.fCost) (A p) q)
    (hf : ∀ p, Within UQueryExtraction.fCost (A p) qH)
    (hd : ∀ p, Within UQueryExtraction.dCost (A p) qD)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0) :
    let B := Theorem7.countedTest cap dummy P (Extract.solver cap dummy A)
    ∃ (b : Bool) (legal : probFailure (Lemma2.experiment P cap (B b)) = 0),
      Theorem7.preprocessing PK SK u ∧
      2 * advantage (runROM (indCCA (kem P) u cap A)) ok ≤
        4 * advantage (Lemma2.experiment P cap (B b)) legal + (cap:ℝ)/Fintype.card M +
        Theorem7.saltCost u cap q t (Fintype.card M) (Fintype.card S) +
        (q:ℝ) * delta P total u + (qH:ℝ)/Fintype.card M + Survival.batch P total u cap +
        replay u cap qD (Fintype.card M) (Fintype.card S) := by
  obtain ⟨b, legal, counts, bound⟩ :=
    direct_to_indCPA P total cap q qH qD t hc hq dummy A queries hf hd ok
  have nonneg : 0 ≤ Survival.batch P total u cap :=
    sub_nonneg.mpr (pow_le_one₀ (sub_nonneg.mpr (Survival.honestError_le_one P total))
      (sub_le_self _ (Survival.honestError_nonneg P total)))
  exact ⟨b, legal, counts, bound.trans (add_le_add (le_add_of_nonneg_right nonneg) le_rfl)⟩

end
end Frodo.Security.GHS.Theorem8
