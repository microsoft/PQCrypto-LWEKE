import SecurityProofs.GHS.BaseIND
import SecurityProofs.GHS.PointLaw

/-! Classical GHS Theorem 7, with public G reads and plaintext checks
budgeted separately. The search target is a plaintext of the selected
user. The salt is returned with the challenge. The proof includes explicit
losses for global salt occupancy and repeated message/salt pairs. -/
namespace Frodo.Security.GHS.Theorem7
open Games OracleComp OracleSpec USimulation
open scoped Classical
noncomputable section

variable {PK SK M S C R : Type} {u : ℕ}
  [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R]
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty M] [Nonempty S] [Nonempty R] [SelectableType R]

/-- From an adaptive OW-PCA participant with point queries to G, construct
an ordinary IND-CPA participant for the original PKE, with the same number
of users and the same challenge cap. No tagged scheme appears in the bound. -/
theorem exists_base_adversary (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap qG qP t : ℕ) (dummy : M) (A : Attack u PK M S C R)
    (hg : ∀ pk, Within STEventTrace.hashCost (A pk) qG)
    (hp : ∀ pk, Within pcoCost (A pk) qP) :
    ∃ (B : Lemma2.BaseTest u PK M C) (legal : probFailure (Lemma2.experiment P cap B) = 0),
      searchAdvantage (runROM (Games.owPCA (st P) u cap A)) ≤
        Lemma2.correctedBound u cap qG qP t (Fintype.card M) (Fintype.card S)
          (STSecret.oneKeyFailure P total).toReal
          (2 * advantage (Lemma2.experiment P cap B) legal)
          (2 * advantage (Lemma2.experiment P cap B) legal) := by
  let : SelectableType (PK → R) := STChallenge.finiteSampler _
  let : ∀ j, SelectableType ((STU.Oracles M S (PK × C) (PK → R) Unit).range j) := by
    intro j
    rcases j with ⟨⟩|⟨⟩
    · exact inferInstanceAs (SelectableType (PK → R))
    · exact inferInstanceAs (SelectableType Unit)
  obtain ⟨B, ok, h⟩ := Lemma2.exists_base_adversary (K:=Unit) (tagged P) total
    u cap qG qP t dummy (encode A)
    (fun pk => encode_budget pk (A pk) _ _ (hg pk))
    (fun pk => encode_budget pk (A pk) _ _ (hp pk))
  refine ⟨restore B, restore_total P cap B ok, ?_⟩
  refine (game_law P cap A).trans_le ?_
  refine (STSecret.game_secret (K:=Unit) (tagged P) u cap (encode A)).symm.trans_le ?_
  rw [failure_tagged P total, restore_advantage P cap B ok] at h
  rw [twice_advantage]
  exact h

/-- The printed expression for one user and one challenge, if q also
covers the plaintext checks and the one challenge evaluation of G. -/
theorem one_challenge (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (qG qP q : ℕ) (budget : qG + qP + 1 ≤ q) (dummy : M) (A : Attack 1 PK M S C R)
    (hg : ∀ pk, Within STEventTrace.hashCost (A pk) qG)
    (hp : ∀ pk, Within pcoCost (A pk) qP) :
    ∃ (B : Lemma2.BaseTest 1 PK M C) (legal : probFailure (Lemma2.experiment P 1 B) = 0),
      searchAdvantage (runROM (Games.owPCA (st P) 1 1 A)) ≤
        paperBound q 1 1 (Fintype.card M) (STSecret.oneKeyFailure P total).toReal
          (advantage (Lemma2.experiment P 1 B) legal) := by
  obtain ⟨B,ok,h⟩ := exists_base_adversary P total 1 qG qP 1 dummy A hg hp
  refine ⟨B,ok,h.trans ?_⟩
  rw [Lemma2.correctedBound_one_challenge, paperBound]
  have guess : ((1 + qG + qP : ℕ) : ℝ) / Fintype.card M ≤ (q : ℝ) / Fintype.card M := by
    exact div_le_div_of_nonneg_right (by exact_mod_cast (show 1 + qG + qP ≤ q by omega)) (by positivity)
  have penalty : (if qP = 0 then 0 else
      ((qG + qP + 1 : ℕ) : ℝ) * (STSecret.oneKeyFailure P total).toReal) ≤
      (q : ℝ) * (STSecret.oneKeyFailure P total).toReal := by
    split
    · exact mul_nonneg (by positivity) ENNReal.toReal_nonneg
    · exact mul_le_mul_of_nonneg_right (by exact_mod_cast budget) ENNReal.toReal_nonneg
  simp only [Nat.cast_one, mul_one, div_eq_mul_inv] at guess ⊢
  linarith [show 0 ≤ (q : ℝ) * (Fintype.card M : ℝ)⁻¹ by positivity,
    show 0 ≤ (Fintype.card M : ℝ)⁻¹ by positivity]

end
end Frodo.Security.GHS.Theorem7
