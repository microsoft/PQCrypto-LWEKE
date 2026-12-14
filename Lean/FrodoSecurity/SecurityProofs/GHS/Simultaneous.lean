import SecurityProofs.GHS.CollisionProbability
import SecurityProofs.GHS.Recovery
import SecurityProofs.GHS.Skip
import SecurityProofs.GHS.Theorem8Point
import SecurityProofs.GHS.Theorem7

/-! GHS Theorem 8. The key in H identifies the user for a plaintext
check. A single solver can monitor every user and every challenge.
We charge a public-key collision once, regardless of the challenge caps.
IND advantage here is absolute bias as in GHS Definition 7. -/
namespace Frodo.Security.GHS.Theorem8
open Games OracleComp DeferredSampling USimulation
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 800000

variable {PK SK C M S R K : Type} {u : ℕ} [NeZero u]
  [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R] [Fintype K]
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty PK] [Nonempty M] [Nonempty S] [Nonempty R] [Nonempty K]
  [SelectableType K] [SelectableType R]
  [∀ j, SelectableType ((STU.Oracles (PK × M) S C R K).range j)]

attribute [local instance] rowSampler rowOracles

/-- The last two non-public ways to hit a challenge address are an
earlier decapsulation or a repeated challenge of the same user. -/
def replay (u cap qD messages salts : ℕ) : ℝ :=
  ((u:ℝ) * cap.choose 2 + (cap:ℝ) * qD) / ((messages:ℝ)*salts)

private theorem distinct_bound (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap qH qD : ℕ) (dummy : M) (A : Attack u PK M S C R K)
    (hf : ∀ p, Within UQueryExtraction.fCost (A p) qH)
    (hd : ∀ p, Within UQueryExtraction.dCost (A p) qD)
    (early : ∀ p, ¬ Function.Injective p → A p = pure false)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0) :
    indAdvantage (runROM (indCCA (kem P) u cap A)) ok ≤
      searchAdvantage (runROM (owPCA (Theorem7.st P) u cap (Extract.solver cap dummy A))) +
      (qH:ℝ)/Fintype.card M + Survival.distinct S P u cap +
      replay u cap qD (Fintype.card M) (Fintype.card S) := by
  obtain ⟨legal,eq⟩ := transfer P A cap ok
  rw [eq, Extract.game P cap dummy A]
  apply (UJointGame.indCCA_to_touch (tagged P) u cap (encode A) legal).trans
  apply le_trans _ (add_le_add_left (Extract.public_batch P total cap qH dummy A hf early) _)
  rw [← mean_add_const]
  apply mean_le
  intro g
  rw [UMultiTouch.touch_six_events]
  have h := overlap_bound_of_skip P (fun m s => g (m,s)) u cap qD A hd early
  dsimp only [replay] at h ⊢
  let e := UMultiTouch.event (tagged P) (fun m s => g (m,s)) u cap (encode A)
  simpa only [add_assoc, e] using add_le_add_right h (e .candidate + e .incorrect)

/-- The explicit witness stops without a challenge on duplicate public keys.
The proof of the printed bound will use those executions for key sampling. -/
theorem skip_batch (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap qH qD : ℕ) (dummy : M) (A : Attack u PK M S C R K)
    (hf : ∀ p, Within UQueryExtraction.fCost (A p) qH)
    (hd : ∀ p, Within UQueryExtraction.dCost (A p) qD)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0) :
    2 * advantage (runROM (indCCA (kem P) u cap A)) ok ≤
      searchAdvantage (runROM (owPCA (Theorem7.st P) u cap (Extract.solver cap dummy (skip A)))) +
      (qH:ℝ)/Fintype.card M + Survival.distinct S P u cap +
      replay u cap qD (Fintype.card M) (Fintype.card S) + keyCollision P u := by
  have hf' := fun p => skip_budget A p _ _ (hf p)
  have hd' := fun p => skip_budget A p _ _ (hd p)
  obtain ⟨legal,split⟩ := skip_bound P cap A ok
  rw [twice_advantage]
  exact split.trans (add_le_add_left (distinct_bound P total cap qH qD dummy (skip A)
    hf' hd' (fun p h => by simp [skip,h]) legal) _)

/-- The linear worst-message estimate follows from the same witness. -/
theorem skip_reduction (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap qH qD : ℕ) (dummy : M) (A : Attack u PK M S C R K)
    (hf : ∀ p, Within UQueryExtraction.fCost (A p) qH)
    (hd : ∀ p, Within UQueryExtraction.dCost (A p) qD)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0) :
    2 * advantage (runROM (indCCA (kem P) u cap A)) ok ≤
      searchAdvantage (runROM (owPCA (Theorem7.st P) u cap (Extract.solver cap dummy (skip A)))) +
      (qH:ℝ)/Fintype.card M + (u:ℝ)*cap*(STSecret.oneKeyFailure P total).toReal +
      replay u cap qD (Fintype.card M) (Fintype.card S) + keyCollision P u := by
  have h := skip_batch P total cap qH qD dummy A hf hd ok
  have hle := (Survival.distinct_le S P total u cap).trans (Survival.batch_le_worst P total u cap)
  exact h.trans (add_le_add (add_le_add (add_le_add le_rfl hle) le_rfl) le_rfl)

/-- One multi-user OW-PCA witness, with the same per-user challenge cap,
one G read per G read, and at most one plaintext check per H read.
The two sides are the public-key-addressed games of Figures 6 and 7. -/
theorem simultaneous (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap qG qH qD : ℕ) (dummy : M) (A : Attack u PK M S C R K)
    (hg : ∀ p, Within UQueryExtraction.gCost (A p) qG)
    (hf : ∀ p, Within UQueryExtraction.fCost (A p) qH)
    (hd : ∀ p, Within UQueryExtraction.dCost (A p) qD)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0) :
    ∃ B : Theorem7.Attack u PK M S C R,
      (∀ p, Within STEventTrace.hashCost (B p) qG) ∧
      (∀ p, Within pcoCost (B p) qH) ∧
      (∀ p q, Within (UQueryExtraction.gCost + UQueryExtraction.fCost) (A p) q →
        Within (STEventTrace.hashCost + pcoCost) (B p) q) ∧
      2 * advantage (runROM (indCCA (kem P) u cap A)) ok ≤
        searchAdvantage (runROM (owPCA (Theorem7.st P) u cap B)) +
        (qH:ℝ)/Fintype.card M + (u:ℝ)*cap*(STSecret.oneKeyFailure P total).toReal +
        replay u cap qD (Fintype.card M) (Fintype.card S) + keyCollision P u := by
  have hf' := fun p => skip_budget A p _ _ (hf p)
  refine ⟨Extract.solver cap dummy (skip A), ?_, ?_, ?_, ?_⟩
  · intro p
    apply Extract.budget _ _ _ _ (fun _ => rfl) rfl
    rw [Extract.charge_g]
    exact skip_budget A p _ _ (hg p)
  · intro p
    apply Extract.budget _ _ _ _ (fun _ => rfl) rfl
    rw [Extract.charge_pco]
    exact hf' p
  · intro p q h
    apply Extract.budget _ _ _ _ (fun _ => rfl) rfl
    rw [Extract.charge_joint]
    exact skip_budget A p _ _ h
  exact skip_reduction P total cap qH qD dummy A hf hd ok

/-- The expected maximum of the per-key worst-message decryption error. -/
def delta (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) (u : ℕ) : ℝ :=
  (CorrectnessBudget.multiUserFailure (STSecret.keyLaw P total)
    (AdaptivePCO.loss P (PMF.uniformOfFintype R)) u).toReal

theorem separate {α : Type} (a : OracleComp (Source u PK M S C R K) α)
    (q : ℕ) (h : Within (UQueryExtraction.gCost + UQueryExtraction.fCost) a q) :
    Within UQueryExtraction.gCost a q ∧ Within UQueryExtraction.fCost a q := by
  induction a using OracleComp.inductionOn generalizing q with
  | pure | failure => exact ⟨trivial, trivial⟩
  | query_bind i x k ih =>
    obtain ⟨limit, rest⟩ := h
    simp only [Pi.add_apply] at limit
    constructor
    · refine ⟨(Nat.le_add_right _ _).trans limit, fun y => ?_⟩
      exact (ih y _ (rest y)).1.mono (Nat.sub_le_sub_left (Nat.le_add_right _ _) _)
    · refine ⟨(Nat.le_add_left _ _).trans limit, fun y => ?_⟩
      exact (ih y _ (rest y)).2.mono (Nat.sub_le_sub_left (Nat.le_add_left _ _) _)

/-- The published inequality under an explicit sufficient condition.
Both the incoming and outgoing query caps are joint pathwise caps.
The condition concerns key generation, correctness and the query limits
alone. It is independent of the solver and its success probability. -/
theorem paper_bound (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap q qD : ℕ) (dummy : M) (A : Attack u PK M S C R K)
    (queries : ∀ p, Within (UQueryExtraction.gCost + UQueryExtraction.fCost) (A p) q)
    (hd : ∀ p, Within UQueryExtraction.dCost (A p) qD)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0)
    (budget : keyCollision P u + (u:ℝ)*cap*(STSecret.oneKeyFailure P total).toReal +
        (cap:ℝ)*qD / ((Fintype.card M:ℝ)*Fintype.card S) ≤
      2 * delta P total u + (q:ℝ)/Fintype.card M +
        3 * (u:ℝ) * cap.choose 2 / ((Fintype.card M:ℝ)*Fintype.card S)) :
    ∃ B : Theorem7.Attack u PK M S C R,
      (∀ p, Within (STEventTrace.hashCost + pcoCost) (B p) q) ∧
      advantage (runROM (indCCA (kem P) u cap A)) ok ≤
        2 * (u:ℝ) * cap.choose 2 / ((Fintype.card M:ℝ)*Fintype.card S) +
        (q:ℝ)/Fintype.card M + searchAdvantage (runROM (owPCA (Theorem7.st P) u cap B)) +
        delta P total u := by
  have parts := fun p => separate (A p) q (queries p)
  obtain ⟨B, _, _, joint, h⟩ := simultaneous P total cap q q qD dummy A
    (fun p => (parts p).1) (fun p => (parts p).2) hd ok
  refine ⟨B, fun p => joint p q (queries p), ?_⟩
  have ow : 0 ≤ searchAdvantage (runROM (owPCA (Theorem7.st P) u cap B)) :=
    ENNReal.toReal_nonneg
  unfold replay at h
  simp only [div_eq_mul_inv] at budget h ⊢
  linarith only [ow, budget, h]

/-- Apply the checked Theorem 7 bound to the simultaneous solver.
The ordinary IND-CPA tester retains the user count and challenge cap. -/
theorem simultaneous_to_indCPA (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap qG qH qD t : ℕ) (dummy : M) (A : Attack u PK M S C R K)
    (hg : ∀ p, Within UQueryExtraction.gCost (A p) qG)
    (hf : ∀ p, Within UQueryExtraction.fCost (A p) qH)
    (hd : ∀ p, Within UQueryExtraction.dCost (A p) qD)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0) :
    ∃ (D : Lemma2.BaseTest u PK M C) (legal : probFailure (Lemma2.experiment P cap D) = 0),
      2 * advantage (runROM (indCCA (kem P) u cap A)) ok ≤
        Lemma2.correctedBound u cap qG qH t (Fintype.card M) (Fintype.card S)
          (STSecret.oneKeyFailure P total).toReal
          (2 * advantage (Lemma2.experiment P cap D) legal)
          (2 * advantage (Lemma2.experiment P cap D) legal) +
        (qH:ℝ)/Fintype.card M + (u:ℝ)*cap*(STSecret.oneKeyFailure P total).toReal +
        replay u cap qD (Fintype.card M) (Fintype.card S) + keyCollision P u := by
  obtain ⟨B, hgB, hpB, _, h⟩ := simultaneous P total cap qG qH qD dummy A hg hf hd ok
  obtain ⟨D, legal, bound⟩ := Theorem7.exists_base_adversary P total cap qG qH t dummy B hgB hpB
  refine ⟨D, legal, h.trans ?_⟩
  exact add_le_add_left (add_le_add_left (add_le_add_left (add_le_add_left bound _) _) _) _

end
end Frodo.Security.GHS.Theorem8
