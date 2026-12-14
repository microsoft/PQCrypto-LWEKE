import SecurityProofs.GHS.Simultaneous

/-! A public H query at a challenge can be detected before the extractor
chooses a plaintext. The score below includes every such query, even if
the corresponding challenge would decrypt incorrectly. -/
namespace Frodo.Security.GHS
open Games OracleComp DeferredSampling USimulation UCCAAverage UCandidateLog
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 800000

variable {PK SK C M S R K : Type} {u : ℕ} [NeZero u]
  [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R] [Fintype K]
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S]
  [Nonempty M] [Nonempty S] [Nonempty R] [Nonempty K] [SelectableType K]

namespace Extract

/-- Conditional probability of a public challenge hit after the
fallback replacement, averaging over G and the simulator's private table. -/
def touchScore (P : STU.Base PK SK C M R) (cap : ℕ) (A : Theorem8.Attack u PK M S C R K)
    (ks : Fin u → PK × SK) : ℝ :=
  mean (fun g : M × S → PK → R =>
    mean (fun T : UCandidateRows.Table M ((PK × C) × S) K =>
      (probEvent (UCandidateRows.rows (decoder P g ks) T
        (machine P g ks (A (pub ks)) (Hist.empty (limit:=cap)) [])) anyFound).toReal))

theorem touchScore_le_one (P : STU.Base PK SK C M R) (cap : ℕ)
    (A : Theorem8.Attack u PK M S C R K) (ks : Fin u → PK × SK) :
    touchScore P cap A ks ≤ 1 := by
  refine (mean_le _ (fun _ => (1:ℝ)) ?_).trans_eq (mean_const _)
  intro g
  refine (mean_le _ (fun _ => (1:ℝ)) ?_).trans_eq (mean_const _)
  intro T
  exact (ENNReal.toReal_mono ENNReal.one_ne_top probEvent_le_one).trans_eq ENNReal.toReal_one

/-- No plaintext selection is needed when passing the event to the
overlap monitor. On duplicate lists the skipped experiment makes no queries. -/
private theorem skipped_touch (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap qH : ℕ) (A : Theorem8.Attack u PK M S C R K)
    (hf : ∀ p, Within UQueryExtraction.fCost (A p) qH) :
    mean (fun g : M × S → PK → R =>
      let e := UMultiTouch.event (tagged P) (fun m s => g (m,s)) u cap
        (Theorem8.encode (Theorem8.skip A))
      e .candidate + e .incorrect) ≤
    expect (STEventTrace.keys P.keygen u) (fun ks =>
      if Function.Injective (pub ks) then touchScore P cap A ks else 0) +
      (qH:ℝ)/Fintype.card M := by
  apply (mean_le _ _ (fun g => public_le_chance P g cap (Theorem8.skip A))).trans
  rw [mean_expect, ← expect_const _ (UTwoKeys.keys_total P.keygen total u)
    ((qH:ℝ)/Fintype.card M), ← expect_add]
  apply UCandidateAverage.expect_le
  intro ks
  by_cases inj : Function.Injective (pub ks)
  · rw [ite_eq_left inj]
    unfold touchScore
    rw [← mean_add_const]
    apply mean_le
    intro g
    have h := chance_le_rows P g ks cap qH (Theorem8.skip A)
      (fun p => Theorem8.skip_budget A p _ _ (hf p)) inj anyFound
    simpa only [Theorem8.skip, ite_eq_left inj] using h
  · have stop : Theorem8.skip A (pub ks) = pure false := by simp [Theorem8.skip, inj]
    simp only [chance_skip P _ ks cap (Theorem8.skip A) stop, mean_const, ite_eq_right inj]
    positivity

end Extract

namespace Theorem8
open Extract
variable [DecidableEq R] [Nonempty PK] [SelectableType R]
  [∀ j, SelectableType ((STU.Oracles (PK × M) S C R K).range j)]

attribute [local instance] rowSampler rowOracles

/-- Conditioning on the base keys, charge a duplicate list at most once.
For distinct keys the public-query term is the hit probability itself. -/
theorem cca_touch (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap qH qD : ℕ) (A : Attack u PK M S C R K)
    (hf : ∀ p, Within UQueryExtraction.fCost (A p) qH)
    (hd : ∀ p, Within UQueryExtraction.dCost (A p) qD)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0) :
    2 * advantage (runROM (indCCA (kem P) u cap A)) ok ≤
      expect (STEventTrace.keys P.keygen u) (fun ks =>
        if Function.Injective (pub ks) then touchScore P cap A ks else 1) +
      (qH:ℝ)/Fintype.card M + replay u cap qD (Fintype.card M) (Fintype.card S) := by
  obtain ⟨legal,split⟩ := skip_bound P cap A ok
  rw [twice_advantage]
  have h : indAdvantage (runROM (indCCA (kem P) u cap (skip A))) legal ≤
      expect (STEventTrace.keys P.keygen u) (fun ks =>
        if Function.Injective (pub ks) then touchScore P cap A ks else 0) +
      (qH:ℝ)/Fintype.card M + replay u cap qD (Fintype.card M) (Fintype.card S) := by
    obtain ⟨law,eq⟩ := transfer P (skip A) cap legal
    rw [eq]
    apply (UJointGame.indCCA_to_touch (tagged P) u cap (encode (skip A)) law).trans
    apply le_trans _ (add_le_add_left (skipped_touch P total cap qH A hf) _)
    rw [← mean_add_const]
    apply mean_le
    intro g
    rw [UMultiTouch.touch_six_events]
    have replayBound := overlap_bound_of_skip P (fun m s => g (m,s)) u cap qD (skip A)
      (fun p => skip_budget A p _ _ (hd p)) (fun p h => by simp [skip,h])
    let e := UMultiTouch.event (tagged P) (fun m s => g (m,s)) u cap (encode (skip A))
    simpa only [add_assoc, e, replay] using add_le_add_right replayBound (e .candidate + e .incorrect)
  apply (split.trans (add_le_add_left h _)).trans_eq
  rw [← expect_collision, add_right_comm, add_right_comm _ ((qH:ℝ)/Fintype.card M),
    ← expect_add]
  congr 2
  apply congrArg (expect _)
  funext ks
  split <;> simp

end Theorem8
end
end Frodo.Security.GHS
