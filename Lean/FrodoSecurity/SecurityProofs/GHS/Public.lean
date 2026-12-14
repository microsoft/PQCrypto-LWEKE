import SecurityProofs.GHS.Batch
import SecurityProofs.GHS.Machine
import SecurityProofs.GHS.Selection
import SecurityProofs.AppendixC.UCandidateLogLaw
import SecurityProofs.AppendixC.UCandidateAverage

/-! From the first public overlap to one all-user extraction experiment.
At each public H read only the fallback of the addressed user matters.
The error for replacing all fallback secrets is therefore qH / |M|. -/
namespace Frodo.Security.GHS.Extract
open OracleComp Games UChallengeGame UCandidateLog UKeySeparation UCCAAverage
open DeferredSampling UCandidateAverage USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 600000

variable {PK SK C M S R K : Type} {u : ℕ} [NeZero u]
  [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R] [Fintype K]
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S]
  [Nonempty M] [Nonempty S] [Nonempty R] [Nonempty K] [SelectableType K]

/-- Success in the simulated experiment, conditioned on keys and G. -/
def score (P : STU.Base PK SK C M R) (g : M × S → PK → R) (ks : Fin u → PK × SK)
    (cap : ℕ) (dummy : M) (A : Theorem8.Attack u PK M S C R K) : ℝ :=
  mean (fun T : UCandidateRows.Table M ((PK × C) × S) K =>
    (probEvent (UCandidateRows.rows (decoder P g ks) T
      (machine P g ks (A (pub ks)) (Hist.empty (limit:=cap)) []))
      (won (pub ks) dummy (decoder P g ks))).toReal)

def chance (P : STU.Base PK SK C M R) (g : M × S → PK → R)
    (ks : Fin u → PK × SK) (cap : ℕ) (A : Theorem8.Attack u PK M S C R K)
    (E : Keys u PK SK M → Output u cap M (PK × C) S → Prop) : ℝ :=
  mean (fun fb : Fin u → M => mean (fun F : Address M (PK × C) S → K =>
    (probEvent (trace (tagged P) g F (extend ks fb) (Theorem8.encode A (pub ks))
      Hist.empty []) (E (extend ks fb))).toReal))

/-- Replacing the fallback secrets by private rows works for any event
on the logged public queries and challenges. -/
theorem chance_le_rows (P : STU.Base PK SK C M R) (g : M × S → PK → R)
    (ks : Fin u → PK × SK) (cap qH : ℕ) (A : Theorem8.Attack u PK M S C R K)
    (hf : ∀ p, Within UQueryExtraction.fCost (A p) qH)
    (inj : Function.Injective (pub ks)) (test : Output u cap M (PK × C) S → Prop) :
    chance P g ks cap A (fun _ => test) ≤
      mean (fun T : UCandidateRows.Table M ((PK × C) × S) K =>
        (probEvent (UCandidateRows.rows (decoder P g ks) T
          (machine P g ks (A (pub ks)) (Hist.empty (limit:=cap)) [])) test).toReal) +
      (qH:ℝ)/Fintype.card M := by
  have h := UCandidateRows.many_bound_event (decoder P g ks) (owner (pub ks))
    (machine P g ks (A (pub ks)) (Hist.empty (limit:=cap)) []) test qH
    (machine_budget P g ks _ _ _ qH (hf _))
  simp only [raw_machine P g _ ks _ _ _ _ inj] at h
  exact sub_le_iff_le_add'.mp (abs_le.mp h).2

theorem chance_skip (P : STU.Base PK SK C M R) (g : M × S → PK → R)
    (ks : Fin u → PK × SK) (cap : ℕ) (A : Theorem8.Attack u PK M S C R K)
    (stop : A (pub ks) = pure false) :
    chance P g ks cap A (fun _ => anyFound) = 0 := by
  have eq (fb : Fin u → M) (F : Address M (PK × C) S → K) :
      trace (tagged P) g F (extend ks fb) (Theorem8.encode A (pub ks))
        (Hist.empty (limit:=cap)) [] = pure ([],Hist.empty) := by
    rw [Theorem8.encode, stop]
    rfl
  simp [chance, eq, probEvent_pure, anyFound, found]

private theorem conditional (P : STU.Base PK SK C M R) (g : M × S → PK → R)
    (ks : Fin u → PK × SK) (cap qH : ℕ) (dummy : M) (A : Theorem8.Attack u PK M S C R K)
    (hf : ∀ p, Within UQueryExtraction.fCost (A p) qH)
    (skip : ∀ p, ¬ Function.Injective p → A p = pure false) :
    chance P g ks cap A (fun _ => anyFound) ≤
      (score P g ks cap dummy A + (qH:ℝ)/Fintype.card M) +
      (if Function.Injective (pub ks) then Survival.atTable P g ks cap else 0) := by
  by_cases inj : Function.Injective (pub ks)
  · let test := won (cap:=cap) (pub ks) dummy (decoder P g ks)
    have loss : chance P g ks cap A (fun _ => test) ≤
        score P g ks cap dummy A + (qH:ℝ)/Fintype.card M :=
      chance_le_rows P g ks cap qH A hf inj test
    rw [ite_eq_left inj]
    apply le_trans _ (add_le_add_left loss _)
    unfold chance
    rw [← mean_add_const]
    apply mean_le
    intro fb
    rw [← mean_add_const]
    apply mean_le
    intro F
    have h := Survival.trace_bound (tagged P) g F (extend ks fb) cap (Theorem8.encode A (pub ks))
    rw [Survival.table_eq] at h
    exact (split_hit _ _ test _ (extract_or_error P g ks fb dummy inj)).trans
      (add_le_add le_rfl h)
  · rw [chance_skip P g ks cap A (skip _ inj), ite_eq_right inj, add_zero]
    have nonneg {X : Type} [Fintype X] (f : X → ℝ) (h : ∀ x, 0 ≤ f x) : 0 ≤ mean f :=
      div_nonneg (Finset.sum_nonneg fun x _ => h x) (by positivity)
    exact add_nonneg (nonneg _ fun _ => ENNReal.toReal_nonneg) (by positivity)

private theorem raw_mean (P : STU.Base PK SK C M R) (g : M × S → PK → R)
    (cap : ℕ) (A : Theorem8.Attack u PK M S C R K)
    (E : Keys u PK SK M → Output u cap M (PK × C) S → Prop) :
    mean (fun F : Address M (PK × C) S → K =>
      UCandidateSelect.rawScore (tagged P) g F u cap (Theorem8.encode A) E) =
    expect (STEventTrace.keys P.keygen u) (fun ks => chance P g ks cap A E) := by
  unfold UCandidateSelect.rawScore
  rw [mean_expect, key_average P]
  rfl

theorem expect_add [Fintype X] (p : ProbComp X) (f g : X → ℝ) :
    expect p (fun x => f x + g x) = expect p f + expect p g := by
  simp [expect, mul_add, Finset.sum_add_distrib]

theorem public_le_chance (P : STU.Base PK SK C M R) (g : M × S → PK → R)
    (cap : ℕ) (A : Theorem8.Attack u PK M S C R K) :
    let e := UMultiTouch.event (tagged P) (fun m s => g (m,s)) u cap (Theorem8.encode A)
    e .candidate + e .incorrect ≤
      expect (STEventTrace.keys P.keygen u) (fun ks => chance P g ks cap A (fun _ => anyFound)) := by
  have logLaw (F : Address M (PK × C) S → K) :
      (probEvent (logged (tagged P) g F u cap (Theorem8.encode A)) anyFound).toReal =
      UCandidateSelect.rawScore (tagged P) g F u cap (Theorem8.encode A) (fun _ => anyFound) := by
    simp only [logged, UCandidateSelect.rawScore, expect, probEvent_bind_eq_tsum, tsum_fintype,
      ENNReal.toReal_sum (fun _ _ => ENNReal.mul_ne_top probOutput_ne_top probEvent_ne_top),
      ENNReal.toReal_mul]
  have h := UCandidateEvent.public_le_fixed_log (tagged P) g u cap (Theorem8.encode A)
  simp only [fixed_log_eq, logLaw] at h
  exact h.trans_eq (raw_mean P g cap A (fun _ => anyFound))

private theorem fixed_bound (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (g : M × S → PK → R) (cap qH : ℕ) (dummy : M) (A : Theorem8.Attack u PK M S C R K)
    (hf : ∀ p, Within UQueryExtraction.fCost (A p) qH)
    (skip : ∀ p, ¬ Function.Injective p → A p = pure false) :
    let e := UMultiTouch.event (tagged P) (fun m s => g (m,s)) u cap (Theorem8.encode A)
    e .candidate + e .incorrect ≤
      (expect (STEventTrace.keys P.keygen u) (fun ks => score P g ks cap dummy A) +
        (qH:ℝ)/Fintype.card M) +
      expect (STEventTrace.keys P.keygen u) (fun ks =>
        if Function.Injective (pub ks) then Survival.atTable P g ks cap else 0) := by
  apply (public_le_chance P g cap A).trans
  rw [← expect_const _ (UTwoKeys.keys_total P.keygen total u)
    ((qH:ℝ)/Fintype.card M), ← expect_add, ← expect_add]
  exact expect_le _ _ _ fun ks => conditional P g ks cap qH dummy A hf skip

theorem public_batch (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap qH : ℕ) (dummy : M) (A : Theorem8.Attack u PK M S C R K)
    (hf : ∀ p, Within UQueryExtraction.fCost (A p) qH)
    (skip : ∀ p, ¬ Function.Injective p → A p = pure false) :
    mean (fun g : M × S → PK → R =>
      let e := UMultiTouch.event (tagged P) (fun m s => g (m,s)) u cap (Theorem8.encode A)
      e .candidate + e .incorrect) ≤
    mean (fun g => expect (STEventTrace.keys P.keygen u) (fun ks => score P g ks cap dummy A)) +
      (qH:ℝ)/Fintype.card M + Survival.distinct S P u cap := by
  refine (mean_le _ _ (fun g => fixed_bound P total g cap qH dummy A hf skip)).trans ?_
  rw [UCCAAverage.mean_add, mean_add_const]
  apply add_le_add_right
  rw [mean_expect]
  apply expect_le
  intro ks
  by_cases h : Function.Injective (pub ks)
  · simp only [ite_eq_left h, Survival.risk, le_refl]
  · simp only [ite_eq_right h, mean_const, le_refl]

end
end Frodo.Security.GHS.Extract
