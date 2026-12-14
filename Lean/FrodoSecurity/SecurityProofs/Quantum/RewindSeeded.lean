import SecurityProofs.Quantum.RewindTheorem
import SecurityProofs.Quantum.RewindWork
import SecurityProofs.Quantum.RewindMonitorDegree
import SecurityProofs.Quantum.RewindReplace
import SecurityProofs.Quantum.RewindScoreDegree

/-! Finite-seed implementation and per-run resource bounds for the adaptive reduction. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Online
open QuantumChallengeCell Finset
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 135000
set_option maxRecDepth 5000
set_option synthInstance.maxSize 2000
set_option pp.maxSteps 350
open Rewind.Frame (Address Target undo tag)
open Serial (Call Basis Coins Table Input)
open Public (Encrypt)
open QuantumDecapInstrument.Sequence (Port)
variable {Z J PK M S R C K : Type} [Fintype Z] [Fintype J] [Fintype PK]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype R] [Nonempty R]
  [Fintype C] [Fintype K] [Nonempty K] [LinearOrder (Address PK M S)]
attribute [local instance 2000] Classical.typeDecidableEq

open QuantumLimitedTables SHAKEMatrix
namespace Adversary
variable {enc : Encrypt PK M R C} (A : Adversary Z J S K enc)
  (B : Batch.Grouping (Physical.compile A.physical))

private theorem hit_valid {I : Type} [Fintype I] (P : Public.Plan I J M) (m : J → M) :
    0 ≤ find (P.steps m) P.input ∧ find (P.steps m) P.input ≤ 1 := by
  constructor
  · exact sum_nonneg fun _ _ => firstHit_nonneg ..
  · exact (le_add_of_nonneg_right (sq_nonneg _)).trans_eq
      ((mass_conservation _ _).trans (by rw [P.unit, one_pow]))

def seeds (q : ℕ) : Public.Mode → ℕ
  | .once => 4*q
  | .amplified L _ => (2*L-1)*(4*q)

theorem score_degree (q : ℕ) (queries : ∀ pk, (A.circuit pk).queries ≤ q)
    (mode : Public.Mode) (pk : J → PK) (s : J → S) (k : J → K) (ct : J → C) (m : J → M) :
    Local (Patch.Address PK M C S) K (seeds q mode)
      (fun f => (mode.score (find ((B.simulation pk s (f,k) ct).steps m)
        (B.simulation pk s (f,k) ct).input) : ℂ)) := by
  let gs := B.groups pk s k ct
  let P := fun f => B.simulation pk s (f,k) ct
  have size : gs.flatten.length ≤ q := by
    rw [show gs.flatten = _ from B.flatten pk s k ct]
    exact (A.count pk s k ct).trans_le (queries pk)
  let p := fun f => find ((P f).steps m) (P f).input
  let U := Physical.compile A.physical pk s k ct
  have deg : Local (Patch.Address PK M C S) K (4*q) (fun f => (p f : ℂ)) :=
    widen (Degree.find pk s gs m U.accept (RewindAmplify.prepared U.prepare U.start))
      (Nat.mul_le_mul_left _ size)
  cases mode with
  | once => exact deg
  | amplified L hL => exact Degree.success L _ p (fun f => hit_valid (P f) m) deg

variable {𝔽 : Type} [Field 𝔽] [Fintype 𝔽]

/-- Draw coefficients once and evaluate the same polynomial throughout
the forward passes, the inverse passes and all reflections. -/
def limited (code : Patch.Address PK M C S ↪ 𝔽) (decode : 𝔽 → K)
    (q : ℕ) (mode : Public.Mode) :=
  Public.adversary B.simulation
    (Degree.seeded (Degree.polynomial code decode (seeds q mode))) mode

theorem seeded_eq (keys : PMF (J → PK)) (code : Patch.Address PK M C S ↪ 𝔽)
    (decode : 𝔽 → K) (balanced : (flat 𝔽).map decode = flat K)
    (q : ℕ) (queries : ∀ pk, (A.circuit pk).queries ≤ q) (mode : Public.Mode) :
    Public.advantage keys enc (A.reduction B mode) =
      Public.advantage keys enc (A.limited B code decode q mode) :=
  by
    unfold reduction limited
    refine Degree.advantage_eq keys enc B.simulation mode
      (Degree.polynomial code decode (seeds q mode)) (seeds q mode) ?_ ?_
    · exact Degree.polynomial_marginals code decode balanced (seeds q mode)
    · exact A.score_degree B q queries mode

open Public.Work

/-- The worst-case candidate bound uses the actual slot occupancy.
The total number of slots also bounds that occupancy. -/
theorem work (q d L : ℕ) (queries : ∀ pk, (A.circuit pk).queries ≤ q)
    (depth : ∀ pk s k ct, (B.groups pk s k ct).length ≤ d)
    (pk : J → PK) (s : J → S) (w : Coins J PK M C S K) (ct : J → C) (j : Fin L) :
    let P := B.simulation pk s w ct
    charge (trace j.val) (price P 0 0 Probe.cost 0 0) ≤ (2*L-1)*2*(q*occupancy pk s) ∧
    charge (trace j.val) (price P 0 0 (fun _ => 1) 0 0) ≤ (2*L-1)*2*d ∧
    occupancy pk s ≤ Fintype.card J := by
  intro P
  have h := resources_fin P j
  have budgetBound : budget P.probes ≤ q*occupancy pk s := by
    rw [show budget P.probes = _ from B.budget_eq pk s w ct]
    exact Nat.mul_le_mul_right _ ((A.count pk s w.2 ct).trans_le (queries pk))
  have len : P.probes.length ≤ d := by
    simp only [P,Batch.Grouping.simulation,List.length_map]
    exact depth ..
  exact ⟨h.2.2.1.trans (Nat.mul_le_mul_left _ budgetBound),
    h.2.2.2.trans (Nat.mul_le_mul_left _ len), Finset.sup_le fun _ _ => Finset.card_le_univ _⟩

variable {u c : ℕ} [NeZero u] [NeZero c]

/-- The multi-user bound with a finite number of random field elements
and ordinary sequential encryption requests. -/
theorem adaptive_seeded (A : Adversary Z (Fin u × Fin c) S K enc) (keys : PMF (Fin u → PK))
    (z : R) (B : Batch.Grouping (Physical.compile A.physical))
    (code : Patch.Address PK M C S ↪ 𝔽) (decode : 𝔽 → K)
    (balanced : (flat 𝔽).map decode = flat K)
    (qG q d L : ℕ) (hL : 0 < L) (size : 2*d ≤ L^2)
    (queries : ∀ pk, (A.circuit pk).queries ≤ q)
    (gCount : ∀ pk, (A.circuit pk).gCount ≤ qG)
    (depth : ∀ pk s k ct, (B.groups pk s k ct).length ≤ d)
    (fit : u*c ≤ Fintype.card M * Fintype.card S) (large : 4 ≤ Fintype.card R) :
    A.advantage (Public.slotKeys c keys) z ≤ overhead (Fin u × Fin c) M S R qG +
      min (2*d*LeftRight.advantage keys enc (A.limited B code decode q .once) +
            8*d*(q*Public.tau (Fin u × Fin c) S) / Fintype.card M)
          (4*LeftRight.advantage keys enc (A.limited B code decode q (.amplified L hL)) +
            16*((4*(L:ℝ)^2-1)/3)*(q*Public.tau (Fin u × Fin c) S) / Fintype.card M) := by
  have h := A.adaptive keys z B qG q d L hL size queries gCount depth fit large
  have same (mode : Public.Mode) : LeftRight.advantage keys enc (A.reduction B mode) =
      LeftRight.advantage keys enc (A.limited B code decode q mode) := by
    rw [← LeftRight.advantage_eq, ← LeftRight.advantage_eq]
    exact A.seeded_eq B _ code decode balanced q queries mode
  rw [same,same] at h
  exact h

end Adversary

end
end Frodo.Security.QuantumPuncture.Rewind.Online
