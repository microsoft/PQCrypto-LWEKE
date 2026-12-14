import SecurityProofs.Quantum.GHS5.Failure

/-! The quantum GHS reduction stopped at the correlated monitor event.
This endpoint allows the Frodo LWE hybrids to act on an acceptance
probability, before taking the difference between the two IND branches.
The simulator, schedule and amplification procedure are unchanged. -/
namespace Frodo.Security.GHSFrodo
open QuantumPuncture Rewind
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 500000
set_option maxRecDepth 5000
set_option synthInstance.maxSize 3000

section
open Finset
open private Trial.controlled from SecurityProofs.Quantum.RewindTransfer
variable {I J M T : Type} [Fintype I] [Fintype T]

/-- Average the common-reference estimate before doing any IND comparison. -/
private theorem event_transfer (w : T → ℝ) (hw : ∀ t, 0 ≤ w t) (A : T → Trial I J M)
    (d : ℕ) (depth : ∀ t, (A t).probes.length ≤ d)
    (g : ℝ → ℝ) (C : ℝ)
    (low : ∀ p : ℝ, 0 ≤ p → p ≤ 1 → min (1/2) (d*p) ≤ C*g p) :
    avg w (fun t => (A t).gap) ≤ C * avg w (fun t => (A t).test g (A t).tape) := by
  unfold avg
  rw [mul_sum]
  apply sum_le_sum
  intro t _
  rw [mul_left_comm]
  exact mul_le_mul_of_nonneg_left (Trial.controlled (A t) (depth t) g C low) (hw t)

private theorem event_rates (w : T → ℝ) (hw : ∀ t, 0 ≤ w t) (A : T → Trial I J M)
    (d L : ℕ) (depth : ∀ t, (A t).probes.length ≤ d) (hL : 0 < L) (size : 2*d ≤ L^2) :
    avg w (fun t => (A t).gap) ≤
      min ((d:ℝ) * avg w (fun t => (A t).test id (A t).tape))
          (2 * avg w (fun t => (A t).test (RewindAmplify.success L) (A t).tape)) := by
  apply le_min
  · exact event_transfer w hw A d depth id d (fun _ _ _ => min_le_right _ _)
  · apply event_transfer w hw A d depth (RewindAmplify.success L) 2
    intro p hp hp'
    have k : 2 * (d:ℝ) ≤ (L:ℝ)^2 := by exact_mod_cast size
    have h := (RewindAmplify.success_bounds L hL (2*d) k p hp hp').1
    rcases le_total 1 (2*(d:ℝ)*p) with e | e
    · rw [min_eq_left e] at h
      apply (min_le_left _ _).trans
      linarith
    · rw [min_eq_right e] at h
      apply (min_le_right _ _).trans
      linarith

end

section
open Frodo SHAKEMatrix Serial Public
attribute [local instance 2000] Classical.typeDecidableEq
variable {Z J PK M S R C K : Type} [Fintype Z] [Fintype J] [Fintype PK]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype R] [Nonempty R]
  [Fintype C] [Fintype K] [Nonempty K] [LinearOrder (Frame.Address PK M S)]

/-- A fixed public grouping identifies each score with the actual
acceptance probability when the candidate vector is encrypted. -/
private theorem event_parallel (F : Fallback (Input J PK M R S C K)) (keys : PMF (J → PK))
    (enc : Encrypt PK M R C) (A : Controller Z J PK M S R C K) (B : Batch.Grouping A)
    (d L : ℕ) (hL : 0 < L) (size : 2*d ≤ L^2)
    (depth : ∀ pk s k ct, (B.groups pk s k ct).length ≤ d) :
    let ν := flat (Coins J PK M C S K)
    |Serial.experiment F keys enc A true - Serial.experiment F keys enc A false| / 2 ≤
      ((Fintype.card J).choose 2:ℝ) / (Fintype.card M * (Fintype.card S:ℝ)) / 2 +
      min ((d:ℝ) * Hybrid.win (branch keys enc (adversary B.simulation ν .once) true))
          (2 * Hybrid.win (branch keys enc (adversary B.simulation ν (.amplified L hL)) true)) := by
  intro ν
  rw [correlated keys ν (B.programs enc) .once,
    correlated keys ν (B.programs enc) (.amplified L hL)]
  apply (Serial.compare F keys enc A).trans
  apply add_le_add le_rfl
  simp_rw [← B.gap_eq enc]
  refine event_rates (weight keys ν) (fun _ => ENNReal.toReal_nonneg)
    (B.programs enc).trial d L ?_ hL size
  intro t
  simp only [Programs.trial, view, Batch.Grouping.simulation, List.length_map]
  exact depth ..

open private Online.Adversary.small Online.Adversary.overhead_eq
  from SecurityProofs.Quantum.RewindTheorem
variable {enc : Encrypt PK M R C} {u c : ℕ} [NeZero u] [NeZero c]

private theorem event_online (A : Online.Adversary Z (Fin u × Fin c) S K enc)
    (keys : PMF (Fin u → PK)) (z : R) (qG q L : ℕ) (hL : 0 < L) (size : 2*q ≤ L^2)
    (queries : ∀ pk, (A.circuit pk).queries ≤ q)
    (gCount : ∀ pk, (A.circuit pk).gCount ≤ qG)
    (fit : u*c ≤ Fintype.card M * Fintype.card S) (large : 4 ≤ Fintype.card R) :
    A.advantage (slotKeys c keys) z ≤ Online.Adversary.overhead (Fin u × Fin c) M S R qG +
      min ((q:ℝ) * Hybrid.win (branch (slotKeys c keys) enc (A.reduction A.serial .once) true))
          (2 * Hybrid.win (branch (slotKeys c keys) enc
            (A.reduction A.serial (.amplified L hL)) true)) := by
  have reads := A.reads (slotKeys c keys) z qG gCount
    (by simpa only [Fintype.card_prod,Fintype.card_fin] using fit) (Online.Adversary.small large)
  unfold Online.Adversary.advantage
  rw [A.accept_eq,A.accept_eq,Online.Adversary.overhead_eq,add_assoc]
  apply (Physical.goodPart_gap (slotKeys c keys) A.physical (A.game z) _ reads).trans
  apply add_le_add le_rfl
  refine event_parallel (A.game z) (slotKeys c keys) enc (Physical.compile A.physical)
    A.serial q L hL size ?_
  intro pk s k ct
  simp only [Online.Adversary.serial,List.length_map,A.count]
  exact queries pk

end

open GHS5 Figure5MixtureSecurity
variable {PK SK M R C S K Z : Type} {u c : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]
  [Fintype SK] [Fintype C] [Fintype K] [Nonempty S] [Nonempty K]
  [NeZero u] [NeZero c] [Nonempty PK] [Nonempty C] [Nonempty Z]

/-- The statistical overhead is unchanged. The two terms refer to
ordinary and amplified detection of an actual encrypted message. -/
def eventCost (enc : PK → M → R → C) (keys : PMF (Fin u → PK))
    (B : CPA.Adversary u c PK M R C S K Z) (ps : List CPA.Phase)
    (rounds L : ℕ) (pos : 0 < L) : ℝ :=
  let E := Compile.online enc B ps
  let q := 2*rounds
  Online.Adversary.overhead (Slot u c) M S R rounds +
    min ((q:ℝ) * Hybrid.win (Public.branch (Public.slotKeys c keys) enc
          (E.reduction E.serial .once) true))
        (2 * Hybrid.win (Public.branch (Public.slotKeys c keys) enc
          (E.reduction E.serial (.amplified L pos)) true))

private theorem event_cpa (enc : PK → M → R → C) (B : CPA.Adversary u c PK M R C S K Z)
    (g h d : ℕ) (cap : B.Bounded g h d)
    (fit : u*c ≤ Fintype.card M * Fintype.card S) (large : 4 ≤ Fintype.card R) :
    ∃ ps : List CPA.Phase,
      (∀ pk, ((Compile.online enc B ps).circuit pk).queries = 2*(g+h)) ∧
      ∀ (keys : PMF (Keys u PK SK)) (z : R)
      (L : ℕ) (pos : 0 < L) (_ : 4*(g+h) ≤ L^2),
      cpa enc keys z B ≤ eventCost enc (keys.map pub) B ps (g+h) L pos := by
  obtain ⟨ps,counts,same⟩ := Compile.compile_cpa enc B g h d cap
  refine ⟨ps,fun pk => (counts pk).1,?_⟩
  intro keys z L pos size
  rw [same keys z]
  exact event_online (Compile.online enc B ps) (keys.map pub) z (g+h) (2*(g+h)) L pos
    (by omega) (fun pk => (counts pk).1.le) (fun pk => (counts pk).2.le) fit large

/-- GHS explicit rejection, excluding a challenge under the same user.
The schedule is fixed before the key law and amplification length. -/
theorem event_correctness_user_counted (P : STU.Base PK SK C M R) (A : Adversary u c PK M R C S K Z)
    (g h d : ℕ) (cap : A.Bounded g h d)
    (fit : u*c ≤ Fintype.card M * Fintype.card S) (large : 4 ≤ Fintype.card R) :
    ∃ ps : List CPA.Phase,
      (∀ pk, ((Compile.online P.enc A.screen.toCPA ps).circuit pk).queries = 2*(g+h+d)) ∧
      ∀ (keys : PMF (Keys u PK SK)) (z : R)
      (δ ε : ℝ) (_ : mean keys (worst P) ≤ δ) (_ : 0 ≤ ε) (_ : ε ≤ 1) (_ : SpreadOn P keys ε)
      (L : ℕ) (pos : 0 < L) (_ : 4*(g+h+d) ≤ L^2),
      cca P keys z A false ≤ eventCost P.enc (keys.map pub) A.screen.toCPA ps (g+h+d) L pos +
        failurePrice g d δ ε (tau u c S) + jointPrice ε g d (tau u c S) + collision keys / 2 := by
  obtain ⟨ps,counts,result⟩ := event_cpa (SK:=SK) P.enc A.screen.toCPA g (h+d) d
    (A.screen.toCPA_bounded g h d (A.screen_bounded cap)) fit large
  rw [← Nat.add_assoc] at counts
  refine ⟨ps,counts,?_⟩
  intro keys z δ ε avg lo hi spread L pos size
  have bound := result keys z L pos (by omega)
  rw [← Nat.add_assoc] at bound
  exact (theorem5_correctness_user P keys z A g h d cap δ ε avg lo hi spread).trans
    (add_le_add (add_le_add (add_le_add bound le_rfl) le_rfl) le_rfl)

end
end Frodo.Security.GHSFrodo
