import SecurityProofs.Quantum.FrodoFailure
import SecurityProofs.Quantum.ExtractMarked

/-! The marked G₂ answers in extractable failure finding are precisely the
seeds causing an actual seeded FrodoPKE decryption error. The mark rate
is uniform over message addresses at fixed key and expansion table. -/
namespace Frodo.Security.ExtractableFrodoFailure
open Frodo Ietf Figure5Profile Figure5Expansion Figure5MixtureSecurity
open QuantumFrodoFailure
open SHAKEMatrix (flat)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
open private QuantumFrodoFailure.mark QuantumFrodoFailure.atom from SecurityProofs.Quantum.FrodoFailure

abbrev Answer (p : Profile) := Seed p × Field p

def markedAnswers (p : Profile) (base : Primitives) (T : Table p) (a : Bytes 16) (sk : Seed p)
    (message : X → Field p) (x : X) : Finset (Answer p) :=
  let pr := primitives p base T
  let keys := Algebraic.pkeKeygen (AlgebraicIetf.ops p pr) a sk
  Finset.univ.filter fun y => (pke p pr).decrypt keys.2 ((pke p pr).encrypt keys.1 (message x) y.1) ≠ message x

def rate (p : Profile) (T : Table p) (sk : Seed p) :=
  mean (flat (Answer p)) (fun y => if QuantumFrodoFailure.mark p T sk y.1 then (1:ℝ) else 0)

theorem rate_nonneg (p : Profile) (T : Table p) (sk : Seed p) : 0 ≤ rate p T sk :=
  Finset.sum_nonneg fun _ _ => mul_nonneg ENNReal.toReal_nonneg (ite_nonneg zero_le_one le_rfl)

theorem address_rate (p : Profile) (base : Primitives) (T : Table p) (a : Bytes 16) (sk : Seed p)
    (message : X → Field p) (x : X) :
    ((markedAnswers p base T a sk message x).card:ℝ)/Fintype.card (Answer p) = rate p T sk := by
  let S := Finset.univ.filter (fun y : Answer p => QuantumFrodoFailure.mark p T sk y.1)
  have e : markedAnswers p base T a sk message x = S := by
    ext y
    simp only [markedAnswers,S,Finset.mem_filter,Finset.mem_univ,true_and,QuantumFrodoFailure.mark,decide_eq_true_eq]
    exact table_failure_iff p base T a sk y.1 (message x)
  rw [e]
  simp only [rate,mean,flat,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,ENNReal.toReal_natCast]
  rw [←Finset.mul_sum]
  have num : (∑ y : Answer p, if QuantumFrodoFailure.mark p T sk y.1 then (1:ℝ) else 0) = S.card := by
    rw [←Finset.sum_filter]; simp [S]
  rw [num,div_eq_mul_inv,mul_comm]

/-- This average includes the failure correlation caused by reusing the
same expansion table throughout the interaction. -/
theorem mean_rate (p : Profile) (sk : Seed p) :
    mean (tableLaw p) (fun T => rate p T sk) = (tableFailureMass p).toReal := by
  unfold rate mean
  simp only [Finset.mul_sum]
  rw [Finset.sum_comm]
  have one (y : Answer p) : (∑ T, (tableLaw p T).toReal *
      ((flat (Answer p) y).toReal * (if QuantumFrodoFailure.mark p T sk y.1 then 1 else 0))) =
      (flat (Answer p) y).toReal * (tableFailureMass p).toReal := by
    rw [←QuantumFrodoFailure.atom p sk y.1]
    simp only [mean,Finset.mul_sum]
    exact Finset.sum_congr rfl fun _ _ => mul_left_comm ..
  simp only [one]
  exact const_mean _ _

open QuantumExtract.MarkedDB

/-- From one initially empty compressed G₂ database, allow ordinary reads,
operations on the visible registers and database-controlled writes (including
the result of extracting an address). Acceptance verifies an actual Frodo
encryption/decryption failure at the selected final address. -/
theorem extractable_failure {X Z : Type} [LinearOrder X] [Fintype X] [Fintype Z]
    (p : Profile) (base : Primitives) (a : Bytes 16) (sk : Seed p)
    (message : X → Field p) (q : ℕ) (ops : Table p → List (Op X (Answer p) Z))
    (budget : ∀ T, queryCount (ops T) ≤ q) (ψ : Table p → QuantumPuncture.State (X × Z))
    (unit : ∀ T, ‖ψ T‖ = 1) :
    mean (tableLaw p) (fun T => ‖finish (markedAnswers p base T a sk message)
      (run (ops T) (initial (ψ T)))‖^2) ≤ 2*(2*(q:ℝ)+1)^2*(tableFailureMass p).toReal := by
  let c := 2*(2*(q:ℝ)+1)^2
  have bound (T : Table p) := failure_bound (markedAnswers p base T a sk message)
    (rate p T sk) (rate_nonneg p T sk) (fun x => (address_rate p base T a sk message x).le)
    (ops T) (ψ T) (unit T)
  have factor (T : Table p) : 2*(2*(queryCount (ops T):ℝ)+1)^2 ≤ c := by
    unfold c
    have h : (queryCount (ops T):ℝ) ≤ q := by exact_mod_cast budget T
    gcongr
  have step := Figure5MixtureSecurity.mean_mono (tableLaw p)
    (fun T _ => (bound T).trans (mul_le_mul_of_nonneg_right (factor T) (rate_nonneg p T sk)))
  rw [mean_scale,mean_rate] at step
  exact step

theorem extractable_table4 {X Z : Type} [LinearOrder X] [Fintype X] [Fintype Z]
    (p : Profile) (base : Primitives) (a : Bytes 16) (sk : Seed p)
    (message : X → Field p) (q : ℕ) (ops : Table p → List (Op X (Answer p) Z))
    (budget : ∀ T, queryCount (ops T) ≤ q) (ψ : Table p → QuantumPuncture.State (X × Z))
    (unit : ∀ T, ‖ψ T‖ = 1) :
    mean (tableLaw p) (fun T => ‖finish (markedAnswers p base T a sk message)
      (run (ops T) (initial (ψ T)))‖^2) < 2*(2*(q:ℝ)+1)^2*table4 p := by
  exact (extractable_failure p base a sk message q ops budget ψ unit).trans_lt
    (mul_lt_mul_of_pos_left (tableFailureMass_lt p) (by positivity))

/-- The extractable one-key experiment fits the correctness term used in
the paper when at most q+qD actual random-function reads are charged. -/
theorem correctness_term {X Z : Type} [LinearOrder X] [Fintype X] [Fintype Z]
    (p : Profile) (base : Primitives) (a : Bytes 16) (sk : Seed p)
    (message : X → Field p) (q qD : ℕ) (ops : Table p → List (Op X (Answer p) Z))
    (budget : ∀ T, queryCount (ops T) ≤ q+qD) (ψ : Table p → QuantumPuncture.State (X × Z))
    (unit : ∀ T, ‖ψ T‖ = 1) :
    mean (tableLaw p) (fun T => ‖finish (markedAnswers p base T a sk message)
      (run (ops T) (initial (ψ T)))‖^2) < 10*((q:ℝ)+qD+1)^2*table4 p := by
  apply (extractable_table4 p base a sk message (q+qD) ops budget ψ unit).trans_le
  apply mul_le_mul_of_nonneg_right _ (by unfold table4; positivity)
  push_cast
  nlinarith [sq_nonneg ((q:ℝ)+qD), Nat.cast_nonneg (α:=ℝ) q, Nat.cast_nonneg (α:=ℝ) qD]

/-- The one-key extractable failure experiment satisfies the correctness
component of the amended Theorem 2 at the shared public-query budget. -/
theorem amended_correctness {X Z : Type} [LinearOrder X] [Fintype X] [Fintype Z]
    (b : QROM.Budget) (p : Profile) (base : Primitives) (a : Bytes 16) (sk : Seed p)
    (message : X → Field p) (ops : Table p → List (Op X (Answer p) Z))
    (budget : ∀ T, queryCount (ops T) ≤ b.totalQueries + b.qD)
    (ψ : Table p → QuantumPuncture.State (X × Z)) (unit : ∀ T, ‖ψ T‖ = 1)
    (hδ : (tableFailureMass p).toReal ≤ b.delta) :
    mean (tableLaw p) (fun T => ‖finish (markedAnswers p base T a sk message)
      (run (ops T) (initial (ψ T)))‖^2) ≤ QROM.correctnessLoss b := by
  apply (extractable_failure p base a sk message (b.totalQueries + b.qD) ops budget ψ unit).trans
  unfold QROM.correctnessLoss
  push_cast
  apply mul_le_mul _ hδ ENNReal.toReal_nonneg (by positivity)
  nlinarith [sq_nonneg ((b.totalQueries:ℝ)+b.qD), Nat.cast_nonneg (α:=ℝ) b.totalQueries,
    Nat.cast_nonneg (α:=ℝ) b.qD]

end
end Frodo.Security.ExtractableFrodoFailure
