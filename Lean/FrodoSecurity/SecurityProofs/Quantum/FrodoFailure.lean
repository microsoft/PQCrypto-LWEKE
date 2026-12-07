import SecurityProofs.Quantum.SearchOracle
import SecurityProofs.Figure5.IdealExpansionCCA

/-! Find a failing FrodoPKE plaintext by ordinary coherent queries to the
encryption-coin oracle. One fixed expansion table serves all encryptions
including the measured query. The circuit may depend on that entire table.
A classical-key multi-user tightness assertion is not needed here. -/
namespace Frodo.Security.QuantumFrodoFailure
open Frodo Ietf QROM Figure5Profile Figure5Expansion AdaptiveNoise
open Figure5MixtureSecurity (mean)
open SHAKEMatrix (flat)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
open private Figure5Expansion.mean_test from SecurityProofs.Figure5.ExpansionCorrectness
variable {X W : Type} [Fintype X] [Fintype W] {w : ℕ}

private def mark (p : Profile) (T : Table p) (sk se : Seed p) : Bool :=
  decide (noiseBad p (readSlots p .key (T .key sk)) (readSlots p .enc (T .enc se)))

private theorem atom (p : Profile) (sk se : Seed p) :
    mean (tableLaw p) (fun T => if mark p T sk se then 1 else 0) = (tableFailureMass p).toReal := by
  rw [Figure5Expansion.mean_test]
  apply congrArg ENNReal.toReal
  refine Eq.trans ?_ (bad_mass p sk se)
  apply congrArg (fun test => ((tableLaw p).map test) true)
  funext T
  apply decide_eq_decide.mpr
  rfl

def fails (p : Profile) (base : Primitives) (T : Table p) (a : Bytes 16) (sk : Seed p)
    (message : X → Field p) (seed : Word w → Seed p) (x : X) (y : Word w) : Bool :=
  let pr := primitives p base T
  let keys := Algebraic.pkeKeygen (AlgebraicIetf.ops p pr) a sk
  decide ((pke p pr).decrypt keys.2 ((pke p pr).encrypt keys.1 (message x) (seed y)) ≠ message x)

private theorem fails_eq (p : Profile) (base : Primitives) (T : Table p) (a : Bytes 16) (sk : Seed p)
    (message : X → Field p) (seed : Word w → Seed p) (x : X) (y : Word w) :
    fails p base T a sk message seed x y = mark p T sk (seed y) :=
  decide_eq_decide.mpr (table_failure_iff p base T a sk (seed y) (message x))

/-- A query returns its full output word (which may contain the prekey in
addition to the seed). The searching circuit can depend on the entire fixed
expansion table and can use arbitrary final basis readout. Counts ordinary
coherent calls to the random function; no extraction oracle is supplied. -/
theorem find_failing_plaintext (p : Profile) (base : Primitives) (a : Bytes 16) (sk : Seed p)
    (message : X → Field p) (seed : Word w → Seed p) (q : ℕ)
    (gates : Table p → List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w)) (budget : ∀ T, (gates T).length ≤ q)
    (U : Table p → Ket X W w ≃ₗᵢ[ℂ] Ket X W w) (out : Table p → Basis X W w → X)
    (v : Table p → Ket X W w) (unit : ∀ T, ‖v T‖ = 1) :
    mean (tableLaw p) (fun T => mean (randomTable X w) fun h =>
      QuantumSearchOracle.failure (fails p base T a sk message seed) h (out T) (U T (run h (gates T) (v T))))
      ≤ (2*(q:ℝ)+1)^2*(tableFailureMass p).toReal := by
  let risk := fun T => mean (flat (Word w)) (fun y => if mark p T sk (seed y) then 1 else (0:ℝ))
  have fixed (T : Table p) := QuantumSearchOracle.find_failure (fails p base T a sk message seed) (risk T)
    (fun x => by simp only [fails_eq]; rfl) (gates T) (U T) (out T) (v T) (unit T)
  have bound (T : Table p) : (2*((gates T).length:ℝ)+1)^2 * risk T ≤ (2*(q:ℝ)+1)^2 * risk T := by
    have nr : 0 ≤ risk T := Finset.sum_nonneg fun i _ => mul_nonneg ENNReal.toReal_nonneg (show 0 ≤ (if mark p T sk (seed i) then (1:ℝ) else 0) by split <;> norm_num)
    apply mul_le_mul_of_nonneg_right _ nr
    apply (sq_le_sq₀ (by positivity) (by positivity)).mpr
    have h : ((gates T).length:ℝ) ≤ q := by exact_mod_cast budget T
    linarith
  refine (Figure5MixtureSecurity.mean_mono (tableLaw p) fun T _ => (fixed T).trans (bound T)).trans_eq ?_
  rw [Figure5MixtureSecurity.mean_scale]
  congr 1
  unfold risk mean
  simp only [Finset.mul_sum]
  rw [Finset.sum_comm]
  have swap (y : Word w) : (∑ T, (tableLaw p T).toReal *
      ((flat (Word w) y).toReal * (if mark p T sk (seed y) then 1 else 0))) =
      (flat (Word w) y).toReal * (tableFailureMass p).toReal := by
    rw [←atom p sk (seed y)]
    simp only [mean,Finset.mul_sum]
    exact Finset.sum_congr rfl fun _ _ => mul_left_comm ..
  simp only [swap]
  exact Figure5MixtureSecurity.const_mean _ _

/-- Table 4's three strict failure bounds at the actual seeded algebraic
encryption and decryption entry points for each of the twelve profiles. -/
theorem table4_bound (p : Profile) (base : Primitives) (a : Bytes 16) (sk : Seed p)
    (message : X → Field p) (seed : Word w → Seed p) (q : ℕ)
    (gates : Table p → List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w)) (budget : ∀ T, (gates T).length ≤ q)
    (U : Table p → Ket X W w ≃ₗᵢ[ℂ] Ket X W w) (out : Table p → Basis X W w → X)
    (v : Table p → Ket X W w) (unit : ∀ T, ‖v T‖ = 1) :
    mean (tableLaw p) (fun T => mean (randomTable X w) fun h =>
      QuantumSearchOracle.failure (fails p base T a sk message seed) h (out T) (U T (run h (gates T) (v T))))
      < (2*(q:ℝ)+1)^2*table4 p :=
  (find_failing_plaintext p base a sk message seed q gates budget U out v unit).trans_lt
    (mul_lt_mul_of_pos_left (tableFailureMass_lt p) (by positivity))

end
end Frodo.Security.QuantumFrodoFailure
