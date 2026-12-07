import SecurityProofs.Quantum.DecapSequenceGrowthBound
import SecurityProofs.Quantum.DecapUniform

/-! Compressing an ordinary state makes the failure of a plaintext recovered
from a stored Frodo answer a database-basis event. A first failure can be
retained in an absorbing classical output sector. Orthogonal branches are
combined in squared norm, so querying a previously accepted request does
not incur a fresh correctness charge. -/
namespace Frodo.Security.QuantumDecapInstrument.FirstFailure
open Frodo Figure5Profile QuantumExtract QuantumPuncture SelectedMarked
open Sequence Sequence.Growth Figure5Expansion ExtractableFrodoFailure
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 2000
set_option maxHeartbeats 800000
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

def stateMark (B : X → Finset Y) (v : Ket X Y Z) := mark B (compress v)

def ltwo {ι : Type} [Fintype ι] (v : ι → ℝ) : ℝ := Real.sqrt (∑ i, v i ^ 2)

theorem ltwo_sq {ι : Type} [Fintype ι] (v : ι → ℝ) : ltwo v ^ 2 = ∑ i, v i ^ 2 :=
  Real.sq_sqrt (Finset.sum_nonneg (fun _ _ => sq_nonneg _))

private theorem ltwo_norm {ι : Type} [Fintype ι] (v : ι → ℝ) :
    ltwo v = ‖((WithLp.equiv 2 _).symm v : EuclideanSpace ℝ ι)‖ := by
  apply (sq_eq_sq₀ (Real.sqrt_nonneg _) (norm_nonneg _)).mp
  change ltwo v ^ 2 = _
  rw [ltwo_sq,PiLp.norm_sq_eq_of_L2 (fun _ : ι => ℝ)]
  simp

theorem ltwo_bound {ι : Type} [Fintype ι] (h a n : ι → ℝ) (d : ℝ) (hd : 0≤d)
    (hn : ∀ i, 0≤h i) (each : ∀ i, h i ≤ a i+d*n i) :
    ltwo h ≤ ltwo a + d*ltwo n := by
  let A : EuclideanSpace ℝ ι := (WithLp.equiv 2 _).symm a
  let N : EuclideanSpace ℝ ι := (WithLp.equiv 2 _).symm n
  have b : ltwo h ≤ ‖A + d • N‖ := by
    apply (sq_le_sq₀ (Real.sqrt_nonneg _) (norm_nonneg _)).mp
    change ltwo h ^ 2 ≤ _
    rw [ltwo_sq,PiLp.norm_sq_eq_of_L2 (fun _ : ι => ℝ)]
    apply Finset.sum_le_sum
    intro i _
    change h i ^ 2 ≤ ‖a i + d*n i‖ ^ 2
    rw [Real.norm_eq_abs,sq_abs]
    exact pow_le_pow_left₀ (hn i) (each i) 2
  apply b.trans
  rw [ltwo_norm a,ltwo_norm n]
  simpa [A,N,norm_smul,Real.norm_eq_abs,abs_of_nonneg hd] using norm_add_le A (d • N)

theorem sqrt_sum_bound {ι : Type} [Fintype ι] (law a n : ι → ℝ) (d : ℝ) (hd : 0≤d)
    (nn : ∀ i, 0≤law i) (each : ∀ i, Real.sqrt (law i) ≤ a i+d*n i) :
    Real.sqrt (∑ i, law i) ≤ ltwo a + d*ltwo n := by
  simpa only [ltwo,Real.sq_sqrt (nn _)] using
    ltwo_bound (fun i => Real.sqrt (law i)) a n d hd (fun _ => Real.sqrt_nonneg _) each

def restrict {ι : Type} (label : DB X Y → Z → ι) (i : ι) (v : Amplitudes X Y Z) :
    Amplitudes X Y Z := fun db z => if label db z = i then v db z else 0

theorem restrict_weight {ι : Type} [Fintype ι] (label : DB X Y → Z → ι) (v : Amplitudes X Y Z) :
    (∑ i, bornWeight (restrict label i v)) = bornWeight v := by
  unfold bornWeight
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl; intro z _
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl; intro db _
  simp [restrict,apply_ite]

theorem restrict_mark {ι : Type} [Fintype ι] (label : DB X Y → Z → ι) (v : Amplitudes X Y Z) (B : X → Finset Y) :
    ltwo (fun i => mark B (restrict label i v)) = mark B v := by
  have eq (i : ι) : markedAmplitudes B (restrict label i v) = restrict label i (markedAmplitudes B v) := by
    funext db z; simp only [restrict,markedAmplitudes]; split <;> split <;> rfl
  have pos (w : Amplitudes X Y Z) : 0 ≤ bornWeight w := by unfold bornWeight; positivity
  simp only [ltwo,mark,magnitude,eq,Real.sq_sqrt (pos _),restrict_weight]

open private QuantumExtractDecaps.first_mem from SecurityProofs.Quantum.ExtractDecaps
open private wrong_mark from SecurityProofs.Quantum.DecapInstrumentFailure

theorem selected_wrong (pr : Ietf.Primitives) (r : Request p X) (db : DB X (G2Answer p)) (x : X)
    (sel : extraction (targetFiber pr r) db = some x) (away : x ≠ secretAddress pr r) :
    wrong pr r (some x) db := by
  have mem := (Finset.mem_filter.mp (QuantumExtractDecaps.first_mem _ _ sel)).2
  cases val : db x with
  | none => simp [val,inFiber] at mem
  | some y =>
    cases read : decode r x with
    | none => simp [val,inFiber,targetFiber,decapFiber,read] at mem
    | some m =>
      have enc : (pke p pr).encrypt r.pk m y.1 = r.ct.1 := by
        simpa [val,inFiber,targetFiber,decapFiber,read] using mem
      refine ⟨x,m,y,rfl,read,val,enc,?_⟩
      rw [enc]
      intro correct
      apply away
      exact (at_decode r read).symm.trans (congrArg r.atMessage correct.symm)

theorem stored_witness (p : Profile) (base : Ietf.Primitives) (T : Table p) (a : Ietf.Bytes 16)
    (sk : Seed p) (r : Request p X) (key : honestKey p base T a sk r)
    (db : DB X (G2Answer p)) (x : X) (sel : extraction (targetFiber (primitives p base T) r) db = some x)
    (away : x ≠ secretAddress (primitives p base T) r) :
    inFiber (marks p base T a sk x) (db x) :=
  wrong_mark p base T a sk r key x db (selected_wrong _ _ _ _ sel away)

end
end Frodo.Security.QuantumDecapInstrument.FirstFailure
