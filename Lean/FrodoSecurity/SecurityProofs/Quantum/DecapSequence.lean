import SecurityProofs.Quantum.DecapInstrumentBound
import SecurityProofs.Quantum.DecapLookup

/-! Sequential recorded decapsulation on one quantum oracle. The input and
output retain the same ordinary-basis table register. Each request appends
fresh extractor and response wires to the visible workspace. Those wires are
available when specifying later request controls. -/
namespace Frodo.Security.QuantumDecapInstrument.Sequence
open Frodo Figure5Profile QuantumExtract QuantumPuncture
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 2000
set_option maxHeartbeats 800000
variable {X Y Z K : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z] [Fintype K]

abbrev Ket (X Y Z : Type) [Fintype X] [Fintype Y] [Fintype Z] := State (Z × DB X Y)
abbrev Next (X Z K : Type) := Z × Option X × K

def amplitude (v : Ket X Y Z) : Amplitudes X Y Z := fun db z => v (z,db)

theorem weight (v : Ket X Y Z) : bornWeight (amplitude v) = ‖v‖^2 := by
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Z × DB X Y => ℂ),Fintype.sum_prod_type]
  rfl

theorem change_twice (xs : List X) (v : Amplitudes X Y Z) : basisChange xs (basisChange xs v) = v := by
  induction xs with
  | nil => rfl
  | cons x xs ih => rw [basisChange,basisChange,basisChange_switch,switch_twice,ih]

theorem change_sub (xs : List X) (u v : Amplitudes X Y Z) :
    basisChange xs (u-v)=basisChange xs u-basisChange xs v := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    funext db z
    simp only [basisChange,ih,switch,Pi.sub_apply,mul_sub,Finset.sum_sub_distrib]

def compress (v : Ket X Y Z) : Amplitudes X Y Z := basisChange Finset.univ.toList (amplitude v)

theorem compress_weight (v : Ket X Y Z) : bornWeight (compress v) = ‖v‖^2 := by
  rw [← weight]
  unfold bornWeight compress
  simp only [marginal]

theorem compress_sub (u v : Ket X Y Z) : compress (u-v) = compress u-compress v :=
  change_sub _ _ _

private def reorder : Registers X Y Z K ≃ (Next X Z K × DB X Y) where
  toFun := fun ⟨z,t,db,k⟩ => ((z,t,k),db)
  invFun := fun ⟨⟨z,t,k⟩,db⟩ => (z,t,db,k)
  left_inv _ := rfl
  right_inv _ := rfl

def appendReply (S : Z → X → Finset Y) (key : Z → Option X → DB X Y → K) (v : Ket X Y Z) :
    Ket X Y (Next X Z K) :=
  LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ reorder (writeKey (decompressed S (compress v)) key)

theorem append_norm (S : Z → X → Finset Y) (key : Z → Option X → DB X Y → K) (v : Ket X Y Z) :
    ‖appendReply S key v‖=‖v‖ := by
  unfold appendReply
  rw [LinearIsometryEquiv.norm_map]
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [write_norm_sq,spectral_total,compress_weight]

private theorem record_sub (S : Z → X → Finset Y) (t : Option X) (u v : Amplitudes X Y Z) :
    recordBranch S (u-v) t=recordBranch S u t-recordBranch S v t := by
  funext db z
  by_cases h : extraction (S z) db=t <;> simp [recordBranch,h]

theorem append_sub (S : Z → X → Finset Y) (key : Z → Option X → DB X Y → K) (u v : Ket X Y Z) :
    appendReply S key (u-v) = appendReply S key u-appendReply S key v := by
  unfold appendReply
  rw [←map_sub]
  congr 1
  ext ⟨z,t,db,k⟩
  simp only [compress_sub,decompressed,record_sub,change_sub]
  by_cases h : k=key z t db <;> simp [writeKey,h,decompressed,record_sub,change_sub]

def step (sim : Bool) (pr : Ietf.Primitives) (r : Z → Request p X) (v : Ket X (G2Answer p) Z) :
    Ket X (G2Answer p) (Next X Z (Field p)) :=
  appendReply (fun z => targetFiber pr (r z))
    (fun z t db => if sim then simulatedReply pr (r z) t db else realReply pr (r z) db) v

theorem step_norm (sim : Bool) (pr : Ietf.Primitives) (r : Z → Request p X) (v : Ket X (G2Answer p) Z) :
    ‖step sim pr r v‖=‖v‖ := append_norm .. 

theorem step_dist (sim : Bool) (pr : Ietf.Primitives) (r : Z → Request p X) (u v : Ket X (G2Answer p) Z) :
    ‖step sim pr r u-step sim pr r v‖=‖u-v‖ := by rw [step,step,←append_sub,append_norm]

def failingMass (pr : Ietf.Primitives) (r : Z → Request p X) (v : Ket X (G2Answer p) Z) : ℝ :=
  spectralMass (decompressed (fun z => targetFiber pr (r z)) (compress v)) (fun z => wrong pr (r z))

theorem step_gap (pr : Ietf.Primitives) (r : Z → Request p X) (ε : ℝ)
    (cap : ∀ z x, ((targetFiber pr (r z) x).card:ℝ)/Fintype.card (G2Answer p) ≤ ε)
    (v : Ket X (G2Answer p) Z) (unit : ‖v‖=1) :
    ‖step false pr r v-step true pr r v‖ ≤ Real.sqrt (2*(2*ε+failingMass pr r v)) := by
  unfold step appendReply
  simp only [Bool.false_eq_true,if_false,if_true,← map_sub,LinearIsometryEquiv.norm_map]
  apply Real.le_sqrt_of_sq_le
  have h := recorded_fiber_bound pr r (compress v) ε cap
  simpa only [compress_weight,unit,one_pow,mul_one] using! h

end
end Frodo.Security.QuantumDecapInstrument.Sequence
