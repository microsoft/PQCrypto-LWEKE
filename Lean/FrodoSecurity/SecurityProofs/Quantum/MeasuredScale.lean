import SecurityProofs.Quantum.ClassicalDecapTree

/-! Homogeneity of the measured adaptive game on unnormalized branch kets. -/
namespace Frodo.Security.QuantumDecapInstrument.Measured
open Frodo Figure5Profile QuantumExtract QuantumPuncture Sequence
open Frodo.KEM (Profile)
open scoped Classical
open private Sequence.atTable from SecurityProofs.Quantum.DecapCircuit
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 500000
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z] {p : Profile}

private theorem change_smul (xs : List X) (c : ℂ) (v : Amplitudes X Y Z) :
    basisChange xs (c • v) = c • basisChange xs v := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    funext db z
    simp only [basisChange,ih,switch,Pi.smul_apply,smul_eq_mul,Finset.mul_sum]
    exact Finset.sum_congr rfl fun o _ => mul_left_comm ..

private theorem record_scale (S : Z → X → Finset Y) (t : Option X) (c : ℂ) (v : Amplitudes X Y Z) :
    recordBranch S (c • v) t = c • recordBranch S v t := by
  funext db z; by_cases h : extraction (S z) db=t <;> simp [recordBranch,h]

theorem branch_smul (mode : Mode) (pr : Ietf.Primitives) (r : Request p X)
    (c : ℂ) (v : Ket X (G2Answer p) Z) (t : Option X) (k : Field p) :
    branch mode pr r (c • v) t k = c • branch mode pr r v t k := by
  have eq : compress (c • v)=c • compress v := change_smul _ _ _
  ext ⟨z,h⟩
  by_cases keyEq : k = key mode pr r t h <;>
    simp [branch,projected,keyEq,decompressed,eq,record_scale,change_smul]

theorem run_smul (mode : Mode) (pr : Ietf.Primitives) (tree : Tree p X Z) (c : ℂ) (v : Ket X (G2Answer p) Z) :
    run mode pr tree (c • v) = ‖c‖^2 * run mode pr tree v := by
  induction tree generalizing v with
  | done E =>
    simp only [run,QROM.acceptMass,PiLp.smul_apply,smul_eq_mul,norm_mul,mul_pow,Finset.mul_sum]
  | gate U t ih =>
    have e : compute U (c • v) = c • compute U v := by
      ext ⟨z,db⟩
      exact congrArg (fun w : State Z => w z) (U.map_smul c (Sequence.atTable v db))
    simp only [run,e,ih]
  | read P t ih => simp only [run,map_smul,ih]
  | observe L t ih =>
    have e (o : Z) : visible L (c • v) o = c • visible L v o := by
      ext ⟨z,db⟩; by_cases eq : L z=o <;> simp [visible,eq]
    simp only [run,e,ih,Finset.mul_sum]
  | decap r t ih => simp only [run,branch_smul,ih,Finset.mul_sum]

end
end Frodo.Security.QuantumDecapInstrument.Measured
