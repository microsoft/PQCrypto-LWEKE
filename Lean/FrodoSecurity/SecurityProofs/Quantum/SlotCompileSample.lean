import SecurityProofs.Quantum.SlotCompileRegister
import SecurityProofs.Quantum.SlotCompileCoin

/-! Sample a finite coin into clean workspace and reset the measured cell.
The continuing quantum register retains its original amplitudes on every
branch, multiplied by the amplitude of the selected classical outcome. -/
namespace Frodo.Security.QuantumSlotCompile
open Frodo Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA QuantumPuncture QuantumDecapInstrument Sequence
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {A Y Z : Type} [Fintype A] [Fintype Y] [Nonempty Y] [Fintype Z] {p : Profile}

def ancGate (U : Unitary (Option A)) : Unitary (Register A Z) :=
  let S := LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ (Equiv.prodComm (Option A) Z)
  (S.trans (QuantumChallengeCell.act (fun _ : Z => U))).trans S.symm

theorem ancGate_at (U : Unitary (Option A)) (v : State Z) (i : Option A) (z : Z) :
    ancGate U (tagged none v) (i,z)=U (EuclideanSpace.single none 1) i * v z := by
  change QuantumChallengeCell.act (fun _ : Z => U) ((WithLp.equiv 2 _).symm (fun x : Z × Option A => tagged none v (x.2,x.1))) (z,i) = _
  rw [QuantumChallengeCell.act_apply]
  have eq : (WithLp.equiv 2 _).symm (fun j : Option A => tagged none v (j,z)) =
      v z • (EuclideanSpace.single none 1 : State (Option A)) := by
    ext j;by_cases e : j=none <;> simp [tagged,e,PiLp.single_apply,eq_comm]
  change U ((WithLp.equiv 2 _).symm (fun j : Option A => tagged none v (j,z))) i = _
  rw [eq,map_smul]
  exact mul_comm .. 

theorem measure_anc (U : Unitary (Option A)) (v : State Z) (w : Z) (i : Option A) (o : Z) :
    MeasNoRecord.project (fun x : Register A Z => (x.1,w)) (ancGate U (tagged none v)) (i,o)=
      if o=w then (U (EuclideanSpace.single none 1) i) • tagged i v else 0 := by
  ext ⟨j,z⟩
  simp only [MeasNoRecord.project,WithLp.equiv_symm_apply,PiLp.toLp_apply,ancGate_at]
  by_cases e : j=i <;> by_cases f : o=w <;> simp_all [tagged,Prod.ext_iff,eq_comm]

abbrev amp (Y : Type) [Fintype Y] : ℂ := (((Real.sqrt (Fintype.card Y:ℝ))⁻¹ : ℝ):ℂ)

theorem amp_weight (Y : Type) [Fintype Y] : ‖amp Y‖^2=(Fintype.card Y:ℝ)⁻¹ := by
  simp only [amp,Complex.norm_real,Real.norm_eq_abs,sq_abs,inv_pow,Real.sq_sqrt (Nat.cast_nonneg _)]

def outcomes (e : Y ↪ A) := Finset.univ.map e

def sample (w : Z) (U : Unitary (Option A)) (e : Y ↪ A) (t : Y → Program p (Register A Z) b) :=
  Program.gate (ancGate U) (measure w (fun a => t (Function.invFun e a)))

theorem sample_law (pr : Ietf.Primitives) (u : Setup p) (real : Bool) (h : G₂ p)
    (w : Z) (e : Y ↪ A) (U : Unitary (Option A))
    (blank : U (EuclideanSpace.single none 1) none=0)
    (law : ∀ a : A, U (EuclideanSpace.single none 1) (some a)=if a ∈ outcomes e then amp Y else 0)
    (t : Y→Program p (Register A Z) b) (v : State Z) (hist : Option (Cipher p)) :
    direct pr u real h (sample w U e t) hist (tagged none v) =
      (∑ j : Y, direct pr u real h (t j) hist (tagged none v)) / Fintype.card Y := by
  simp only [sample,measure,direct,Fintype.sum_prod_type,measure_anc,apply_ite,direct_zero]
  simp only [Finset.sum_ite_eq',Finset.mem_univ,if_true,Fintype.sum_option,blank,zero_smul,direct_zero,zero_add]
  simp only [direct,map_smul,tagged_reset,direct_smul,law,apply_ite,amp_weight,norm_zero,zero_pow,OfNat.ofNat_ne_zero,not_false_eq_true,zero_mul]
  have strip (a : A) (x : ℝ) : (if a ∈ outcomes e then ‖amp Y‖ else 0)^2*x =
      if a ∈ outcomes e then (Fintype.card Y:ℝ)⁻¹*x else 0 := by
    by_cases eq : a ∈ outcomes e <;> simp [eq, amp_weight]
  simp_rw [strip]
  rw [←Finset.sum_filter]
  erw [Finset.filter_mem_eq_inter,Finset.univ_inter]
  simp only [outcomes,Finset.sum_map,Function.Embedding.coeFn_mk,
    Function.leftInverse_invFun e.injective,←Finset.mul_sum]
  have inv (j : Y) : Function.invFun e (e j) = j := Function.leftInverse_invFun e.injective j
  simp_rw [inv]
  ring
theorem uniform_law (pr : Ietf.Primitives) (u : Setup p) (real : Bool) (h : G₂ p)
    (w : Z) (e : Y ↪ A) (t : Y→Program p (Register A Z) b) (v : State Z) (hist : Option (Cipher p)) :
    direct pr u real h (sample w (QuantumSlotCoins.gate e) e t) hist (tagged none v) =
      (∑ j : Y, direct pr u real h (t j) hist (tagged none v)) / Fintype.card Y := by
  apply sample_law
  · simp [QuantumSlotCoins.gate_blank_at]
  · intro a;simp [QuantumSlotCoins.gate_blank_at,outcomes,amp]

end
end Frodo.Security.QuantumSlotCompile
