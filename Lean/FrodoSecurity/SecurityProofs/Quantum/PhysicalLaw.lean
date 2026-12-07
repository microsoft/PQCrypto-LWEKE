import SecurityProofs.Quantum.PhysicalRecord

/-! The leakage norm in the ordinary table basis. Visible gates, public
reads and measured key writes preserve its squared mass. -/
namespace Frodo.Security.QuantumDecapInstrument.PhysicalLaw
open Frodo Figure5Profile QuantumExtract QuantumPuncture Sequence FirstFailure Measured
open private Sequence.atTable Sequence.update Sequence.fixed Sequence.fixed_inv from SecurityProofs.Quantum.DecapCircuit
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 350000
set_option synthInstance.maxSize 2000
variable {X Y Z I : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z] [Fintype I] {p : Profile}

def L (v : Ket X Y Z) := PhysicalLeak.leak (compress v)

theorem nonneg (v : Ket X Y Z) : 0 ≤ L v := Real.sqrt_nonneg _

private theorem filter_none (v : Cell Y) : ‖Spectral.filterCell Option.isNone v‖^2 = ‖v none‖^2 := by
  rw [PiLp.norm_sq_eq_of_L2,Fintype.sum_option]
  simp [Spectral.filterCell]

theorem mass (v : Ket X Y Z) :
    L v ^ 2 = ∑ x : X, ∑ db : DB X Y, ∑ z : Z, if db x = none then ‖v (z,db)‖^2 else 0 := by
  let xs := (Finset.univ : Finset X).toList
  have eq (z : Z) (x : X) := Spectral.cell_marginal xs (Finset.nodup_toList _) x
    (Finset.mem_toList.mpr (Finset.mem_univ _)) Option.isNone (compress v) z
  have point (z : Z) (x : X) :
      (∑ r : {j : X // j≠x} → Option Y, ‖PhysicalLeak.missing (compress v) z ⟨x,r⟩‖^2) =
      ∑ db : DB X Y, if db x = none then ‖v (z,db)‖^2 else 0 := by
    have h := eq z x
    simp only [filter_none,Option.isNone_iff_eq_none] at h
    change (∑ db, if db x = none then ‖basisChange xs (basisChange xs (amplitude v)) db z‖^2 else 0) = _ at h
    rw [change_twice] at h
    exact h.symm
  rw [L,PhysicalLeak.leak_sq]
  simp only [Fintype.sum_sigma]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl; intro x _
  simp_rw [point]
  exact Finset.sum_comm

theorem initial (ψ : State Z) : L (uniformTable (X:=X) (Y:=Y) ψ) = 0 := by
  apply sq_eq_zero_iff.mp
  rw [mass]; apply Finset.sum_eq_zero; intro x _
  apply Finset.sum_eq_zero; intro db _
  by_cases miss : db x=none <;> simp [miss,PhysicalRead.uniform ψ db x]

theorem gate (U : Unitary Z) (v : Ket X Y Z) : L (compute U v) = L v := by
  apply (sq_eq_sq₀ (nonneg _) (nonneg _)).mp
  rw [mass,mass]
  apply Finset.sum_congr rfl; intro x _
  apply Finset.sum_congr rfl; intro db _
  by_cases h : db x=none
  · simp only [h,if_true]
    exact (PiLp.norm_sq_eq_of_L2 (fun _ : Z => ℂ) (U (Sequence.atTable v db))).symm.trans
      ((congrArg (·^2) (U.norm_map (Sequence.atTable v db))).trans (PiLp.norm_sq_eq_of_L2 _ _))
  · simp [h]

theorem read (P : Port X Y Z) (v : Ket X Y Z) : L (PhysicalRead.lookup P v) = L v := by
  apply (sq_eq_sq₀ (nonneg _) (nonneg _)).mp
  rw [mass,mass]
  apply Finset.sum_congr rfl; intro x _
  apply Finset.sum_congr rfl; intro db _
  by_cases h : db x=none
  · simp only [h,if_true]
    let e : Equiv.Perm Z := ⟨fun z => Sequence.update P (db (P.address z)) z,
      fun z => (Sequence.update P (db (P.address z))).symm z,
      fun z => by simp only [Sequence.fixed,Equiv.symm_apply_apply],
      fun z => by simp only [Sequence.fixed_inv,Equiv.apply_symm_apply]⟩
    exact e.symm.sum_comp (fun z => ‖v (z,db)‖^2)
  · simp [h]

private def selected (f : Z → DB X Y → I) (v : Ket X Y Z) (i : I) : Ket X Y Z :=
  (WithLp.equiv 2 _).symm fun t => if f t.1 t.2 = i then v t else 0

private theorem split (f : Z → DB X Y → I) (v : Ket X Y Z) :
    ltwo (fun i => L (selected f v i)) = L v := by
  apply (sq_eq_sq₀ (Real.sqrt_nonneg _) (nonneg _)).mp
  change ltwo (fun i => L (selected f v i))^2 = L v^2
  rw [ltwo_sq]
  simp_rw [mass]
  rw [Finset.sum_comm]; apply Finset.sum_congr rfl; intro x _
  rw [Finset.sum_comm]; apply Finset.sum_congr rfl; intro db _
  rw [Finset.sum_comm]; apply Finset.sum_congr rfl; intro z _
  by_cases h : db x=none <;> simp [h,selected,apply_ite]

theorem observe (label : Z → Z) (v : Ket X Y Z) : ltwo (fun o => L (Measured.visible label v o)) = L v :=
  split (fun z _ => label z) v

theorem keys (mode : Mode) (pr : Ietf.Primitives) (r : Request p X) (v : Ket X (G2Answer p) Z) (t : Option X) :
    ltwo (fun k => L (branch mode pr r v t k)) = L (Measured.projected pr r v t) := by
  have e (k : Field p) : branch mode pr r v t k =
      selected (fun _ db => key mode pr r t db) (Measured.projected pr r v t) k := by
    ext ⟨z,db⟩
    simp [branch,selected,eq_comm]
  simp only [e,split]

theorem projected (pr : Ietf.Primitives) (r : Request p X) (ε : ℝ)
    (cap : ∀ x, (targetFiber pr r x).card/(Fintype.card (G2Answer p):ℝ) ≤ ε) (v : Ket X (G2Answer p) Z) :
    ltwo (fun t => L (Measured.projected pr r v t)) ≤ L v + Real.sqrt (2*ε)*‖v‖ := by
  have h := PhysicalLeak.record_leak (fun _ : Z => targetFiber pr r) ε (fun _ => cap) (compress v)
  rw [compress_weight,Real.sqrt_sq (norm_nonneg _)] at h
  apply le_trans _ h
  simp only [ltwo,L,compress_projected,PhysicalLeak.branches]
  rw [Real.sqrt_sq (show 0 ≤ PhysicalLeak.leak _ from Real.sqrt_nonneg _)]

end
end Frodo.Security.QuantumDecapInstrument.PhysicalLaw
