import SecurityProofs.Quantum.DecapPublicSchedule
import SecurityProofs.Quantum.DecapSequenceGrowth

/-! Initializing the sequential circuit with one uniform G₂ function,
independent of the visible input. In the compressed basis the database is
exactly empty. The starting marked norm vanishes for every failure set. -/
namespace Frodo.Security.QuantumDecapInstrument.Sequence
open Frodo QuantumExtract QuantumPuncture SelectedMarked Figure5Profile
open ExtractableFrodoFailure Figure5Expansion Figure5MixtureSecurity
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 2000
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

def uniformTable (ψ : State Z) : Ket X Y Z :=
  (WithLp.equiv 2 _).symm fun ⟨z,db⟩ => tensor (fun _ : X => QuantumExtract.flat Y) ψ db z

theorem compress_uniform (ψ : State Z) : compress (uniformTable (X:=X) (Y:=Y) ψ) =
    tensor (fun _ : X => empty Y) ψ := by
  let xs := (Finset.univ : Finset X).toList
  have inverse : basisChange xs (tensor (fun _ : X => empty Y) ψ) = tensor (fun _ : X => QuantumExtract.flat Y) ψ := by
    simpa [xs] using QuantumExtract.prepare (Y:=Y) xs (Finset.nodup_toList _) ψ
  change basisChange xs (tensor (fun _ : X => QuantumExtract.flat Y) ψ) = _
  rw [←inverse,change_twice]

private theorem empty_tensor (ψ : State Z) (db : DB X Y) (z : Z) :
    tensor (fun _ : X => empty Y) ψ db z = if db = fun _ => none then ψ z else 0 := by
  by_cases e : db=fun _ => none
  · subst db; simp [tensor,empty]
  · rw [if_neg e]
    obtain ⟨x,hx⟩ := Function.ne_iff.mp e
    have zero : empty Y (db x) = 0 := by simp [empty,PiLp.single_apply,hx,Ne.symm hx]
    rw [tensor,Finset.prod_eq_zero (Finset.mem_univ x) zero,zero_mul]

theorem uniform_norm (ψ : State Z) : ‖uniformTable (X:=X) (Y:=Y) ψ‖=‖ψ‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [←compress_weight,compress_uniform,bornWeight,PiLp.norm_sq_eq_of_L2 (fun _ : Z => ℂ)]
  exact Finset.sum_congr rfl fun z _ => by simp [empty_tensor,apply_ite]

theorem uniform_clean (S : X → Finset Y) (ψ : State Z) :
    Growth.mark S (compress (uniformTable (X:=X) (Y:=Y) ψ)) = 0 := by
  rw [compress_uniform]
  have zero (db : DB X Y) (z : Z) : markedAmplitudes S (tensor (fun _ : X => empty Y) ψ) db z = 0 := by
    by_cases e : db = fun _ => none
    · subst db; simp [markedAmplitudes,MarkedDB.marked,inFiber]
    · simp [markedAmplitudes,empty_tensor,e]
  simp [Growth.mark,Growth.magnitude,bornWeight,zero]

theorem mean_sqrt_rate (p : Profile) (sk : Seed p) (q d : ℕ) :
    mean (tableLaw p) (fun T => (d:ℝ)*Real.sqrt (2*(2*seedMass p + 2*(2*(q:ℝ)+1)^2*rate p T sk))) ≤
      d*Real.sqrt (2*(2*seedMass p+2*(2*(q:ℝ)+1)^2*(tableFailureMass p).toReal)) := by
  rw [mean_scale]
  apply mul_le_mul_of_nonneg_left _ (Nat.cast_nonneg _)
  have nn (T) : 0 ≤ 2*(2*seedMass p+2*(2*(q:ℝ)+1)^2*rate p T sk) := by
    have := rate_nonneg p T sk
    unfold seedMass; positivity
  apply (mean_sqrt (tableLaw p) _ nn).trans_eq
  rw [mean_scale,mean_add,const_mean,mean_scale,mean_rate]

end
end Frodo.Security.QuantumDecapInstrument.Sequence
