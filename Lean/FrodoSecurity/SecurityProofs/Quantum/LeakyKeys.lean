import SecurityProofs.Quantum.LeakyRead

/-! The verified reread on one privately extracted Frodo branch. The prepared
input occupies only its measured extractor address and the fixed initial
key register. Consequently it carries precisely the leakage of that branch. -/
namespace Frodo.Security.QuantumDecapInstrument.FirstFailure.Leaky
open Frodo QuantumExtract QuantumPuncture Figure5Profile Sequence Sequence.Growth
open PhysicalLeak SelectedMarked Measured
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
variable {X Y Z K : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z] [Fintype K] {p : Profile}
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 2000
set_option maxHeartbeats 600000

def embedded (t : Option X) (k₀ : K) (v : Amplitudes X Y Z) : Amplitudes X Y (Next X Z K) :=
  fun db ⟨z,u,k⟩ => if u=t ∧ k=k₀ then v db z else 0

theorem embedded_leak (t : Option X) (k₀ : K) (v : Amplitudes X Y Z) :
    leak (embedded t k₀ v) = leak v := by
  have each (z : Z) (u : Option X) (k : K) (b : Block X Y) :
      PhysicalLeak.missing (embedded t k₀ v) (z,u,k) b =
        if u=t ∧ k=k₀ then PhysicalLeak.missing v z b else 0 := by
    by_cases e : u=t ∧ k=k₀
    · rw [if_pos e]
      apply congrArg (fun w : Cell Y => decompress Y w none)
      ext o; simp [Spectral.slice,embedded,e]
    · have zero : Spectral.slice (embedded t k₀ v) b.1 b.2 (z,u,k)=0 := by
        ext o; simp [Spectral.slice,embedded,e]
      simp [PhysicalLeak.missing,zero,e]
  unfold leak
  congr 1
  simp only [Fintype.sum_prod_type,each]
  apply Finset.sum_congr rfl; intro z _
  rw [Finset.sum_comm]
  simp [apply_ite,ite_and,Finset.sum_ite_irrel]

theorem embedded_prepare (pr : Ietf.Primitives) (r : Request p X) (v : Ket X (G2Answer p) Z) (t : Option X) :
    Growth.prepare (fun _ : Z => targetFiber pr r) (fun _ => fallbackKey r) (compress (projected pr r v t)) =
      embedded t (fallbackKey r) (compress (projected pr r v t)) := by
  rw [compress_projected]
  funext db ⟨z,u,k⟩
  by_cases e : extraction (targetFiber pr r) db=t <;> by_cases eu : u=t <;>
    by_cases ek : k=fallbackKey r <;> simp_all [Growth.prepare,embedded,recordBranch]
  tauto

theorem key_states (pr : Ietf.Primitives) (r : Request p X) (v : Ket X (G2Answer p) Z) (t : Option X) (k : Field p) :
    branch .sim pr r v t k = slice (step true pr (fun _ => r) (projected pr r v t)) t k :=
  (branch_projected .sim pr r v t k).symm.trans (branch_step true pr r (projected pr r v t) t k)

theorem keys (pr : Ietf.Primitives) (r : Request p X) (B : X → Finset (G2Answer p)) (δ : ℝ)
    (cap : ∀ x, (B x).card/(Fintype.card (G2Answer p):ℝ) ≤ δ)
    (v : Ket X (G2Answer p) Z) (t : Option X) :
    ltwo (fun k => stateMark B (branch .sim pr r v t k)) ≤ stateMark B (projected pr r v t) +
      (2*Real.sqrt δ)*(‖projected pr r v t‖+leak (compress (projected pr r v t))) := by
  let w := projected pr r v t
  let prep := Growth.prepare (fun _ : Z => targetFiber pr r) (fun _ => fallbackKey r) (compress w)
  simp_rw [key_states pr r v t]
  apply (mark_slice_le B _ t).trans
  unfold stateMark
  rw [compress_step]
  apply (amplitudes (simPort pr (fun _ : Z => r)) B δ cap prep).trans_eq
  have eq : leak prep = leak (compress w) := by
    rw [show prep = _ from embedded_prepare pr r v t,embedded_leak]
  change mark B prep + _*(magnitude prep+leak prep) = _
  rw [eq]
  simp only [prep,w,mark,magnitude,prepare_marked,prepare_weight,compress_weight,Real.sqrt_sq (norm_nonneg _)]

end
end Frodo.Security.QuantumDecapInstrument.FirstFailure.Leaky
