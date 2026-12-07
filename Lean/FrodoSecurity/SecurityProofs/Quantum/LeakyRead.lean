import SecurityProofs.Quantum.PhysicalCellGrowth
import SecurityProofs.Quantum.PhysicalLeak

/-! The missing-coordinate correction for a coherent addressed read.
Routing by the workspace keeps just its selected address, so this correction
is bounded by the total missing-coordinate norm of the original state. -/
namespace Frodo.Security.QuantumDecapInstrument.FirstFailure.Leaky
open Frodo QuantumExtract QuantumPuncture Figure5Profile Sequence Sequence.Growth
open LeakyGrowth PhysicalLeak SelectedMarked
open private Sequence.Growth.block Sequence.Growth.kept from SecurityProofs.Quantum.DecapSequenceGrowth
open private MarkedDB.elsewhere from SecurityProofs.Quantum.ExtractMarked
open private Sequence.update from SecurityProofs.Quantum.DecapCircuit
open scoped Classical
noncomputable section
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 2000
set_option maxHeartbeats 600000

private theorem norm_parts (v : MarkedDB.V X Y Z) : ltwo (fun b => ‖v b‖) = ‖v‖ := by
  rw [ltwo,←PiLp.norm_sq_eq_of_L2 (fun _ : Block X Y => Joint Y Z),Real.sqrt_sq (norm_nonneg _)]

private theorem block_growth (B : X → Finset Y) (δ : ℝ) (cap : ∀ x, (B x).card/(Fintype.card Y:ℝ) ≤ δ)
    (a : X → Option Y → Equiv.Perm Z) (v : MarkedDB.V X Y Z) :
    ‖MarkedDB.mask B (MarkedDB.query a v)‖ ≤ ‖MarkedDB.mask B v‖ +
      (2*Real.sqrt δ)*(‖v‖+ltwo (fun b => ‖nonePart (D (v b))‖)) := by
  let c := 2*Real.sqrt δ
  have each (b : Block X Y) : ‖(MarkedDB.mask B (MarkedDB.query a v)) b‖ ≤ ‖(MarkedDB.mask B v) b‖+
      c*(‖v b‖+‖nonePart (D (v b))‖) := by
    by_cases e : MarkedDB.elsewhere B b
    · simp only [MarkedDB.mask,e,if_true,MarkedDB.query,WithLp.equiv_symm_apply,PiLp.toLp_apply,compressed,norm_D,norm_raw]
      exact le_add_of_nonneg_right (by dsimp [c];positivity)
    · simp only [MarkedDB.mask,e,if_false,MarkedDB.query,WithLp.equiv_symm_apply,PiLp.toLp_apply]
      exact (cell (B b.1) (a b.1) (v b)).trans (add_le_add_right
        (mul_le_mul_of_nonneg_right (mul_le_mul_of_nonneg_left (Real.sqrt_le_sqrt (cap b.1)) (by norm_num))
          (add_nonneg (norm_nonneg _) (norm_nonneg _))) _)
  let plus := fun b => ‖v b‖+‖nonePart (D (v b))‖
  have nn : 0≤c := by dsimp [c];positivity
  have b := ltwo_bound _ _ plus c nn (fun _ => norm_nonneg _) each
  have triangle := ltwo_bound plus (fun b => ‖v b‖) (fun b => ‖nonePart (D (v b))‖) 1
    (by norm_num) (fun _ => add_nonneg (norm_nonneg _) (norm_nonneg _)) (fun _ => by simp [plus])
  simp only [one_mul,norm_parts] at b triangle
  exact b.trans (add_le_add_right (mul_le_mul_of_nonneg_left triangle nn) _)

private theorem routed_none (addr : Z → X) (v : Amplitudes X Y Z) (b : Block X Y) (z : Z) :
    nonePart (D ((routed addr v) b)) z = if addr z=b.1 then PhysicalLeak.missing v z b else 0 := by
  change decompress Y (Spectral.slice (Sequence.Growth.kept addr b.1 v) b.1 b.2 z) none = _
  by_cases e : addr z=b.1
  · rw [if_pos e]
    change _ = decompress Y (Spectral.slice v b.1 b.2 z) none
    apply congrArg (fun w : Cell Y => decompress Y w none)
    ext o; simp [Spectral.slice,Sequence.Growth.kept,e]
  · have zero : Spectral.slice (Sequence.Growth.kept addr b.1 v) b.1 b.2 z=0 := by
      ext o; simp [Spectral.slice,Sequence.Growth.kept,e]
    rw [zero,map_zero,if_neg e];rfl

private theorem routed_leak (addr : Z → X) (v : Amplitudes X Y Z) :
    ltwo (fun b => ‖nonePart (D ((routed addr v) b))‖) ≤ leak v := by
  apply (sq_le_sq₀ (Real.sqrt_nonneg _) (Real.sqrt_nonneg _)).mp
  change ltwo _^2 ≤ leak v^2
  rw [ltwo_sq,leak_sq]
  simp_rw [PiLp.norm_sq_eq_of_L2 (fun _ : Z => ℂ)]
  rw [Finset.sum_comm]
  apply Finset.sum_le_sum; intro z _
  apply Finset.sum_le_sum; intro b _
  by_cases e : addr z=b.1 <;> simp [routed_none,e,sq_nonneg]

theorem amplitudes (P : Port X Y Z) (B : X → Finset Y) (δ : ℝ)
    (cap : ∀ x, (B x).card/(Fintype.card Y:ℝ) ≤ δ) (v : Amplitudes X Y Z) :
    mark B (Growth.read P v) ≤ mark B v + (2*Real.sqrt δ)*(magnitude v+leak v) := by
  have s := block_growth B δ cap (fun _ => Sequence.update P) (routed P.address v)
  rw [←routed_read,routed_mark,routed_norm,routed_mark,routed_norm,routed_norm] at s
  apply s.trans
  apply add_le_add_right
  apply mul_le_mul_of_nonneg_left _ (by positivity)
  exact add_le_add_right (routed_leak _ _) _

theorem read (P : Port X Y Z) (B : X → Finset Y) (δ : ℝ)
    (cap : ∀ x, (B x).card/(Fintype.card Y:ℝ) ≤ δ) (v : Ket X Y Z) :
    stateMark B (PhysicalRead.lookup P v) ≤ stateMark B v + (2*Real.sqrt δ)*(‖v‖+leak (compress v)) := by
  unfold stateMark
  rw [compress_transform P v _ (by funext db z; rfl)]
  simpa only [magnitude,compress_weight,Real.sqrt_sq (norm_nonneg _)] using amplitudes P B δ cap (compress v)

end
end Frodo.Security.QuantumDecapInstrument.FirstFailure.Leaky
