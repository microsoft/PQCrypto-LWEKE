import SecurityProofs.Quantum.GHS5.Disjoint
import SecurityProofs.Quantum.FirstFailureStep

/-! Once an ordinary challenge reads an address, the analysis can stop
marking its compressed cell. The complementary event is a single empty
extraction branch, which commutes with the ordinary read. -/
namespace Frodo.Security.GHS5
open QuantumDecapInstrument QuantumExtract QuantumDecapInstrument.Sequence
open QuantumDecapInstrument.FirstFailure QuantumExtract.SelectedMarked
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 400000
variable {X Y Z I : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z] [Fintype I]

private theorem complement_mark (B : X → Finset Y) (v : Ket X Y Z) :
    stateMark B v ^ 2 + ‖extPart B v none‖ ^ 2 = ‖v‖ ^ 2 := by
  rw [stateMark_sq, ←compress_weight (extPart B v none), ext_mask, ←compress_weight v]
  unfold bornWeight
  rw [←Finset.sum_add_distrib]
  apply Finset.sum_congr rfl
  intro z _
  rw [←Finset.sum_add_distrib]
  apply Finset.sum_congr rfl
  intro db _
  have hit : (Finset.univ.filter fun x => inFiber (B x) (db x)).Nonempty ↔ MarkedDB.marked B db := by
    simp [Finset.Nonempty, MarkedDB.marked]
  by_cases h : MarkedDB.marked B db
  · simp [markedAmplitudes,recordBranch,h,extraction,first,hit.mpr h]
  · simp [markedAmplitudes,recordBranch,h,extraction,first,mt hit.mp h]

private theorem mark_mono (B B' : X → Finset Y) (sub : ∀ i, B' i ⊆ B i) (v : Ket X Y Z) :
    stateMark B' v ≤ stateMark B v := by
  apply (sq_le_sq₀ (Real.sqrt_nonneg _) (Real.sqrt_nonneg _)).mp
  change stateMark B' v ^ 2 ≤ stateMark B v ^ 2
  rw [stateMark_sq,stateMark_sq]
  apply Finset.sum_le_sum
  intro z _
  apply Finset.sum_le_sum
  intro db _
  by_cases h : MarkedDB.marked B' db
  · have h' : MarkedDB.marked B db := by
      obtain ⟨i,mem⟩ := h
      refine ⟨i,?_⟩
      cases eq : db i with
      | none => simp [eq,inFiber] at mem
      | some y =>
        simp [eq,inFiber] at mem
        simp [inFiber,sub i mem]
    simp [markedAmplitudes,h,h']
  · simp only [markedAmplitudes,if_neg h,norm_zero,ne_eq,OfNat.ofNat_ne_zero,not_false_eq_true,zero_pow]
    exact sq_nonneg _

/-- Clearing at least the measured coordinate lets a classical read
preserve or decrease the total marked mass over all outcomes. -/
theorem drop_mark (B B' : X → Finset Y) (x : X) (off : B' x = ∅)
    (sub : ∀ i, B' i ⊆ B i) (f : Option Y → I) (v : Ket X Y Z) :
    ltwo (fun i => stateMark B' (cut x f v i)) ≤ stateMark B v := by
  refine le_trans ?_ (mark_mono B B' sub v)
  have split := Finset.sum_congr (s₁ := Finset.univ) rfl
    (fun i _ => complement_mark B' (cut x f v i))
  simp only [Finset.sum_add_distrib,←ext_cut_away B' x off,cut_total] at split
  have eq := add_right_cancel (split.trans (complement_mark B' v).symm)
  rw [ltwo,eq,Real.sqrt_sq (show 0 ≤ stateMark B' v from Real.sqrt_nonneg _)]

/-- If a coordinate is excluded from extraction then every extracted
branch satisfies the original support restriction on that coordinate. -/
theorem ext_support (F : X → Finset Y) (x : X) (off : F x = ∅)
    (P : Option Y → Prop) (v : Ket X Y Z)
    (ok : ∀ z d, v (z,d) ≠ 0 → P (d x)) (t : Option X) (z : Z) (d : DB X Y)
    (nz : extPart F v t (z,d) ≠ 0) : P (d x) := by
  by_contra bad
  have empty : cut x id v (d x) = 0 := by
    ext ⟨u,k⟩
    by_cases e : k x = d x
    · have zero : v (u,k) = 0 := by
        by_contra ne
        exact bad (e ▸ ok u k ne)
      simp [cut,e,zero]
    · simp [cut,e]
  have eq := ext_cut_away F x off id v t (d x)
  rw [empty,ext_zero] at eq
  apply nz
  simpa [cut] using congrArg (fun w : Ket X Y Z => w (z,d)) eq

end
end Frodo.Security.GHS5
