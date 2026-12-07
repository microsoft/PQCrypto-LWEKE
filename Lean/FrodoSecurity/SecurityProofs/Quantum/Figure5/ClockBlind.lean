import SecurityProofs.Quantum.JointAddressClockTransport
import SecurityProofs.Quantum.Figure5.MultiParallelCPA
import SecurityProofs.Quantum.Figure5.MeasuredMultiProgrammed
import SecurityProofs.Quantum.Figure5.BatchAddressClock

/-! The Frodo profile instance of the mixed mark-blind address-clock bound.
Uniform message and prekey tapes can be hidden together. The ordinary
reference may depend on the whole salt tape and on arbitrary public controls,
but not on those two hidden tapes. -/
namespace Frodo.Security.Figure5ClockBlind
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture Figure5MultiParallelCPA
open QuantumParallel.Shared.AddressClock
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5Profile.finitePub Figure5QuantumCPA.bodyFinite
set_option linter.unusedSectionVars false
set_option maxRecDepth 7000
set_option maxHeartbeats 420000
variable {p : Profile} {I : Type} [Fintype I] {u c : ℕ}
open private Figure5MultiParallelCPA.single_addr_count from SecurityProofs.Quantum.Figure5.MultiParallelCPA

private theorem count (η : ℕ) (salts : Slot u c → Salt p) (good : saltBounded η salts) (a : Addr p) :
    (Finset.univ.filter fun s : MultiSecrets p u c => a ∈ multiMarked p salts s).card * Fintype.card (Field p) ≤
      η * Fintype.card (MultiSecrets p u c) := by
  have eq : (Finset.univ.filter fun s : MultiSecrets p u c => a ∈ multiMarked p salts s) =
    (Finset.univ.filter fun s : MultiSecrets p u c => multiMarks salts a s) := by
    ext s; simp [multiMarked]
  rw [eq]
  exact Figure5MultiParallelCPA.single_addr_count η salts good a

/-- A single physical-clock run on a blinded adaptive reference. The bound
uses the salt multiplicity, not one guess of a user/slot. -/
theorem recovery_le (η : ℕ) (salts : Slot u c → Salt p) (good : saltBounded η salts)
    (t : Tree I (Addr p)) (v : State I) (unit : ‖v‖=1) (Q : ℕ) (fit : Fits t Q) (pos : 0<Q) :
    (∑ s : MultiSecrets p u c, ∑ a ∈ multiMarked p salts s,
      (recover t v unit Q fit (some a)).toReal)/(Fintype.card (MultiSecrets p u c):ℝ) ≤
      (η:ℝ)/Fintype.card (Field p) :=
  family_recover_le (multiMarked p salts) η (Fintype.card (Field p)) Fintype.card_pos
    (count η salts good) t v unit Q fit pos

/-- The same bound on the upper bound for unmonitored exposure. -/
theorem exposure_le (η : ℕ) (salts : Slot u c → Salt p) (good : saltBounded η salts)
    (t : Tree I (Addr p)) (v : State I) (unit : ‖v‖=1) (Q : ℕ) (fit : Fits t Q) :
    (∑ s : MultiSecrets p u c, exposure (multiMarked p salts s) t v)/(Fintype.card (MultiSecrets p u c):ℝ) ≤
      (Q:ℝ)*η/Fintype.card (Field p) :=
  family_exposure_le (multiMarked p salts) η (Fintype.card (Field p)) Fintype.card_pos
    (count η salts good) t v unit Q fit

/-- The exact marked family of the programmed interpreter is contained in
its salt/message and salt/prekey projection used by the blind bound. This
forgets only digest and ciphertext-body filters, not individual slots. -/
theorem actual_marks_subset (cfg : Figure5MeasuredMulti.Config p u c)
    (core : Figure5MeasuredMulti.CoreTape p u c) (ct : Slot u c → Figure5MeasuredCCA.Cipher p)
    (salt : ∀ i, (ct i).2 = (core i).1.2) :
    Figure5BatchAddressClock.typedMarks
      (Finset.univ.image (Figure5MeasuredMulti.coreAddress cfg core))
      (Finset.univ.image (fun i => ((ct i).1,(ct i).2,(core i).2.2))) ⊆
    multiMarked p (fun i => (core i).1.2) (fun i => (core i).1.1,fun i => (core i).2.2) := by
  intro a h
  rcases Finset.mem_union.mp h with h | h
  · obtain ⟨x,hx,rfl⟩ := Finset.mem_image.mp h
    obtain ⟨i,_,rfl⟩ := Finset.mem_image.mp hx
    exact Finset.mem_filter.mpr ⟨Finset.mem_univ _,⟨i,rfl,rfl⟩⟩
  · obtain ⟨x,hx,rfl⟩ := Finset.mem_image.mp h
    obtain ⟨i,_,rfl⟩ := Finset.mem_image.mp hx
    exact Finset.mem_filter.mpr ⟨Finset.mem_univ _,⟨i,(salt i).symm,rfl⟩⟩

end
end Frodo.Security.Figure5ClockBlind
