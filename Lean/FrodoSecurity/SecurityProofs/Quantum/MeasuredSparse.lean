import SecurityProofs.Quantum.FirstFailureTree
import SecurityProofs.Quantum.MeasuredReplySwap

/-! Support in the compressed oracle basis. A coherent lookup, including the
verification lookup of an actual measured decapsulation, can occupy at most
one new address. The result applies to individual measurement histories. -/
namespace Frodo.Security.QuantumDecapInstrument.Sparse
open Frodo QuantumExtract QuantumPuncture Figure5Profile Sequence Measured
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 2000
set_option maxHeartbeats 600000
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z] {p : Profile}

def live (db : DB X Y) : Finset X := Finset.univ.filter (fun x => db x ≠ none)

def limited (q : ℕ) (v : Ket X Y Z) : Prop := ∀ db z, q < (live db).card → compress v db z=0

theorem mono {q n : ℕ} (v : Ket X Y Z) (h : limited q v) (cap : q ≤ n) : limited n v :=
  fun d z large => h d z (cap.trans_lt large)

open private Sequence.empty_tensor from SecurityProofs.Quantum.DecapUniform

theorem uniform (ψ : State Z) : limited 0 (uniformTable (X:=X) (Y:=Y) ψ) := by
  intro db z large
  rw [compress_uniform,Sequence.empty_tensor,if_neg]
  intro e; subst db; simp [live] at large

theorem gate (U : Unitary Z) (v : Ket X Y Z) (q : ℕ) (h : limited q v) : limited q (compute U v) := by
  intro db z large
  have eq : compress (compute U v) = visibleGate U (compress v) := basisChange_gate _ _ _
  rw [eq,visibleGate]
  have zero : (WithLp.equiv 2 _).symm (compress v db) = (0 : State Z) := by ext i; exact h db i large
  rw [zero,map_zero]; rfl

open private FirstFailure.visible_restrict from SecurityProofs.Quantum.FirstFailureTree

theorem observe (l : Z → Z) (v : Ket X Y Z) (o : Z) (q : ℕ) (h : limited q v) : limited q (visible l v o) := by
  intro db z large
  have e : compress (visible l v o) = FirstFailure.restrict (fun _ => l) o (compress v) :=
    FirstFailure.visible_restrict _ l o (amplitude v)
  simp [e,FirstFailure.restrict,h db z large]

private theorem live_update (db : DB X Y) (x : X) (o : Option Y) :
    (live db).card ≤ (live (Function.update db x o)).card+1 := by
  have sub : live db ⊆ insert x (live (Function.update db x o)) := by
    intro i hi
    by_cases e : i=x
    · simp [e]
    · exact Finset.mem_insert_of_mem (by simpa [live,Function.update_of_ne e] using hi)
  exact (Finset.card_le_card sub).trans (Finset.card_insert_le ..)

private theorem read_cell (P : Port X Y Z) (v : Amplitudes X Y Z) (q : ℕ)
    (h : ∀ db z, q < (live db).card → v db z=0) :
    ∀ db z, q+1 < (live db).card → Growth.read P v db z=0 := by
  intro db z large
  let x := P.address z
  have e (o : Option Y) (z' : Z) : v (Function.update db x o) z'=0 := h _ _ (by
    have := live_update db x o
    omega)
  simp only [Growth.read,addressed,compressedAt,plainAt,switch,Function.update_idem]
  change (∑ o, _ * ∑ u, _ * v (Function.update db x u) _) = 0
  simp [e]

theorem read (P : Port X Y Z) (v : Ket X Y Z) (q : ℕ) (h : limited q v) :
    limited (q+1) (MeasNoRecord.applyPort P v) := by
  intro db z large
  rw [Growth.compress_transform P v _ (by funext db z; rfl)]
  exact read_cell P _ q h db z large

theorem record (pr : Ietf.Primitives) (r : Request p X) (v : Ket X (G2Answer p) Z)
    (t : Option X) (q : ℕ) (h : limited q v) : limited q (projected pr r v t) := by
  intro db z large
  simp [compress_projected,recordBranch,h db z large]

theorem simulate (pr : Ietf.Primitives) (r : Request p X) (v : Ket X (G2Answer p) Z)
    (t : Option X) (k : Field p) (q : ℕ) (h : limited q v) : limited (q+1) (branch .sim pr r v t k) := by
  intro db z large
  rw [show branch .sim pr r v t k = _ from branch_step true pr r v t k,compress_slice,Growth.compress_step]
  apply read_cell _ _ q _ db (z,t,k) large
  intro d w large
  simp [Growth.prepare,recordBranch,h d w.1 large]

open private MeasNoRecord.realPort MeasNoRecord.action_at from SecurityProofs.Quantum.MeasuredReplySwap

theorem real_key (pr : Ietf.Primitives) (r : Request p X) (v : Ket X (G2Answer p) Z)
    (k : Field p) (q : ℕ) (h : limited q v) : limited (q+1) (MeasNoRecord.reply pr r k v) := by
  have blank : limited q (MeasNoRecord.place (fallbackKey r) v) := by
    intro db ⟨z,k'⟩ big
    by_cases e : k'=fallbackKey r
    · exact (MeasNoRecord.change_coordinate _ _ (amplitude v) (z,k') z (fun d => by simp [amplitude,MeasNoRecord.place,e]) db).trans (h db z big)
    · have eq := MeasNoRecord.change_coordinate (Finset.univ : Finset X).toList
        (amplitude (MeasNoRecord.place (fallbackKey r) v)) (amplitude (0 : Ket X (G2Answer p) Z))
        (z,k') z (fun d => by simp [amplitude,MeasNoRecord.place,e]) db
      have zero : compress (0 : Ket X (G2Answer p) Z) = 0 := by simpa using compress_sub (0 : Ket X (G2Answer p) Z) 0
      exact eq.trans (congrFun (congrFun zero db) z)
  have after := read (MeasNoRecord.realPort pr r) (MeasNoRecord.place (fallbackKey r) v) q blank
  rw [MeasNoRecord.action_at] at after
  intro db z large
  exact (MeasNoRecord.change_coordinate _ _ _ z (z,k) (fun _ => rfl) db).trans (after db (z,k) large)

theorem real (pr : Ietf.Primitives) (r : Request p X) (v : Ket X (G2Answer p) Z)
    (t : Option X) (k : Field p) (q : ℕ) (h : limited q v) : limited (q+1) (branch .real pr r v t k) :=
  real_key pr r (projected pr r v t) k q (record pr r v t q h)

end
end Frodo.Security.QuantumDecapInstrument.Sparse
