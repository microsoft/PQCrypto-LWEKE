import SecurityProofs.Quantum.PhysicalGrowth
import SecurityProofs.Quantum.FirstFailureBound

/-! Before any private extraction, a uniform ordinary table, visible
measurements and every addressed public read preserve full table support.
The compressed failure mark then grows by at most twice the square root of
the fraction of failing answers per query. -/
namespace Frodo.Security.QuantumDecapInstrument.PhysicalRead
open Frodo Figure5Profile QuantumPuncture QuantumExtract Sequence Sequence.Growth
open private Sequence.Growth.block Sequence.Growth.kept from SecurityProofs.Quantum.DecapSequenceGrowth
open private Spectral.erase_order Spectral.switch_slice from SecurityProofs.Quantum.ExtractSpectral
open private Sequence.update Sequence.atTable from SecurityProofs.Quantum.DecapCircuit
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 2000
set_option maxHeartbeats 180000
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

def full (v : Ket X Y Z) : Prop := ∀ db x, db x = none → ∀ z, v (z,db)=0

theorem uniform (ψ : State Z) : full (uniformTable (X:=X) (Y:=Y) ψ) := by
  intro db x miss z
  change (∏ j, flat Y (db j))*ψ z = 0
  rw [Finset.prod_eq_zero (Finset.mem_univ x) (by simp [miss,flat]),zero_mul]

theorem gate (U : Unitary Z) (v : Ket X Y Z) (hv : full v) : full (compute U v) := by
  intro db x miss z
  have e : Sequence.atTable v db = 0 := by ext i; exact hv db x miss i
  change U (Sequence.atTable v db) z = 0
  rw [e,map_zero]; rfl

def lookup (P : Port X Y Z) (v : Ket X Y Z) : Ket X Y Z := Sequence.query P v

theorem call (P : Port X Y Z) (v : Ket X Y Z) (hv : full v) : full (lookup P v) := by
  intro db x miss z
  change v (_,db) = _
  exact hv db x miss _

theorem observe (l : Z → Z) (v : Ket X Y Z) (o : Z) (hv : full v) : full (Measured.visible l v o) := by
  intro db x miss z
  simp [Measured.visible,hv db x miss z]

private theorem rest (xs : List X) (x : X) (off : x ∉ xs) (v : Amplitudes X Y Z)
    (hv : ∀ db, db x=none → ∀ z, v db z=0) (db : DB X Y) (miss : db x=none) (z : Z) :
    basisChange xs v db z=0 := by
  induction xs generalizing db with
  | nil => exact hv db miss z
  | cons j js ih =>
    simp only [List.mem_cons,not_or] at off
    unfold basisChange switch
    apply Finset.sum_eq_zero; intro o _
    rw [ih off.2 (Function.update db j o) (by rwa [Function.update_of_ne off.1]),mul_zero]

theorem routed_full (addr : Z → X) (v : Ket X Y Z) (hv : full v) (b : Block X Y) (z : Z) :
    decompress Y ((routed addr (compress v)) b z) none = 0 := by
  let xs := (Finset.univ : Finset X).toList
  let x := b.1
  let r := b.2
  change decompress Y (Spectral.slice (Sequence.Growth.kept addr x (compress v)) x r z) none = _
  rw [←Spectral.switch_slice]
  by_cases atx : addr z=x
  · have eq : switch x (Sequence.Growth.kept addr x (compress v)) (table ⟨x,r⟩ none) z =
        switch x (compress v) (table ⟨x,r⟩ none) z := by simp [switch,Sequence.Growth.kept,atx]
    rw [eq]
    change switch x (basisChange xs (amplitude v)) _ _ = _
    rw [←basisChange_switch,Spectral.erase_order xs x (by simp [xs]),switch_twice]
    apply rest _ x _ _ (fun db e => hv db x e) _ (by simp [table]) _
    exact List.Nodup.not_mem_erase (Finset.nodup_toList _)
  · simp [switch,Sequence.Growth.kept,atx]

theorem marked (P : Port X Y Z) (B : X → Finset Y) (ε : ℝ)
    (cap : ∀ x, (B x).card/(Fintype.card Y:ℝ) ≤ ε) (v : Ket X Y Z) (hv : full v) :
    mark B (compress (lookup P v)) ≤ mark B (compress v) + (2*Real.sqrt ε)*‖v‖ := by
  rw [compress_transform P v _ (by funext db z; rfl)]
  have h := Physical.query_growth B ε cap (fun _ => Sequence.update P) (routed P.address (compress v))
    (routed_full P.address v hv)
  simpa only [←routed_read,routed_mark,routed_norm,mark,magnitude,compress_weight,Real.sqrt_sq (norm_nonneg _)] using h

end
end Frodo.Security.QuantumDecapInstrument.PhysicalRead
