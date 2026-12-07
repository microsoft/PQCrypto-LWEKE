import SecurityProofs.Quantum.DecapCircuit
import SecurityProofs.Quantum.DecapInstrumentFailure

/-! A coherent, address-preserving query in a changing visible workspace
has the marked-norm cost of one compressed query. The same database and
the same Frodo failure marks can be used across a recorded request. -/
namespace Frodo.Security.QuantumDecapInstrument.Sequence.Growth
open Frodo QuantumExtract QuantumPuncture Figure5Profile SelectedMarked
open Frodo.KEM (Profile)
open private Spectral.switch_slice from SecurityProofs.Quantum.ExtractSpectral
open private Sequence.update Sequence.fixed_inv from SecurityProofs.Quantum.DecapCircuit
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 2000
set_option maxHeartbeats 900000
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

def magnitude (v : Amplitudes X Y Z) : ℝ := Real.sqrt (bornWeight v)
def mark (B : X → Finset Y) (v : Amplitudes X Y Z) : ℝ := magnitude (markedAmplitudes B v)

private def kept (addr : Z → X) (x : X) (v : Amplitudes X Y Z) : Amplitudes X Y Z :=
  fun db z => if addr z=x then v db z else 0

private def block (v : Amplitudes X Y Z) (b : Block X Y) : Joint Y Z :=
  (WithLp.equiv 2 _).symm fun z => Spectral.slice v b.1 b.2 z

private theorem block_switch (v : Amplitudes X Y Z) (b : Block X Y) :
    block (switch b.1 v) b = D (block v b) := by
  ext z o
  exact Spectral.switch_slice b.1 b.2 o v z

private theorem block_plain (a : Option Y → Equiv.Perm Z) (v : Amplitudes X Y Z) (b : Block X Y) :
    block (plainAt b.1 a v) b = raw a (block v b) := by
  ext z o
  change v (table b o) ((a (table b o b.1)).symm z) = _
  simp [table]
  rfl

private theorem block_compressed (a : Option Y → Equiv.Perm Z) (v : Amplitudes X Y Z) (b : Block X Y) :
    block (compressedAt b.1 a v) b = compressed a (block v b) := by
  rw [compressedAt,block_switch,block_plain,block_switch,compressed]

private theorem kept_switch (addr : Z → X) (i x : X) (v : Amplitudes X Y Z) :
    kept addr i (switch x v) = switch x (kept addr i v) := by
  funext db z
  by_cases h : addr z=i <;> simp [kept,switch,h]

private theorem kept_plain (P : Port X Y Z) (i x : X) (v : Amplitudes X Y Z) :
    kept P.address i (plainAt x (Sequence.update P) v) = plainAt x (Sequence.update P) (kept P.address i v) := by
  funext db z
  simp [kept,plainAt,Sequence.fixed_inv]

def routed (addr : Z → X) (v : Amplitudes X Y Z) : MarkedDB.V X Y Z :=
  (WithLp.equiv 2 _).symm fun b => block (kept addr b.1 v) b

def read (P : Port X Y Z) (v : Amplitudes X Y Z) : Amplitudes X Y Z :=
  addressed (fun x => compressedAt x (Sequence.update P)) P.address v

theorem routed_read (P : Port X Y Z) (v : Amplitudes X Y Z) :
    routed P.address (read P v) = MarkedDB.query (fun _ => Sequence.update P) (routed P.address v) := by
  ext b : 1
  have eq : kept P.address b.1 (read P v) = kept P.address b.1 (compressedAt b.1 (Sequence.update P) v) := by
    funext db z
    by_cases h : P.address z=b.1 <;> simp [kept,read,addressed,h]
  change block (kept P.address b.1 (read P v)) b = compressed _ _
  rw [eq,compressedAt,kept_switch,kept_plain,kept_switch,←compressedAt,block_compressed]
  rfl

private theorem view_routed (addr : Z → X) (v : Amplitudes X Y Z) (db : DB X Y) (x : X) (z : Z) :
    MarkedDB.view (routed addr v) db (x,z) = if addr z=x then v db z else 0 := by
  change (if addr z=x then v (table ⟨x, fun i => db i.val⟩ (db x)) z else 0) = _
  have eq : table ⟨x, fun i => db i.val⟩ (db x) = db := by
    funext i; by_cases h : i=x <;> simp_all [table]
  rw [eq]

theorem routed_norm (addr : Z → X) (v : Amplitudes X Y Z) : ‖routed addr v‖ = magnitude v := by
  rw [magnitude,←Real.sqrt_sq (norm_nonneg (routed addr v)),←MarkedDB.regroup,bornWeight,Finset.sum_comm (f:=fun z db => ‖v db z‖^2)]
  congr 1
  apply Finset.sum_congr rfl; intro db _
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : X × Z => ℂ),Fintype.sum_prod_type,Finset.sum_comm]
  apply Finset.sum_congr rfl; intro z _
  simp [view_routed,apply_ite]

theorem routed_mark (B : X → Finset Y) (addr : Z → X) (v : Amplitudes X Y Z) :
    MarkedDB.mask B (routed addr v) = routed addr (markedAmplitudes B v) := by
  ext b z o
  rw [MarkedDB.mask_apply]
  change (if MarkedDB.marked B (table b o) then (if addr z=b.1 then v _ z else 0) else 0) =
    (if addr z=b.1 then (if MarkedDB.marked B (table b o) then v _ z else 0) else 0)
  split <;> split <;> rfl

theorem read_growth (P : Port X Y Z) (B : X → Finset Y) (ε : ℝ)
    (cap : ∀ x, (B x).card/(Fintype.card Y:ℝ) ≤ ε) (v : Amplitudes X Y Z) :
    mark B (read P v) ≤ mark B v + (2*Real.sqrt 2*Real.sqrt ε)*magnitude v := by
  have h := MarkedDB.query_growth B ε cap (fun _ => Sequence.update P) (routed P.address v)
  simpa only [←routed_read,routed_mark,routed_norm,mark] using h


theorem compress_transform (P : Port X Y Z) (v w : Ket X Y Z)
    (ordinary : amplitude w = addressed (fun x => plainAt x (Sequence.update P)) P.address (amplitude v)) :
    compress w = read P (compress v) := by
  let xs := (Finset.univ : Finset X).toList
  have h := intertwine xs (Finset.nodup_toList _) (by simp [xs]) P.address (Sequence.update P) (compress v)
  have twice := congrArg (basisChange xs) h
  rw [change_twice] at twice
  change _ = basisChange xs (addressed _ _ (basisChange xs (basisChange xs (amplitude v)))) at twice
  rw [change_twice,←ordinary] at twice
  exact twice.symm

end
end Frodo.Security.QuantumDecapInstrument.Sequence.Growth
