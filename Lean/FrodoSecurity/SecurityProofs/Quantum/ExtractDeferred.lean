import SecurityProofs.Quantum.ExtractMarked
import SecurityProofs.Quantum.ExtractSchedule

/-! Moving private extraction records past the later operations of a coherent
oracle circuit. The ordinary computation can rotate the address, answer
and work registers between reads. At the final measurement the private
record and compressed database are traced out. -/
namespace Frodo.Security.QuantumExtract.Deferred
open QuantumPuncture MarkedDB
open scoped Classical
open private QuantumExtract.norm_readRO QuantumExtract.norm_readExt QuantumExtract.RO_subnorm QuantumExtract.ext_subnorm from SecurityProofs.Quantum.ExtractSchedule
open private MarkedDB.view_table from SecurityProofs.Quantum.ExtractMarked
noncomputable section
variable {X Y A E W : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y]
    [Fintype A] [Fintype E] [Fintype W]
set_option linter.unusedSectionVars false
set_option maxHeartbeats 600000
set_option maxRecDepth 5000

abbrev Live (X A W : Type) := X × A × W
abbrev Basis (X Y A E W : Type) := DB X Y × E × Live X A W

def slice (v : World X Y A E W) (db : DB X Y) (e : E) : State (Live X A W) :=
  (WithLp.equiv 2 _).symm fun u => view v db (u.1,u.2.1,e,u.2.2)

def assemble (f : DB X Y → E → State (Live X A W)) : World X Y A E W :=
  pack fun db => (WithLp.equiv 2 _).symm fun z => f db z.2.2.1 (z.1,z.2.1,z.2.2.2)

theorem slice_assemble (f : DB X Y → E → State (Live X A W)) (db : DB X Y) (e : E) :
    slice (assemble f) db e = f db e := by
  ext u
  simp only [slice,assemble,view_pack]
  rfl

private theorem ext_slice {u v : World X Y A E W} (eq : ∀ db e, slice u db e = slice v db e) :
    u=v := by
  ext b z o
  obtain ⟨a,e,w⟩ := z
  have h := congrArg (fun t : State (Live X A W) => t (b.1,a,w)) (eq (table b o) e)
  change view u (table b o) (b.1,a,e,w) = view v (table b o) (b.1,a,e,w) at h
  simpa only [MarkedDB.view_table] using h

private def order : (E × Live X A W) ≃ (X × Registers A E W) :=
  ⟨fun ⟨e,x,a,w⟩ => (x,a,e,w),fun ⟨x,a,e,w⟩ => (e,x,a,w),fun _ => rfl,fun _ => rfl⟩

theorem sliced_norm (v : World X Y A E W) :
    ∑ db, ∑ e, ‖slice v db e‖^2 = ‖v‖^2 := by
  rw [← regroup]
  apply Finset.sum_congr rfl; intro db _
  simp_rw [PiLp.norm_sq_eq_of_L2 (fun _ : Live X A W => ℂ)]
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : X × Registers A E W => ℂ)]
  let f := fun z : E × Live X A W => ‖slice v db z.1 z.2‖^2
  exact (Fintype.sum_prod_type f).symm.trans (Fintype.sum_equiv order f _ (fun _ => rfl))

theorem slice_extraction (S : X → Finset Y) (out : Option X → Equiv.Perm E)
    (v : World X Y A E W) (db : DB X Y) (e : E) :
    slice (readExt S out v) db e = slice v db ((out (extraction S db)).symm e) := by
  ext ⟨x,a,w⟩
  change view (readExt S out v) db (x,a,e,w) = view v db _
  rw [←extraction_read,extraction_write]
  rfl

/-- A unitary on all live registers, applied with identity on the private
record. Its controls may include the compressed database, covering other
extraction writes whose results are part of the live workspace. -/
def gate (U : DB X Y → Unitary (Live X A W)) (v : World X Y A E W) : World X Y A E W :=
  assemble fun db e => U db (slice v db e)

private theorem gate_norm (U : DB X Y → Unitary (Live X A W)) (v : World X Y A E W) :
    ‖gate U v‖=‖v‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [←sliced_norm,←sliced_norm]
  simp only [gate,slice_assemble,LinearIsometryEquiv.norm_map]

private theorem gate_sub (U : DB X Y → Unitary (Live X A W)) (u v : World X Y A E W) :
    gate U (u-v)=gate U u-gate U v := by
  apply ext_slice; intro db e
  have sub (a b : World X Y A E W) : slice (a-b) db e = slice a db e-slice b db e := rfl
  simp only [sub,gate,slice_assemble,map_sub]

theorem gate_extraction (U : DB X Y → Unitary (Live X A W)) (S : X → Finset Y)
    (out : Option X → Equiv.Perm E) (v : World X Y A E W) :
    gate U (readExt S out v)=readExt S out (gate U v) := by
  apply ext_slice; intro db e
  simp only [gate,slice_assemble,slice_extraction]

inductive Step (X Y A E W : Type) [Fintype X] [Fintype A] [Fintype W] where
  | ordinary (answer : Y → Equiv.Perm A)
  | evolve (U : DB X Y → Unitary (Live X A W))
  | record (S : X → Finset Y) (out : Option X → Equiv.Perm E)

abbrev Program (X Y A E W : Type) [Fintype X] [Fintype A] [Fintype W] := List (Step X Y A E W)

def applyStep : Step X Y A E W → World X Y A E W → World X Y A E W
  | .ordinary a => readRO a
  | .evolve U => gate U
  | .record S out => readExt S out

def run (steps : Program X Y A E W) (v : World X Y A E W) := steps.foldl (fun u s => applyStep s u) v

def erase : Program X Y A E W → Program X Y A E W
  | [] => []
  | .record _ _ :: t => erase t
  | .ordinary a :: t => .ordinary a :: erase t
  | .evolve U :: t => .evolve U :: erase t

def records : Program X Y A E W → Program X Y A E W
  | [] => []
  | .record S out :: t => .record S out :: records t
  | .ordinary _ :: t | .evolve _ :: t => records t

def reads : Program X Y A E W → ℕ
  | [] => 0
  | .ordinary _ :: t => reads t+1
  | .record _ _ :: t | .evolve _ :: t => reads t

/-- Number of pairs consisting of a private write and a later ordinary read. -/
def crossings : Program X Y A E W → ℕ
  | [] => 0
  | .ordinary _ :: t | .evolve _ :: t => crossings t
  | .record _ _ :: t => crossings t + reads t

private theorem step_norm (s : Step X Y A E W) (v : World X Y A E W) :
    ‖applyStep s v‖=‖v‖ := by
  cases s with
  | ordinary => exact QuantumExtract.norm_readRO ..
  | evolve => exact gate_norm ..
  | record => exact QuantumExtract.norm_readExt ..

private theorem step_dist (s : Step X Y A E W) (u v : World X Y A E W) :
    ‖applyStep s u-applyStep s v‖=‖u-v‖ := by
  cases s with
  | ordinary => exact QuantumExtract.RO_subnorm ..
  | evolve U => rw [applyStep,←gate_sub,gate_norm]
  | record => exact QuantumExtract.ext_subnorm ..

theorem run_norm (t : Program X Y A E W) (v : World X Y A E W) : ‖run t v‖=‖v‖ := by
  induction t generalizing v with
  | nil => rfl
  | cons s t ih => exact (ih (applyStep s v)).trans (step_norm ..)

theorem run_dist (t : Program X Y A E W) (u v : World X Y A E W) : ‖run t u-run t v‖=‖u-v‖ := by
  induction t generalizing u v with
  | nil => rfl
  | cons s t ih => exact (ih (applyStep s u) (applyStep s v)).trans (step_dist ..)

abbrev scale (ε : ℝ) := 8*Real.sqrt 2*Real.sqrt ε

private theorem slide (t : Program X Y A E W) (S : X → Finset Y) (out : Option X → Equiv.Perm E)
    (ε : ℝ) (cap : ∀ x, (S x).card/(Fintype.card Y:ℝ) ≤ ε) (v : World X Y A E W) :
    ‖run (erase t) (readExt S out v)-readExt S out (run (erase t) v)‖ ≤ reads t*scale ε*‖v‖ := by
  induction t generalizing v with
  | nil => simp [erase,reads,run]
  | cons s t ih =>
    cases s with
    | record => exact ih v
    | evolve U =>
      change ‖run (erase t) (gate U (readExt S out v))-readExt S out (run (erase t) (gate U v))‖ ≤ _
      rw [gate_extraction]
      simpa only [reads, gate_norm] using ih (gate U v)
    | ordinary a =>
      change ‖run (erase t) (readRO a (readExt S out v))-readExt S out (run (erase t) (readRO a v))‖ ≤ _
      apply (norm_sub_le_norm_sub_add_norm_sub _ (run (erase t) (readExt S out (readRO a v))) _).trans
      rw [run_dist]
      have h := ih (readRO a v)
      rw [QuantumExtract.norm_readRO] at h
      apply (add_le_add (query_extraction_prob S ε cap a out v) h).trans_eq
      simp only [reads,Nat.cast_add,Nat.cast_one,scale]
      ring

def bounded (ε : ℝ) : Program X Y A E W → Prop
  | [] => True
  | .record S _ :: t => (∀ x, (S x).card/(Fintype.card Y:ℝ) ≤ ε) ∧ bounded ε t
  | .ordinary _ :: t | .evolve _ :: t => bounded ε t

/-- The complete interleaved circuit is close in norm to the circuit with
the same private writes, in the same order, postponed to the end. -/
theorem defer (t : Program X Y A E W) (ε : ℝ) (cap : bounded ε t) (v : World X Y A E W) :
    ‖run t v-run (records t) (run (erase t) v)‖ ≤ crossings t*scale ε*‖v‖ := by
  induction t generalizing v with
  | nil => simp [run,records,erase,crossings]
  | cons s t ih =>
    cases s with
    | evolve U =>
      simpa only [run, List.foldl_cons, records, erase, crossings, applyStep, gate_norm] using
        ih cap (gate U v)
    | ordinary a =>
      simpa only [run, List.foldl_cons, records, erase, crossings, applyStep, QuantumExtract.norm_readRO] using
        ih cap (readRO a v)
    | record S out =>
      obtain ⟨bound,rest⟩ := cap
      apply (norm_sub_le_norm_sub_add_norm_sub _ (run (records t) (run (erase t) (readExt S out v))) _).trans
      change ‖run t (readExt S out v)-_‖ + ‖run (records t) _-run (records t) _‖ ≤ _
      rw [run_dist]
      have h := ih rest (readExt S out v)
      rw [QuantumExtract.norm_readExt] at h
      apply (add_le_add h (slide t S out ε bound v)).trans_eq
      simp only [crossings,Nat.cast_add]
      ring

end
end Frodo.Security.QuantumExtract.Deferred
