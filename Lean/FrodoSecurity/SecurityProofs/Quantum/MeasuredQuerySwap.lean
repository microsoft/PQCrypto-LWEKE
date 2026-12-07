import SecurityProofs.Quantum.ClassicalDecapStep
import SecurityProofs.Quantum.ExtractSharpQuery

/-! A public addressed query can cross a private extraction measurement.
The norm is summed over all extraction outcomes before taking the square
root. This avoids a factor depending on the number of possible addresses. -/
namespace Frodo.Security.QuantumDecapInstrument.MeasNoRecord
open Frodo Figure5Profile QuantumExtract QuantumPuncture Sequence Measured
open Frodo.KEM (Profile)
open scoped Classical
open private Sequence.update from SecurityProofs.Quantum.DecapCircuit
open private Growth.view_routed from SecurityProofs.Quantum.DecapSequenceGrowth
open private MarkedDB.view_table from SecurityProofs.Quantum.ExtractMarked
noncomputable section
set_option maxRecDepth 5000
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 3000
set_option maxHeartbeats 150000
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z] {p : Profile}

def applyPort (P : Port X Y Z) (v : Ket X Y Z) : Ket X Y Z := Sequence.query P v

def collect (v : Option X → Ket X Y Z) : Ket X Y (QuantumExtract.Registers Z (Option X) Unit) :=
  (WithLp.equiv 2 _).symm fun ⟨⟨z,t,_⟩,db⟩ => v t (z,db)

def packet (a : Z → X) (v : Option X → Ket X Y Z) : World X Y Z (Option X) Unit :=
  Growth.routed (fun u => a u.1) (compress (collect v))

theorem collect_norm (v : Option X → Ket X Y Z) : ‖collect v‖^2 = ∑ t, ‖v t‖^2 := by
  simp only [PiLp.norm_sq_eq_of_L2 (fun _ : _ × DB X Y => ℂ),Fintype.sum_prod_type,collect]
  rw [Finset.sum_comm]
  simp

theorem packet_norm (a : Z → X) (v : Option X → Ket X Y Z) : ‖packet a v‖^2 = ∑ t, ‖v t‖^2 := by
  rw [packet,Growth.routed_norm,Growth.magnitude,Real.sq_sqrt (by unfold bornWeight;positivity),compress_weight,collect_norm]

theorem change_coordinate {Z' : Type} (xs : List X) (u : Amplitudes X Y Z) (v : Amplitudes X Y Z') (i : Z) (j : Z')
    (h : ∀ db, u db i=v db j) (db : DB X Y) : basisChange xs u db i=basisChange xs v db j := by
  induction xs generalizing db with
  | nil => exact h db
  | cons x xs ih =>
    unfold basisChange switch
    exact Finset.sum_congr rfl fun o _ => congrArg (_*·) (ih (Function.update db x o))

private theorem by_view {T : Type} [Fintype T] {u v : MarkedDB.V X Y T}
    (h : ∀ d x z, MarkedDB.view u d (x,z) = MarkedDB.view v d (x,z)) : u=v := by
  ext b z o; simpa only [MarkedDB.view_table] using h (table b o) b.1 z

private theorem collect_compress (v : Option X → Ket X Y Z) (db : DB X Y)
    (z : Z) (t : Option X) :
    compress (collect v) db (z,t,()) = compress (v t) db z :=
  change_coordinate _ (amplitude (collect v)) (amplitude (v t)) (z,t,()) z (fun _ => rfl) db

theorem packet_view (a : Z → X) (v : Option X → Ket X Y Z)
    (db : DB X Y) (x : X) (z : Z) (t : Option X) :
    MarkedDB.view (packet a v) db (x,z,t,()) = if a z=x then compress (v t) db z else 0 := by
  rw [packet,Growth.view_routed,collect_compress]

theorem packet_sub (a : Z → X) (u v : Option X → Ket X Y Z) : packet a (u-v)=packet a u-packet a v := by
  apply by_view; rintro db x ⟨z,t,e⟩
  cases e
  change MarkedDB.view (packet a (u-v)) db (x,z,t,()) =
    MarkedDB.view (packet a u) db (x,z,t,())-MarkedDB.view (packet a v) db (x,z,t,())
  rw [packet_view,packet_view,packet_view]
  change (if _ then compress (u t-v t) _ _ else 0) = _
  rw [compress_sub]; split <;> simp

private def liftPort (P : Port X Y Z) : Port X Y (QuantumExtract.Registers Z (Option X) Unit) :=
  ⟨fun a => P.address a.1,fun y => writeAnswer (P.write y),fun y a => P.fixed y a.1⟩

private theorem lift_update (P : Port X Y Z) (o : Option Y) :
    Sequence.update (liftPort P) o = writeAnswer (Sequence.update P o) := by cases o <;> rfl

private theorem collect_read (P : Port X Y Z) (v : Option X → Ket X Y Z) :
    collect (fun t => applyPort P (v t))=applyPort (liftPort P) (collect v) := by
  ext ⟨⟨z,t,e⟩,db⟩
  change v t (((Sequence.update P (db (P.address z))).symm z),db) =
    collect v (((Sequence.update (liftPort P) (db (P.address z))).symm (z,t,e)),db)
  rw [lift_update]; rfl

theorem packet_read (P : Port X Y Z) (v : Option X → Ket X Y Z) :
    packet P.address (fun t => applyPort P (v t))=readRO P.write (packet P.address v) := by
  unfold packet
  rw [collect_read]
  let L := liftPort P
  have c := Growth.compress_transform L (collect v) (applyPort L (collect v)) rfl
  change Growth.routed L.address (compress (applyPort L (collect v))) = _
  rw [c,Growth.routed_read]
  have same : (fun (_ : X) => Sequence.update L) = (fun (_ : X) (o : Option Y) => writeAnswer (E:=Option X) (W:=Unit) (Sequence.update P o)) := by
    funext x o; exact lift_update P o
  rw [same];rfl

private def init (v : Ket X Y Z) (t : Option X) := if t=none then v else 0
private def swap (t : Option X) := Equiv.swap none t

private theorem init_norm (a : Z → X) (v : Ket X Y Z) : ‖packet a (init v)‖=‖v‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  simp [packet_norm,init,apply_ite]

private theorem init_compress (v : Ket X Y Z) (t : Option X) (db : DB X Y) (z : Z) :
    compress (init v t) db z = if t=none then compress v db z else 0 := by
  by_cases h : t=none
  · simp [init,h]
  · have zero : compress (0 : Ket X Y Z) = 0 := by simpa using compress_sub v v
    simp [init,h,zero]

theorem packet_project (a : Z → X) (pr : Ietf.Primitives) (r : Request p X) (v : Ket X (G2Answer p) Z) :
    packet a (projected pr r v)=readExt (targetFiber pr r) swap (packet a (init v)) := by
  apply by_view; rintro db x ⟨z,t,e⟩; cases e
  change MarkedDB.view (packet a (projected pr r v)) db (x,z,t,()) =
    Deferred.slice (readExt (targetFiber pr r) swap (packet a (init v))) db t (x,z,())
  rw [packet_view,Deferred.slice_extraction]
  change _ = MarkedDB.view (packet a (init v)) db (x,z,(swap (extraction (targetFiber pr r) db)).symm t,())
  rw [packet_view,init_compress,compress_projected]
  have eq : (swap (extraction (targetFiber pr r) db)).symm t = none ↔ extraction (targetFiber pr r) db=t := by
    rw [Equiv.symm_apply_eq,swap,Equiv.swap_apply_left]; exact eq_comm
  simp only [recordBranch,eq]

private theorem read_init (P : Port X Y Z) (v : Ket X Y Z) :
    (fun t => applyPort P (init v t))=init (applyPort P v) := by
  funext t; by_cases h : t=none <;> simp [init,h,applyPort]

theorem query_swap (pr : Ietf.Primitives) (r : Request p X) (ε : ℝ)
    (cap : ∀ x, ((targetFiber pr r x).card:ℝ)/Fintype.card (G2Answer p) ≤ ε)
    (P : Port X (G2Answer p) Z) (v : Ket X (G2Answer p) Z) :
    Real.sqrt (∑ t, ‖applyPort P (projected pr r v t)-projected pr r (applyPort P v) t‖^2)
      ≤ sharpScale ε*‖v‖ := by
  have h := sharp_query_extraction (targetFiber pr r) ε cap P.write swap (packet P.address (init v))
  rw [←packet_project,←packet_read,←packet_read,read_init,←packet_project,←packet_sub,init_norm] at h
  rw [←Real.sqrt_sq (norm_nonneg _),packet_norm] at h
  exact h

end
end Frodo.Security.QuantumDecapInstrument.MeasNoRecord
