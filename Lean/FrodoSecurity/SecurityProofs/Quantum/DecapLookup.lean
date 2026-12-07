import SecurityProofs.Quantum.DecapInstrument

/-! The real and simulated key registers arise from controlled responses
to the compressed oracle. The clean key register starts at the implicit
rejection key. A matching ordinary response swaps in the accepted key. -/
namespace Frodo.Security.QuantumDecapInstrument
open Frodo Figure5Profile QuantumExtract QuantumPuncture
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {X Z Y K : Type} [LinearOrder X] [Fintype X] [Fintype Z] [Fintype Y] [Nonempty Y] [Fintype K]

/-- Add a fresh extractor register to the live workspace. -/
def freshRecord (v : Amplitudes X Y (X × Z)) : MarkedDB.V X Y (Z × Option X) :=
  MarkedDB.pack fun db => (WithLp.equiv 2 _).symm fun u =>
    if u.2.2=none then v db (u.1,u.2.1) else 0

/-- The target can depend on every visible coordinate of the request. -/
def extractionWrite (S : X × Z → X → Finset Y) : MarkedDB.Op X Y (Z × Option X) :=
  .diagonal fun db => LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ
    (Equiv.prodCongrRight fun x => Equiv.prodCongrRight fun z =>
      Equiv.swap none (extraction (S (x,z)) db))

/-- Each branch used by the coherent reply is precisely a coordinate of
the state after a reversible extraction write into the fresh register. -/
theorem record_written (S : X × Z → X → Finset Y) (v : Amplitudes X Y (X × Z))
    (db : DB X Y) (x : X) (z : Z) (t : Option X) :
    MarkedDB.view (MarkedDB.applyOp (extractionWrite S) (freshRecord v)) db (x,z,t) =
      recordBranch S v t db (x,z) := by
  simp only [extractionWrite,MarkedDB.applyOp,MarkedDB.controlled,MarkedDB.view_pack]
  change (MarkedDB.view (freshRecord v) db) (x,z,(Equiv.swap none (extraction (S (x,z)) db)).symm t) = _
  simp only [freshRecord,MarkedDB.view_pack]
  change (if (Equiv.swap none (extraction (S (x,z)) db)).symm t = none then v db (x,z) else 0) = _
  have test : (Equiv.swap none (extraction (S (x,z)) db)).symm t = none ↔ extraction (S (x,z)) db = t := by
    rw [Equiv.symm_apply_eq,Equiv.swap_apply_left]
    exact eq_comm
  simp only [test,recordBranch]

def fresh (k₀ : K) (v : Amplitudes X Y Z) (z : Z) : Amplitudes X Y K :=
  fun db k => if k=k₀ then v db z else 0

theorem change_fresh (xs : List X) (k₀ : K) (v : Amplitudes X Y Z) (z : Z) (db : DB X Y) (k : K) :
    basisChange xs (fresh k₀ v z) db k = if k=k₀ then basisChange xs v db z else 0 := by
  induction xs generalizing db with
  | nil => rfl
  | cons x xs ih =>
    simp only [basisChange,switch,ih]
    by_cases eq : k=k₀ <;> simp [eq]

/-- The ordinary answer-controlled permutations act on a fresh key wire.
The disjoint empty database symbol acts as the identity. -/
def compressedReply (x : X) (key : Option Y → K) (v : Amplitudes X Y Z) (z : Z) : Amplitudes X Y K :=
  compressedAt x (fun o => o.elim (Equiv.refl K) (fun y => Equiv.swap (key none) (key (some y))))
    (fresh (key none) v z)

theorem lookup_written (xs : List X) (nd : xs.Nodup) (x : X) (mem : x ∈ xs) (key : Option Y → K)
    (v : Amplitudes X Y Z) (z : Z) (db : DB X Y) (k : K) :
    basisChange xs (compressedReply x key v z) db k =
      if k=key (db x) then basisChange xs v db z else 0 := by
  rw [compressedReply,intertwine_at xs nd x mem]
  unfold plainAt
  rw [change_fresh]
  cases h : db x with
  | none => rfl
  | some y =>
    simp only [Option.elim_some,Equiv.symm_apply_eq,Equiv.swap_apply_left]

def realGate (pr : Ietf.Primitives) (r : Z → Request p X) (v : Amplitudes X (G2Answer p) Z)
    (z : Z) (t : Option X) : Amplitudes X (G2Answer p) (Field p) :=
  let x := secretAddress pr (r z)
  compressedReply x (replyAt pr (r z) x) (recordBranch (fun u => targetFiber pr (r u)) v t) z

def simGate (pr : Ietf.Primitives) (r : Z → Request p X) (v : Amplitudes X (G2Answer p) Z)
    (z : Z) (t : Option X) : Amplitudes X (G2Answer p) (Field p) :=
  let u := recordBranch (fun u => targetFiber pr (r u)) v t
  match t with
  | none => fresh (fallbackKey (r z)) u z
  | some x => compressedReply x (replyAt pr (r z) x) u z

theorem real_gate_state (pr : Ietf.Primitives) (r : Z → Request p X) (v : Amplitudes X (G2Answer p) Z)
    (z : Z) (t : Option X) (db : DB X (G2Answer p)) (k : Field p) :
    basisChange Finset.univ.toList (realGate pr r v z t) db k = realState pr r v (z,t,db,k) :=
  lookup_written _ (Finset.nodup_toList _) _ (by simp) _ _ z db k

theorem sim_gate_state (pr : Ietf.Primitives) (r : Z → Request p X) (v : Amplitudes X (G2Answer p) Z)
    (z : Z) (t : Option X) (db : DB X (G2Answer p)) (k : Field p) :
    basisChange Finset.univ.toList (simGate pr r v z t) db k = simState pr r v (z,t,db,k) := by
  cases t with
  | none => exact change_fresh _ _ _ z db k
  | some x => exact lookup_written _ (Finset.nodup_toList _) _ (by simp) _ _ z db k

end
end Frodo.Security.QuantumDecapInstrument
