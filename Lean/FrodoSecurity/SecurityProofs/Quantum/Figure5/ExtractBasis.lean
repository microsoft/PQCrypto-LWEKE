import SecurityProofs.Quantum.Figure5.ExtractFlag

/-! Changing the private database to the ordinary table basis turns the
compressed tagged query into a pointwise XOR of its answer and missing-cell
flag. The identity applies to arbitrary visible and database amplitudes. -/
namespace Frodo.Security.Figure5ExtractBasis
open Frodo Figure5Profile Figure5QuantumCPA QROM QuantumPuncture
open Figure5ExtractQuery (Basis Visible Database)
open QuantumExtract (Amplitudes basisChange compressedAt plainAt switch)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
local instance (priority := 2000) deriveEq (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _
set_option maxRecDepth 6000
set_option maxHeartbeats 850000
set_option linter.unusedSectionVars false
variable {p : Profile} {W : Type} [Fintype W]

def unfolded (v : State (Basis p W)) (db : Database p) (b : Visible p W) : ℂ :=
  basisChange Finset.univ.toList (fun d z => v (z,d)) db b

/-- The full change of basis operates separately on each visible amplitude. -/
private theorem coincide {X Y Z T : Type} [DecidableEq X] [Fintype Y] [Nonempty Y]
    (xs : List X) (v : Amplitudes X Y Z) (u : Amplitudes X Y T)
    (z : Z) (t : T) (same : ∀ d, v d z = u d t) (db : X → Option Y) :
    basisChange xs v db z = basisChange xs u db t := by
  induction xs generalizing db with
  | nil => exact same db
  | cons i is ih =>
    exact Finset.sum_congr rfl fun o _ => congrArg (_ * ·) (ih (Function.update db i o))

private abbrev Registers (p : Profile) := Word (width p) × Bool

private def response (o : Option (Pair p)) : Word (width p) :=
  o.elim (fun _ => false) (fun v => pad _ (Figure5Wire.field v.1 ++ Figure5Wire.field v.2))

private def move (flag : Bool) (o : Option (Pair p)) (t : Registers p) : Registers p :=
  (wordXor t.1 (response o),Bool.xor t.2 (flag && o.isNone))

private theorem move_twice (flag : Bool) (o : Option (Pair p)) (t : Registers p) :
    move flag o (move flag o t) = t := by
  rcases t with ⟨k,b⟩
  cases b <;> cases flag <;> cases o <;> simp [move]

private def permute (flag : Bool) (o : Option (Pair p)) : Equiv.Perm (Registers p) :=
  ⟨move flag o,move flag o,move_twice flag o,move_twice flag o⟩

private def slice (x : Derive p) (w : W) (v : State (Basis p (W × Bool))) :
    Amplitudes (Derive p) (Pair p) (Registers p) :=
  fun db t => v ((.inr (.inl x),t.1,w,t.2),db)

private theorem decompressed (x : Derive p) (w : W) (v : State (Basis p (W × Bool))) :
    slice x w (Figure5ExtractQuery.decompress v) = switch x (slice x w v) := by
  funext db t
  change QuantumChallengeCell.cellGate x (QuantumExtract.decompress (Pair p))
    ((WithLp.equiv 2 _).symm (fun d => v ((.inr (.inl x),t.1,w,t.2),d))) db = _
  exact QuantumChallengeCell.cellGate_at ..

private theorem derive (en : W → Bool) (g : G₁ p) (f : F p)
    (x : Derive p) (w : W) (v : State (Basis p (W × Bool))) :
    slice x w (Figure5ExtractFlag.query en g f v) =
      compressedAt x (permute (en w)) (slice x w v) := by
  change slice x w (Figure5ExtractQuery.decompress (Figure5ExtractFlag.toggle en
    (Figure5ExtractQuery.read g f (Figure5ExtractQuery.decompress v)))) = _
  rw [decompressed]
  change switch x (plainAt x (permute (en w)) (slice x w (Figure5ExtractQuery.decompress v))) = _
  rw [decompressed]
  rfl

/-- A visible basis permutation is unchanged by the database transformation. -/
theorem gate_at [LinearOrder (Derive p)] (pr : Ietf.Primitives) (pk : Pub p) (d : Field p)
    (ch : Figure5ExtractGates.Cipher p) (P : Equiv.Perm (Visible p W)) (v : State (Basis p W))
    (db : Database p) (w : Visible p W) :
    unfolded (Figure5ExtractGates.gate pr pk d ch (.visible (LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ P)) v) db w =
      unfolded v db (P.symm w) := by
  apply coincide
  intro j
  rfl

/-- Ordinary table interpretation of a flagged tagged query, at each output
amplitude. Only a missing derivation cell can flip the separate flag. -/
theorem query_at (en : W → Bool) (g : G₁ p) (f : F p) (v : State (Basis p (W × Bool)))
    (db : Database p) (a : Addr p) (k : Word (width p)) (w : W) (b : Bool) :
    unfolded (Figure5ExtractFlag.query en g f v) db (a,k,w,b) =
      unfolded v db (a,wordXor k (Figure5ExtractQuery.answer g f db a),w,Bool.xor b (Figure5ExtractFlag.missing en w db a)) := by
  rcases a with pk | (x|u)
  · apply coincide
    intro d
    rfl
  · let u := Figure5ExtractFlag.query en g f v
    let z : Registers p := (k,b)
    let xs : List (Derive p) := Finset.univ.toList
    calc
      _ = basisChange xs (slice x w u) db z := by
        apply coincide
        intro d
        rfl
      _ = plainAt x (permute (en w)) (basisChange xs (slice x w v)) db z := by
        rw [show slice x w u = _ from derive en g f x w v]
        exact congrFun (congrFun (QuantumExtract.intertwine_at xs (Finset.nodup_toList _) x
          (Finset.mem_toList.mpr (Finset.mem_univ _)) (permute (en w)) (slice x w v)) db) z
      _ = _ := by
        apply coincide
        intro d
        rfl
  · apply coincide
    intro d
    rfl

end
end Frodo.Security.Figure5ExtractBasis
