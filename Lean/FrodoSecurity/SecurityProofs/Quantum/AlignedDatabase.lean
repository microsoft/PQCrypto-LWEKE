import SecurityProofs.Quantum.MultiFrameTransport
import SecurityProofs.Quantum.Figure5.MeasuredMultiTape
import SecurityProofs.Quantum.JointMeasuredTransportFactor
import SecurityProofs.Quantum.SparsePreparation

/-! Certified changes of coordinates of a shared compressed oracle. In
particular, a typed read commutes with all other cells on an off-address
slice even for a non-vacant, entangled ket. -/
namespace Frodo.Security.QuantumDecapInstrument.Aligned
open QuantumPuncture QuantumExtract Sequence
open Figure5MeasuredCompiler (changeDB change_twice_ket change_sub_ket compressedRead compressedRead_sum read_off)
open QuantumChallengeCell (frame frame_at swapDB swap_update)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 7000
set_option maxHeartbeats 400000
open private Sequence.update Sequence.fixed_inv Sequence.atTable from SecurityProofs.Quantum.DecapCircuit
open private QuantumDecapInstrument.Measured.change_smul from SecurityProofs.Quantum.MeasuredScale

variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]
local notation "I" => Z × DB X Y
local notation "V" => Ket X Y Z

local instance (priority := 2000) orderedDatabaseFinite (D A : Type) [LinearOrder D] [Fintype D] [Fintype A] :
    Fintype (D → Option A) :=
  @Pi.instFintype D (fun _ => Option A) (fun a b => LinearOrder.toDecidableEq a b)
    inferInstance (fun _ => inferInstance)

/-- This is the ordered enumeration used by `Sparse.controlled`,
`Sparse.compressed_norm`, and `Sequence.query`. -/
abbrev spaceFinite (X Y Z : Type) [LinearOrder X] [Fintype X] [Fintype Y] [Fintype Z] : Fintype (Z × DB X Y) :=
  instFintypeProd Z (DB X Y)

private theorem change_addK (u v : V) : changeDB (u+v)=changeDB u+changeDB v := by
  have n (v : V) : changeDB (-v) = -changeDB v := by
    rw [←zero_sub v,change_sub_ket]
    have zero : changeDB (0 : V) = 0 := by
      simpa only [sub_self] using (change_sub_ket (0 : V) 0)
    rw [zero,zero_sub]
  rw [←sub_neg_eq_add,change_sub_ket,n,sub_neg_eq_add]

private theorem change_smulK (c : ℂ) (v : V) : changeDB (c • v)=c • changeDB v := by
  ext ⟨z,d⟩
  exact congrFun (congrFun (QuantumDecapInstrument.Measured.change_smul (X:=X) (Y:=Y) (Z:=Z)
    Finset.univ.toList c (amplitude v)) d) z

private def involutiveUnitary {J : Type} [Fintype J] (C : State J → State J)
    (inv : Function.Involutive C) (add : ∀ v w, C (v+w)=C v+C w)
    (smul : ∀ (c : ℂ) v, C (c • v)=c • C v) (norm : ∀ v, ‖C v‖=‖v‖) : Unitary J where
  toLinearEquiv := {
    toFun := C
    invFun := C
    left_inv := inv
    right_inv := inv
    map_add' := add
    map_smul' := smul }
  norm_map' := norm

/-- The exact involutive ordinary/compressed basis change as an isometry on
all database and adversary wires. -/
def changeIso : Unitary I :=
  involutiveUnitary (J:=I) (changeDB (X:=X) (Y:=Y) (Z:=Z))
    (change_twice_ket (X:=X) (Y:=Y) (Z:=Z)) (change_addK (X:=X) (Y:=Y) (Z:=Z))
    (change_smulK (X:=X) (Y:=Y) (Z:=Z)) (Sparse.compressed_norm (X:=X) (Y:=Y) (Z:=Z))

local notation "C" => changeIso (X:=X) (Y:=Y) (Z:=Z)

@[simp] theorem changeIso_apply (v : V) : C v=changeDB v := rfl
@[simp] theorem changeIso_symm_apply (v : V) : (C).symm v=changeDB v := rfl

/-- A visible-only gate lifted to the shared oracle space. -/
def liftWork (U : Unitary Z) : Unitary I := Sparse.controlled (X:=X) (Y:=Y) (Z:=Z) fun _ => U

local notation "G" => liftWork (X:=X) (Y:=Y) (Z:=Z)

theorem liftWork_eq (U : Unitary Z) (v : V) : liftWork (X:=X) (Y:=Y) (Z:=Z) U v=compute U v := by
  ext ⟨z,d⟩
  exact Sparse.controlled_at (X:=X) (Y:=Y) (Z:=Z) (fun _ => U) v z d

noncomputable def asEnumeration {J : Type} (i j : Fintype J) (U : @Unitary J i) : @Unitary J j :=
  (Subsingleton.elim i j) ▸ U

@[simp] theorem asEnumeration_apply {J : Type} (i j : Fintype J) (U : @Unitary J i) (v : @State J i) :
    asEnumeration i j U v = U v := by cases Subsingleton.elim i j; rfl

-- `MultiFrame.frames` is built without an order on `X`, so it uses the
-- classical enumeration, even though the evaluator below uses order.
private abbrev unorderedSpace (X Y Z : Type) [Fintype X] [Fintype Y] [Fintype Z] : Fintype (Z × DB X Y) :=
  @instFintypeProd Z (DB X Y) inferInstance
    (@Pi.instFintype X (fun _ => Option Y) (Classical.typeDecidableEq X) inferInstance (fun _ => inferInstance))

/-- Ordered enumeration variant used by the measured database compiler. -/
def frameIso (xs : List (X × Y)) : Unitary I :=
  asEnumeration (unorderedSpace X Y Z) (spaceFinite X Y Z) (MultiFrame.frames (Z:=Z) xs)

local notation "Φ" => frameIso (X:=X) (Y:=Y) (Z:=Z)

@[simp] theorem frameIso_apply (xs : List (X × Y)) (v : V) :
    Φ xs v=MultiFrame.frames (Z:=Z) xs v := by
  unfold frameIso
  exact asEnumeration_apply (unorderedSpace X Y Z) (spaceFinite X Y Z) (MultiFrame.frames (Z:=Z) xs) v

/-- Extend a predicate on the visible basis to the shared database. -/
def visibleMark (S : Z → Prop) : Finset I := Finset.univ.filter fun i : I => S i.1

local notation "marks" => visibleMark (X:=X) (Y:=Y) (Z:=Z)
local notation "cut" => @keep I (spaceFinite X Y Z)

def Supported (P : Z → Prop) (v : V) : Prop := ∀ z d, ¬P z → v (z,d)=0

local notation "Supports" => Supported (X:=X) (Y:=Y) (Z:=Z)

private theorem cut_at (S : Z → Prop) (v : V) (z : Z) (d : DB X Y) :
    cut (marks S) v (z,d) = if S z then 0 else v (z,d) := by
  by_cases hs : S z <;> simp [keep,visibleMark,hs]

theorem keep_supported (P : Z → Prop) (v : V) :
    Supports P (cut (marks (fun z => ¬P z)) v) := by
  intro z d no
  simp [cut_at,no]

theorem frame_supported (P : Z → Prop) (a : X) (y : Y) (v : V) (h : Supports P v) :
    Supports P (frame (Z:=Z) a y v) := by intro z d bad; rw [frame_at]; exact h _ _ bad

theorem frames_supported (P : Z → Prop) (xs : List (X × Y)) (v : V) (h : Supports P v) :
    Supports P (Φ xs v) := by
  rw [frameIso_apply]
  induction xs with
  | nil => exact h
  | cons e es ih => exact frame_supported P e.1 e.2 _ ih

theorem lift_frame (U : Unitary Z) (a : X) (y : Y) (v : V) :
    G U (frame (Z:=Z) a y v)=frame (Z:=Z) a y (G U v) := by
  simp only [liftWork_eq]
  rfl

theorem lift_frames (U : Unitary Z) (xs : List (X × Y)) (v : V) :
    G U (Φ xs v)=Φ xs (G U v) := by
  simp only [frameIso_apply]
  induction xs with
  | nil => rfl
  | cons e es ih => simp only [MultiFrame.frames_cons,lift_frame,ih]

/-- A compressed public read is the conjugate of the actual ordinary port. -/
def readIso (Q : Port X Y Z) : Unitary I := ((C).trans (Sequence.query Q)).trans C

theorem readIso_eq (Q : Port X Y Z) (v : V) : readIso Q v=compressedRead Q v := rfl

/-- Addr preservation for all visible labels, including any labels on
other lanes that are invariant under this port's writes. -/
theorem read_preserves (Q : Port X Y Z) (P : Z → Prop)
    (retained : ∀ (o : Option Y) z, P ((Sequence.update Q o).symm z) ↔ P z)
    (v : V) (h : Supports P v) : Supports P (readIso Q v) := by
  intro z d no
  rw [readIso_eq,compressedRead_sum]
  have hz (i : Option Y) (db : DB X Y) : v ((Sequence.update Q i).symm z,db)=0 :=
    h _ _ (fun yes => no ((retained i z).mp yes))
  simp only [hz,mul_zero,Finset.sum_const_zero]

/-- A read off the planted address intertwines for *all* kets on that
visible slice. No vacancy hypothesis is used. -/
theorem read_frame (Q : Port X Y Z) (a : X) (y : Y) (v : V)
    (off : ∀ z, Q.address z=a → ∀ d, v (z,d)=0) :
    readIso Q (frame (Z:=Z) a y v)=frame (Z:=Z) a y (readIso Q v) := by
  ext ⟨z,d⟩
  rw [readIso_eq,readIso_eq,frame_at]
  by_cases e : Q.address z=a
  · rw [read_off Q a _ (fun z e db => by rw [frame_at]; exact off z e _) z e,read_off Q a v off z e]
  · rw [compressedRead_sum,compressedRead_sum]
    simp only [frame_at]
    have eq : swapDB a y d (Q.address z)=d (Q.address z) :=
      @Function.update_of_ne _ _ (Classical.typeDecidableEq X) _ _ e _ _
    rw [eq]
    have comm (o : Option Y) : swapDB a y (Function.update d (Q.address z) o)=Function.update (swapDB a y d) (Q.address z) o := by
      have aux := swap_update a (Q.address z) y e d o
      have upd (d₁ d₂ : DecidableEq X) (b : DB X Y) :
          @Function.update X (fun _ => Option Y) d₁ b (Q.address z) o =
          @Function.update X (fun _ => Option Y) d₂ b (Q.address z) o :=
        congrArg (fun q => @Function.update X (fun _ => Option Y) q b (Q.address z) o) (Subsingleton.elim ..)
      convert aux using 1
      · exact congrArg (swapDB a y) (upd _ _ d)
      · exact upd _ _ _
    apply Finset.sum_congr rfl;intro i _
    apply congrArg (_ * ·)
    apply Finset.sum_congr rfl;intro j _
    apply congrArg (_ * ·)
    exact congrArg (fun db => v ((Sequence.update Q i).symm z,db)) (comm j)

theorem read_frames (Q : Port X Y Z) (xs : List (X × Y)) (v : V)
    (off : ∀ e ∈ xs, ∀ z, Q.address z=e.1 → ∀ d, v (z,d)=0) :
    readIso Q (Φ xs v)=Φ xs (readIso Q v) := by
  simp only [frameIso_apply]
  induction xs with
  | nil => rfl
  | cons e es ih =>
    simp only [MultiFrame.frames_cons]
    rw [read_frame Q e.1 e.2 _ (fun z eq d => by
      have s : Supports (fun w => Q.address w ≠ e.1) v :=
        fun w b h => off e (by simp) w (Classical.not_not.mp h) b
      have s' := frames_supported (X:=X) (Y:=Y) (Z:=Z) (fun w => Q.address w ≠ e.1) es v s
      rw [frameIso_apply] at s'
      exact s' z d (fun ne => ne eq))]
    rw [ih (fun j hj => off j (List.mem_cons_of_mem _ hj))]

theorem lift_change (U : Unitary Z) (v : V) :
    G U (C v)=C (G U v) := by
  simp only [changeIso_apply,liftWork_eq]
  exact (Figure5MeasuredCompiler.compute_change U v).symm

theorem read_change (Q : Port X Y Z) (v : V) :
    readIso Q (C v)=C (Sequence.query Q v) := by
  unfold readIso
  simp only [LinearIsometryEquiv.trans_apply,changeIso_apply,change_twice_ket]

theorem read_change_inv (Q : Port X Y Z) (v : V) :
    Sequence.query Q (C v)=C (readIso Q v) := by
  simp only [readIso,LinearIsometryEquiv.trans_apply,changeIso_apply,change_twice_ket]


end
end Frodo.Security.QuantumDecapInstrument.Aligned
