import SecurityProofs.Quantum.ExtractDatabase

/-! Simultaneous decompression of all cells intertwines the local compressed
query with a query controlled by an ordinary, unchanged function table.
This is an amplitude identity for arbitrary interspersed quantum gates. -/
namespace Frodo.Security.QuantumExtract
open QuantumPuncture Function
open scoped Classical
noncomputable section
variable {X Y Z : Type} [DecidableEq X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]
set_option linter.unusedSectionVars false

def matrixEntry {I : Type} [Fintype I] (U : Unitary I) (i j : I) : ℂ :=
  U (EuclideanSpace.single j 1) i

theorem matrix_action {I : Type} [Fintype I] (U : Unitary I) (v : State I) (i : I) :
    U v i = ∑ j, matrixEntry U i j * v j := by
  let p := PiLp.projₗ (p:=2) (𝕜:=ℂ) (β:=fun _ : I => ℂ) i
  have eq := congrArg (fun s : State I => p (U s)) ((EuclideanSpace.basisFun I ℂ).sum_repr v)
  apply eq.symm.trans
  dsimp only
  rw [map_sum,map_sum]
  apply Finset.sum_congr rfl
  intro j _
  rw [EuclideanSpace.basisFun_apply,EuclideanSpace.basisFun_repr,map_smul,map_smul]
  exact mul_comm _ _

abbrev Amplitudes (X Y Z : Type) := (X → Option Y) → Z → ℂ

def switch (j : X) (v : Amplitudes X Y Z) : Amplitudes X Y Z :=
  fun db z => ∑ o, matrixEntry (decompress Y) (db j) o * v (update db j o) z

def basisChange : List X → Amplitudes X Y Z → Amplitudes X Y Z
  | [], v => v
  | j::js, v => switch j (basisChange js v)

private theorem switch_acts (j : X) (v : Amplitudes X Y Z) (db : X → Option Y) (z : Z) :
    switch j v db z = decompress Y ((WithLp.equiv 2 _).symm (fun o => v (update db j o) z)) (db j) := by
  unfold switch
  rw [matrix_action (decompress Y)]
  rfl

theorem switch_twice (j : X) (v : Amplitudes X Y Z) : switch j (switch j v) = v := by
  funext db z
  rw [switch_acts]
  let s : Cell Y := (WithLp.equiv 2 _).symm (fun o => v (update db j o) z)
  have eq : (WithLp.equiv 2 _).symm (fun o => switch j v (update db j o) z) = decompress Y s := by
    ext o
    change switch j v (update db j o) z = _
    simp only [switch_acts,update_idem]
    exact congrArg (fun a => (decompress Y s) a) (update_self j o db)
  rw [eq,show decompress Y (decompress Y s) = s from Submodule.reflection_reflection _ _]
  change v (update db j (db j)) z = _
  simp

theorem switch_comm (i j : X) (v : Amplitudes X Y Z) :
    switch i (switch j v) = switch j (switch i v) := by
  by_cases eq : i=j
  · subst i; rfl
  funext db z
  unfold switch
  simp only [update_of_ne eq,update_of_ne (Ne.symm eq),Finset.mul_sum]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl
  intro o _
  apply Finset.sum_congr rfl
  intro u _
  rw [update_comm eq]
  ring

theorem basisChange_switch (xs : List X) (j : X) (v : Amplitudes X Y Z) :
    basisChange xs (switch j v) = switch j (basisChange xs v) := by
  induction xs with
  | nil => rfl
  | cons x xs ih => rw [basisChange,basisChange,ih,switch_comm]

def plainAt (x : X) (a : Option Y → Equiv.Perm Z) (v : Amplitudes X Y Z) : Amplitudes X Y Z :=
  fun db z => v db ((a (db x)).symm z)

def compressedAt (x : X) (a : Option Y → Equiv.Perm Z) (v : Amplitudes X Y Z) :=
  switch x (plainAt x a (switch x v))

private theorem switch_plain (j x : X) (ne : j≠x) (a : Option Y → Equiv.Perm Z) (v : Amplitudes X Y Z) :
    switch j (plainAt x a v) = plainAt x a (switch j v) := by
  funext db z
  simp [switch,plainAt,update_of_ne ne.symm]

private theorem outside_plain (xs : List X) (x : X) (miss : x ∉ xs) (a : Option Y → Equiv.Perm Z)
    (v : Amplitudes X Y Z) : basisChange xs (plainAt x a v) = plainAt x a (basisChange xs v) := by
  induction xs with
  | nil => rfl
  | cons j js ih =>
    simp only [List.mem_cons,not_or] at miss
    rw [basisChange,basisChange,ih miss.2,switch_plain _ _ (Ne.symm miss.1)]

theorem intertwine_at (xs : List X) (distinct : xs.Nodup) (x : X) (has : x ∈ xs)
    (a : Option Y → Equiv.Perm Z) (v : Amplitudes X Y Z) :
    basisChange xs (compressedAt x a v) = plainAt x a (basisChange xs v) := by
  induction xs with
  | nil => cases has
  | cons j js ih =>
    obtain ⟨miss,nd⟩ := List.nodup_cons.mp distinct
    rcases List.mem_cons.mp has with eq | tail
    · subst j
      rw [basisChange,basisChange,compressedAt,basisChange_switch,switch_twice,
        outside_plain js x miss,basisChange_switch]
    · rw [basisChange,basisChange,ih nd tail,switch_plain j x (fun e => miss (e ▸ tail))]

/-- A gate acting on the entire visible register, leaving the database alone. -/
def visibleGate (U : Unitary Z) (v : Amplitudes X Y Z) : Amplitudes X Y Z :=
  fun db z => U ((WithLp.equiv 2 _).symm (v db)) z

private theorem switch_gate (x : X) (U : Unitary Z) (v : Amplitudes X Y Z) :
    switch x (visibleGate U v) = visibleGate U (switch x v) := by
  funext db z
  have coord (f : Z → ℂ) (j : Z) : ((WithLp.equiv 2 _).symm f : State Z) j = f j := rfl
  simp only [switch,visibleGate,matrix_action U,coord,Finset.mul_sum]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl
  intro o _
  apply Finset.sum_congr rfl
  intro j _
  ring

theorem basisChange_gate (xs : List X) (U : Unitary Z) (v : Amplitudes X Y Z) :
    basisChange xs (visibleGate U v) = visibleGate U (basisChange xs v) := by
  induction xs with
  | nil => rfl
  | cons x xs ih => rw [basisChange,basisChange,ih,switch_gate]

private theorem change_congr_at (xs : List X) (v u : Amplitudes X Y Z) (z : Z)
    (same : ∀ db, v db z = u db z) (db : X → Option Y) :
    basisChange xs v db z = basisChange xs u db z := by
  induction xs generalizing db with
  | nil => exact same db
  | cons x xs ih =>
    unfold basisChange switch
    exact Finset.sum_congr rfl fun o _ => congrArg (_*·) (ih (update db x o))

/-- The addressed cell may vary coherently with the query register. -/
def addressed (op : X → Amplitudes X Y Z → Amplitudes X Y Z) (address : Z → X)
    (v : Amplitudes X Y Z) : Amplitudes X Y Z := fun db z => op (address z) v db z

theorem intertwine (xs : List X) (distinct : xs.Nodup) (all : ∀ x, x ∈ xs) (address : Z → X)
    (a : Option Y → Equiv.Perm Z) (v : Amplitudes X Y Z) :
    basisChange xs (addressed (fun x => compressedAt x a) address v) =
      addressed (fun x => plainAt x a) address (basisChange xs v) := by
  funext db z
  apply (change_congr_at xs (addressed (fun x => compressedAt x a) address v) (compressedAt (address z) a v) z (fun _ => rfl) db).trans
  exact congrFun (congrFun (intertwine_at xs distinct (address z) (all _) a v) db) z

end
end Frodo.Security.QuantumExtract
