import SecurityProofs.Quantum.ExtractTransparency
import SecurityProofs.Quantum.ExtractFrodo

/-! The database used by the extractability commutator and the database
used by extraction-free transparency have the same RO gate. The classical
table representation below simply recombines the untouched and addressed
cells. -/
namespace Frodo.Security.QuantumExtract
open Function
open private switch_acts from SecurityProofs.Quantum.ExtractTransform
open scoped Classical
noncomputable section
variable {X Y A E W : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y]
    [Fintype A] [Fintype E] [Fintype W]
set_option linter.unusedSectionVars false

def amplitudes (v : World X Y A E W) : Amplitudes X Y (X × Registers A E W) :=
  fun db z => v ⟨z.1, fun i => db i.val⟩ z.2 (db z.1)

def answerPerm (answer : Y → Equiv.Perm A) (o : Option Y) : Equiv.Perm (X × Registers A E W) :=
  (Equiv.refl X).prodCongr (writeAnswer (o.elim (Equiv.refl A) answer))

private theorem switch_slice (v : World X Y A E W) (x : X) (r : Registers A E W) (db : X → Option Y) :
    switch x (amplitudes v) db (x,r) = D (v ⟨x,fun j => db j.val⟩) r (db x) := by
  rw [switch_acts]
  change decompress Y _ (db x) = decompress Y _ (db x)
  apply congrArg (fun q => decompress Y q (db x))
  ext o
  let rest := fun i : {j : X // j ≠ x} => db i.val
  have eq : (fun i : {j : X // j ≠ x} => update db x o i.val) = rest :=
    funext fun i => update_of_ne i.property o db
  change v ⟨x,fun i => update db x o i.val⟩ r (update db x o x) = v ⟨x,rest⟩ r o
  rw [eq,update_self]

theorem readRO_amplitudes (answer : Y → Equiv.Perm A) (v : World X Y A E W) :
    amplitudes (readRO answer v) =
      addressed (fun x => compressedAt x (answerPerm answer)) Prod.fst (amplitudes v) := by
  funext db z
  rcases z with ⟨x,r⟩
  change _ = switch x (plainAt x (answerPerm answer) (switch x (amplitudes v))) db (x,r)
  rw [switch_acts]
  change decompress Y _ (db x) = decompress Y _ (db x)
  apply congrArg (fun q => decompress Y q (db x))
  ext o
  let b : Block X Y := ⟨x,fun i => db i.val⟩
  let u := (writeAnswer (E:=E) (W:=W) (o.elim (Equiv.refl A) answer)).symm r
  change D (v b) u o = switch x (amplitudes v) (update db x o)
    (x,(writeAnswer ((update db x o x).elim (Equiv.refl A) answer)).symm r)
  rw [update_self,switch_slice,update_self]
  have eq : (fun i : {j : X // j≠x} => update db x o i.val) = fun i => db i.val :=
    funext fun i => update_of_ne i.property o db
  rw [eq]

end
end Frodo.Security.QuantumExtract
