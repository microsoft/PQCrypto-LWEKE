import Lean.Elab.Command
import Lean.Util.CollectAxioms

/-! Axiom policy for the GHS chapter. -/
namespace Frodo.Audit
open Lean

/-- Require the named public theorems and audit every declaration in the
selected modules, including private lemmas. Each dependency check traverses
module boundaries using the public Lean 4.36 API. -/
def check (required : Array Name := #[]) (label := "Frodo.Security")
    (inScope : Environment → Name → Bool :=
      fun _ n => (`Frodo.Security).isPrefixOf (privateToUserName n)) :
    Elab.Command.CommandElabM Unit := do
  let env ← getEnv
  for name in required do
    unless (`Frodo.Security).isPrefixOf name && (← getConstInfo name).isTheorem &&
        inScope env name do
      throwError "Expected a theorem in {label} at {name}"
  let allowed := #[``propext, ``Classical.choice, ``Quot.sound]
  let mut count : Nat := 0
  let mut thms : Nat := 0
  let mut seen : NameSet := {}
  for (name, info) in env.constants.toList do
    if inScope env name then
      for ax in (← Lean.collectAxioms name) do
        unless allowed.contains ax do
          throwError "Unexpected axiom {ax} in {name}"
        seen := seen.insert ax
      if info.isTheorem then thms := thms + 1
      count := count + 1
  if thms == 0 then throwError "No theorems selected for {label}"
  logInfo m!"Checked {count} {label} declarations, including {thms} theorems and {required.size} named results."
  logInfo m!"Transitive axioms: {seen.toArray.qsort Name.lt}"

end Frodo.Audit
