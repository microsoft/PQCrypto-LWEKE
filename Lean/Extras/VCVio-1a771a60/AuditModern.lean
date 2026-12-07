import OWPCVABridgeModern
import Lean.Util.CollectAxioms
import Lean.Elab.Command

open Lean in
run_cmd do
  let env ← getEnv
  let some idx := env.getModuleIdx? `OWPCVABridgeModern | throwError "bridge module not loaded"
  let mut count : Nat := 0
  for (name, _) in env.constants.toList do
    if env.getModuleIdxFor? name == some idx then
      for ax in (← Lean.collectAxioms name) do
        unless #[``propext, ``Classical.choice, ``Quot.sound].contains ax do
          throwError "unexpected axiom {ax} in {name}"
      count := count + 1
  unless count > 0 do throwError "no declarations audited"
  logInfo m!"Modern VCVio: checked transitive axioms of {count} declarations (including private declarations)"
