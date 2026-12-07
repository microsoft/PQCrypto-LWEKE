import FrodoSecurityClaims
import FactoredFrodo
import Proofs.AlgebraicCorrectness
import Proofs.ResidueLaws
import Lean.Util.FoldConsts
import Lean.DeclarationRange

/-! Direct dependencies of the packaged library declarations, from elaborated
Lean types and bodies. This is an audit aid, not a proof that an unreferenced
name is dead: tactics, attributes, external users and tests can use names
without leaving a constant edge in the final proof term. -/

open Lean in
set_option maxHeartbeats 0 in
run_cmd do
  let env ← getEnv
  let modules := env.allImportedModuleNames
  let roots := #[`SecurityProofs, `FrodoSecurityClaims, `FrodoPaperTheorems,
    `FactoredFrodo, `AlgebraicFrodoKEM, `IetfFrodoKEM, `AlgebraicIetfRefinement,
    `CRefIetfRefinement, `CRef_to_Lean, `Common, `Proofs, `ToMathlib, `VCVio]
  let included (m : Name) : Bool := roots.any (·.isPrefixOf m)
  let modOf n := (env.getModuleIdxFor? n).map fun i => modules[i.toNat]!
  let isLocal n := (modOf n).any included
  let mut lines : Array String := #["declaration\tmodule\tvisibility\tkind\tstart\tend\ttype_hash\tvalue_hash\tdependencies"]
  for (name, info) in env.constants.toList do
    let some mod := modOf name | continue
    unless included mod do continue
    let vis := if isPrivateName name then "private" else "public"
    let kind := match info with
      | .thmInfo _ => "theorem"
      | .defnInfo _ => "definition"
      | .opaqueInfo _ => "opaque"
      | .axiomInfo _ => "axiom"
      | _ => "generated"
    let range ← findDeclarationRanges? name
    let start := (range.map (·.range.pos.line)).getD 0
    let stop := (range.map (·.range.endPos.line)).getD 0
    let bodyHash := (info.value? (allowOpaque := true)).map hash |>.getD 0
    let deps := String.intercalate " " <|
      (info.getUsedConstantsAsSet.toList.filter isLocal).map toString
    lines := lines.push s!"{name}\t{mod}\t{vis}\t{kind}\t{start}\t{stop}\t{hash info.type}\t{bodyHash}\t{deps}"
  let out ← IO.getEnv "FRODO_AUDIT_DEPS_OUT"
  let path := out.getD "/tmp/frodo-declaration-dependencies.tsv"
  IO.FS.writeFile path (String.intercalate "\n" lines.toList ++ "\n")
  logInfo m!"Wrote {lines.size - 1} declaration records to {path}."
