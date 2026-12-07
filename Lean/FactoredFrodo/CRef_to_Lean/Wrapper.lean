import CRef_to_Lean.WrapperCode
import CRef_to_Lean.CallerProof

/-! Small-step evaluation of the ephemeral wrapper's actual call/guard/return
list, including the partial outputs on failure of its second entropy draw. -/
namespace Frodo.KEM.Caller.Wrapper
open Refinement

def run {M : Type} (call : String → List String → M → Option (Int × M))
    (exit : Int) (memory : M) : List Guard → Option (Int × M)
  | [] => some (exit,memory)
  | g :: gs => do
    let (status,memory) ← call g.callee g.arguments memory
    if (status != g.constant) == g.unequal then return (g.onTrue,memory)
    else run call exit memory gs

def stage (p : Profile) (h : Primitives) (ops : HelperABI p)
    (k : Draw (KeyCoins p)) (e : Draw (EncCoins p)) :
    String → List String → Combined p → Option (Int × Combined p)
  | "kem_keypair", ["pk","sk"], mem =>
    match k with
    | .failed => some (1,mem)
    | .available coins => some (0,mem.1,keyResult p h coins ops)
  | "kem_enc", ["ct","ss","pk"], mem =>
    match e with
    | .failed => some (1,mem)
    | .available coins => some (0,encResult p h mem.2.1 coins ops,mem.2)
  | _, _, _ => none

def behavior (p : Profile) (h : Primitives) (ops : HelperABI p)
    (code : Code) (initial : Combined p) (k : Draw (KeyCoins p)) (e : Draw (EncCoins p)) :
     Behaviors (Combined p) :=
  let result := if code.parameters == ["ct","ss","pk","sk"] then
    run (stage p h ops k e) code.finalStatus initial code.guards else none
  match result with
  | none => fun outcome => outcome = .undefinedBehavior
  | some (status,value) => returns status value

/-- Every extracted wrapper propagates both failure branches and passes the
newly generated public key to encapsulation, including all output bytes. -/
theorem behavior_eq (l : Level) (g : Generator) (h : Primitives)
    (ops : HelperABI ⟨l,.ephemeral,g⟩) (k₀ : KeyPair ⟨l,.ephemeral,g⟩)
    (e₀ : EncResult ⟨l,.ephemeral,g⟩) (k : Draw (KeyCoins ⟨l,.ephemeral,g⟩))
    (e : Draw (EncCoins ⟨l,.ephemeral,g⟩)) :
    behavior _ h ops (program l g) (e₀,k₀) k e = (ephemeral _ h k₀ e₀ ops).keypairEnc k e := by
  cases l <;> cases g <;> cases k <;> cases e <;> rfl

end Frodo.KEM.Caller.Wrapper
