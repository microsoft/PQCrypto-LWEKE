import SecurityProofs.Quantum.GHS5.Ports
import SecurityProofs.Quantum.GHS5.Clock
import SecurityProofs.Quantum.GHS5.CompressedDef

/-! One oracle tick. A classical hash answer goes into the transcript,
whereas a quantum read acts on the adversary and database registers. -/
namespace Frodo.Security.GHS5.Compile
open QuantumDecapInstrument QuantumPuncture QuantumDecapInstrument.Sequence
open Rewind Rewind.Online
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 3000
set_option maxHeartbeats 500000
set_option maxRecDepth 5000

variable {PK M R C S K Z : Type} {u c n : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]
  [Fintype C] [Fintype K] [Nonempty S] [Nonempty K]

local notation "Node" => CPA u c PK M R C S K Z
local notation "Input" => Ket (PK × M × S) R Z

def qCell (f : Serial.Table PK M C S K) : Node → Token Z PK M S C K
  | .readKey x _ => key (f x)
  | _ => none

def qVec (f : Serial.Table PK M C S K) : Node → Input → Input
  | .readG p _, v => Frame.gRead p v
  | .readH p _, v => Frame.hashRead p f v
  | _, v => v

theorem portStep_eq (i : Fin n) (f : Serial.Table PK M C S K)
    (m : Mem n Z PK M S C K) (t : Node) (blank : m i = none) (v : Input) :
    portStep i f m t v = put (Function.update m i (qCell f t)) (qVec f t v) := by
  have stay : Function.update m i none = m := Function.update_eq_self_iff.mpr blank.symm
  cases t <;> simp only [portStep,qCell,qVec,stay]

theorem query_step (enc : PK → M → R → C) (pk : Fin u → PK) (z : R)
    (salt : Slot u c → S) (w : GHS5.Tape u c PK M C S K) (b : Bool)
    (l : Log (Slot u c)) (a : Online.Tape (Slot u c) S K C) (ps : List CPA.Phase)
    (t : Node) (v : Input) (ok : legal pk (slots l) a t) (fits : CPA.Fits (.oracle :: ps) t) :
    let t' := advance .oracle t (qCell w.1 t)
    legal pk (slots l) a t' ∧ CPA.Fits ps t' ∧
      CPA.live enc pk z salt w b t' (qVec w.1 t v) = CPA.live enc pk z salt w b t v := by
  cases t <;> simp [CPA.Fits,CPA.phase] at fits
  case readKey x t => exact ⟨ok (w.1 x),fits (w.1 x),rfl⟩
  all_goals exact ⟨ok,fits,rfl⟩

end
end Frodo.Security.GHS5.Compile
