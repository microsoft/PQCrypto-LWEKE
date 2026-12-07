import SecurityProofs.Quantum.Figure5.ExtractReply
import SecurityProofs.Quantum.Figure5.ExtractBasis

/-! Exact compiled decapsulation in the private compressed oracle.
After the compressed extractor write, full decompression intertwines all
three routed calls on arbitrary, possibly entangled, input amplitudes. -/
namespace Frodo.Security.Figure5ExtractReply
open Frodo Figure5Profile Figure5QuantumCPA Figure5ExtractGates QROM QuantumPuncture
open Figure5ExtractQuery (Database)
open Figure5ExtractBasis (unfolded)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
local instance (priority := 2000) deriveEqExact (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _
set_option linter.unusedSectionVars false
set_option maxHeartbeats 800000
set_option maxRecDepth 6500
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]
open private visible from SecurityProofs.Quantum.Figure5.ExtractReply

abbrev Ket (p : Profile) (Z : Type) [Fintype Z] := State (Figure5ExtractQuery.Basis p (Work p Z × Bool))

def block (pr : Ietf.Primitives) (pk : Pub p) (g : G₁ p) (f : F p) (fb : Field p) (ch : Cipher p)
    (target : Z → Cipher p) (v : Ket p Z) : Ket p Z :=
  let d := g pk
  prep pr pk d ch (finish pk d ch target) (Figure5ExtractPoint.execute (Figure5ExtractFlag.query mode g f)
    ((stages pr pk d fb ch target).map (prep pr pk d ch)) v)

theorem amplitude (pr : Ietf.Primitives) (pk : Pub p) (g : G₁ p) (f : F p) (fb : Field p) (ch : Cipher p)
    (target : Z → Cipher p) (v : Ket p Z) (db : Database p) (b : Reg p Z) :
    unfolded (block pr pk g f fb ch target v) db b =
      unfolded (extractGate pr pk (g pk) ch (record target) v) db ((plainRun pr pk g f fb ch target db).symm b) := by
  let d := g pk
  let U := fun u : Perm p Z => gate pr pk d ch (visible u)
  let Q := Figure5ExtractFlag.query (p:=p) (W:=Work p Z) mode g f
  let ev := extractGate pr pk d ch (record target) v
  have vis (P : Perm p Z) (s : Ket p Z) (x : Reg p Z) : unfolded (U P s) db x = unfolded s db (P.symm x) :=
    Figure5ExtractBasis.gate_at pr pk d ch P s db x
  have ask' (s : Ket p Z) (x : Reg p Z) : unfolded (Q s) db x = unfolded s db ((ask g f db).symm x) := by
    rcases x with ⟨a,k,w,b⟩; exact Figure5ExtractBasis.query_at mode g f s db a k w b
  change unfolded (U (last pk d ch target) (Q (U (third pr pk d fb ch target)
    (Q (U (second pr pk d fb ch target) (Q (U (first pk) ev))))))) db b = _
  simp only [vis,ask']
  rfl

theorem coherent_clean (pr : Ietf.Primitives) (pk : Pub p) (g : G₁ p) (f : F p) (fb : Field p) (ch : Cipher p)
    (target : Z → Cipher p) (v : Ket p Z) (db : Database p) (z : Z) (t : Option (Derive p)) (k : KeyWord p) :
    unfolded (block pr pk g f fb ch target v) db (clean pk z t k) =
      unfolded (extractGate pr pk (g pk) ch (record target) v) db
        (clean pk z t (result pr pk (g pk) fb ch (target z) f t db k)) := by
  rw [amplitude]
  apply congrArg (unfolded _ db)
  apply (Equiv.symm_apply_eq _).mpr
  rw [plain_clean]
  by_cases h : target z=ch <;> simp [result,h]

/-- A legal request produces exactly the earlier wire-request instrument's
key after the same record, for every partial ordinary-basis database. -/
theorem coherent_wire (pr : Ietf.Primitives) (pk : Pub p) (sk : Algebraic.Mat p.d p.n 8)
    (g : G₁ p) (hashF : List Bool → Field p) (fb : Field p) (ch : Cipher p)
    (target : Z → Cipher p) (v : Ket p Z) (db : Database p) (z : Z) (legal : target z ≠ ch)
    (t : Option (Derive p)) (k : KeyWord p) :
    let r := QuantumDecapInstrument.wireRequest p pk sk (g pk) fb (target z) hashF
    unfolded (block pr pk g (typedF p hashF) fb ch target v) db (clean pk z t k) =
      unfolded (extractGate pr pk (g pk) ch (record target) v) db
        (clean pk z t (wordXor k (QuantumDecapInstrument.Sequence.keyWord p (QuantumDecapInstrument.simulatedReply pr r t db)))) := by
  intro r
  rw [coherent_clean,result,if_neg legal,wire_key pr pk sk]

end
end Frodo.Security.Figure5ExtractReply
