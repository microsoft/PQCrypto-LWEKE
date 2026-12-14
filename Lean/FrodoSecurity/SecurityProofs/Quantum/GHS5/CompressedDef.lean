import SecurityProofs.Quantum.GHS5.CPA
import SecurityProofs.Quantum.RewindOne
import SecurityProofs.Quantum.RewindPotential
import SecurityProofs.Quantum.RewindUnitary
import SecurityProofs.Quantum.RewindFrame

/-! The adaptive GHS CPA strategy in the compressed coordinates used for
the reversible reduction. Honest reads change one database cell. -/
namespace Frodo.Security.GHS5.CPA
open QuantumDecapInstrument QuantumPuncture QuantumDecapInstrument.Sequence
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 300000
set_option maxRecDepth 5000
set_option synthInstance.maxSize 2000

variable {PK M R C S K Z : Type} {u c : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]

def live (enc : PK → M → R → C) (pk : Fin u → PK) (z : R) (salt : Slot u c → S)
    (w : Tape u c PK M C S K) (b : Bool) :
    CPA u c PK M R C S K Z → Ket (PK × M × S) R Z → ℝ
  | .done E, v => QROM.acceptMass (E ×ˢ Finset.univ) v
  | .gate U t, v => live enc pk z salt w b t (compute U v)
  | .readG p t, v => live enc pk z salt w b t (Rewind.Frame.gRead p v)
  | .readH p t, v => live enc pk z salt w b t (Rewind.Frame.hashRead p w.1 v)
  | .observe p t, v => ∑ o, live enc pk z salt w b (t o) (Measured.visible p v o)
  | .challenge j t, v =>
    let p := pk j.1
    let m := w.2.1 j
    let s := salt j
    ∑ r, let ct := enc p m r
         let k := if b then w.1 (p,m,ct,s) else w.2.2 j
         live enc pk z salt w b (t (ct,s,k)) (Rewind.Online.honest (p,m,s) z r v)
  | .extract i ct s t, v =>
    -- Ket uses classical equality on the domain of the database.
    letI : DecidableEq (PK × M × S) := Classical.typeDecidableEq _
    ∑ a, live enc pk z salt w b (t a)
      (Rewind.Online.part (fun zd => QuantumExtract.extraction (fibers enc (pk i) ct s) zd.2) a v)
  | .readKey x t, v => live enc pk z salt w b (t (w.1 x)) v

end
end Frodo.Security.GHS5.CPA
