import SecurityProofs.Quantum.Figure5.ExpansionTransfer.SharedExpansion

/-! Standard controls for the seed-blind adaptive tree. Only the simulator
primitive depends on the noise table. The compressed G₂ table is shared. -/
namespace Frodo.Security.Figure5SharedExpansion
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence
open QuantumExtract hiding flat
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option maxRecDepth 6500
set_option maxHeartbeats 750000
set_option linter.unusedSectionVars false
attribute [local instance] Figure5QuantumCPA.inputFinite
attribute [local instance 2200] Figure5MeasuredCCA.deriveEq
open private Sequence.atTable from SecurityProofs.Quantum.DecapCircuit

variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

/-- Public workspace gate (including a fixed G₁ or F query). -/
def Control.gate (U : Unitary Z) : Control p Z where
  Outcome := Unit
  finite := inferInstance
  branch v _ := compute U v
  sub u v _ := by
    ext ⟨z,db⟩
    have h : Sequence.atTable (u-v) db = Sequence.atTable u db - Sequence.atTable v db := by
      ext x; rfl
    change U (Sequence.atTable (u-v) db) z = U (Sequence.atTable u db) z - U (Sequence.atTable v db) z
    rw [h,map_sub]; rfl
  total v := by simp [compute_norm]
  growth := 0
  supports q v h _ := Sparse.gate U v q h

/-- A typed public query on the very same ordinary-basis G₂ register. -/
def Control.read (P : Port (Derive p) (Pair p) Z) : Control p Z where
  Outcome := Unit
  finite := inferInstance
  branch v _ := Sequence.query P v
  sub u v _ := map_sub (Sequence.query P) u v
  total v := by simp [LinearIsometryEquiv.norm_map]
  growth := 1
  supports q v h _ := Sparse.read P v q h

/-- Visible classical branching, preserving the full table state. -/
def Control.observe (L : Z → Z) : Control p Z where
  Outcome := Z
  finite := inferInstance
  branch := Measured.visible L
  sub := Measured.visible_sub L
  total := Measured.visible_total L
  growth := 0
  supports q v h o := Sparse.observe L v o q h

/-- Embed the existing measured simulator without any change to the private
extractor or to what the adversary observes. -/
def ofMeasured : Measured.Tree p (Derive p) Z → RefTree p Z
  | .done e => .done e
  | .gate U t => .control (Control.gate U) (fun _ => ofMeasured t)
  | .read P t => .control (Control.read P) (fun _ => ofMeasured t)
  | .observe L t => .control (Control.observe L) (fun o => ofMeasured (t o))
  | .decap r t => .decap r (fun k => ofMeasured (t k))

theorem ofMeasured_exact (pr : Ietf.Primitives) (t : Measured.Tree p (Derive p) Z) (v : K p Z) :
    run pr (ofMeasured t) v = Measured.run .sim pr t v := by
  induction t generalizing v with
  | done => rfl
  | gate U t ih => simpa [ofMeasured,run,Control.gate,Measured.run] using ih (compute U v)
  | read P t ih => simpa [ofMeasured,run,Control.read,Measured.run] using ih (Sequence.query P v)
  | observe L t ih => exact Finset.sum_congr rfl (fun o _ => ih o (Measured.visible L v o))
  | decap r t ih =>
    simp only [ofMeasured,run_decap_exact,Measured.run]
    exact Finset.sum_congr rfl (fun o _ => ih o.2 _)

end
end Frodo.Security.Figure5SharedExpansion
