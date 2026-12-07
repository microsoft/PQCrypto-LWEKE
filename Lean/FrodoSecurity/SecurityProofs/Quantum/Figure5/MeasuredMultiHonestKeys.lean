import SecurityProofs.Quantum.Figure5.MeasuredMulti
import SecurityProofs.Quantum.MultiFirstFailure

/-! Connect the standalone measured compiler to the multi-key first-failure
predicate, without giving the lowering any dependence on that comparison. -/
namespace Frodo.Security.Figure5MeasuredMulti
open Frodo Games Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QuantumDecapInstrument.Sequence QuantumDecapInstrument.FirstFailure Figure5Expansion
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option maxRecDepth 6500
set_option maxHeartbeats 1500000

variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)] {u cap : ℕ}

theorem allRequests_honestKeysTree (base : Ietf.Primitives) (T : Table p) (a : Fin u → Ietf.Bytes 16)
    (sk : Fin u → Seed p) (tree : Tree p Z) :
    allRequests (fun r => ∃ j, honestKey p base T (a j) (sk j) r) tree ↔
      honestKeysTree p base T a sk tree := by
  induction tree with
  | done => rfl
  | gate _ _ ih | read _ _ ih => exact ih
  | observe _ _ ih =>
    exact ⟨fun h o => (ih o).mp (h o),fun h o => (ih o).mpr (h o)⟩
  | decap _ _ ih =>
    exact ⟨fun h => ⟨h.1,fun k => (ih k).mp (h.2 k)⟩,fun h => ⟨h.1,fun k => (ih k).mpr (h.2 k)⟩⟩

theorem treeFor_honestKeys (base : Ietf.Primitives) (T : Table p)
    (coins : Fin u → KeyCoins p) (tape : Tape p u cap) (g : G₁ p) (f : F p)
    (A : Strategy p Z u) (real : Bool) (w : Z) :
    let pr := primitives p base T
    let cfg := generate pr coins tape g f
    honestKeysTree p base T (fun j => (AlgebraicIetf.ops p base).matrixSeed (coins j).2.1)
      (fun j => (coins j).1) (treeFor pr cfg A real w) := by
  intro pr cfg
  apply (allRequests_honestKeysTree base T _ _ _).mp
  exact lower_honest base T coins tape g f real w (A.play cfg.pubs) Hist.empty

end
end Frodo.Security.Figure5MeasuredMulti
