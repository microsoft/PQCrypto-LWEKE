import SecurityProofs.Quantum.Figure5.FullClockCompiler
import SecurityProofs.Quantum.Figure5.ExpansionTransfer.SeededTester

/-! The publications fed to the clock tester agree with genuine Figure 5
registration and challenge bodies under the same shared raw table. The
simulator's fallback coins and the independent candidate keys are not LWE
labels and are carried literally. -/
namespace Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock
open Frodo Figure5Profile Figure5QuantumCPA Figure5Expansion
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 7500
set_option maxHeartbeats 450000
open private Figure5CoeffPKE.key_raw Figure5CoeffPKE.enc_raw from SecurityProofs.Figure5.CoeffPKE
open private Figure5MeasuredMulti.zeroSlot from SecurityProofs.Quantum.Figure5.MeasuredMulti
variable {p : Profile} {u c N : ℕ}

/-- A tester can see the honest public keys and all prospective bodies but
not the row addresses at which they were generated. -/
def fromLabels (slots : Fin N ≃ Slot u c) (salts : Slot u c → Salt p)
    (pk : Fin u → Pub p) (body : Fin N → Body p) (fallback : Fin u → Field p)
    (z : KeyTape p u c) (g : G₁ p) (f : F p) : Published p u c :=
  ⟨pk,fallback,fun i => (body (slots.symm i),salts i),z,g,f⟩

/-- Pointwise exact extraction of the honest controller publications from
shared key and encryption rows. Only the terminal tester may use secrets
other than `fallback`; in particular the expansion seeds never appear in
its `Published` input. -/
theorem fromLabels_shared (base : Ietf.Primitives) (T : Table p)
    (slots : Fin N ≃ Slot u c) (coins : Fin u → KeyCoins p) (tape : Tape p u c)
    (core : CoreTape p u c) (g : G₁ p) (f : F p) (z : KeyTape p u c) :
    let cfg := generate (primitives p base T) coins tape g f
    let pk := Figure5SharedRows.Seeded.truePublic base (fun i => (coins i).2.1) (fun i => T .key (coins i).1)
    let body := Figure5SharedRows.Seeded.trueBody base (fun i => (slots i).1) (fun i => (core (slots i)).1.1) pk
      (fun i => T .enc (core (slots i)).2.1)
    fromLabels slots (fun i => (core i).1.2) pk body (fun i => (coins i).2.2) z g f =
      fromClock ⟨primitives p base T,cfg,coreCipher (primitives p base T) cfg.keys core,z⟩ := by
  intro cfg pk body
  have pubs : pk = cfg.pubs := by
    funext j
    exact (congrArg Prod.fst (Figure5CoeffPKE.key_raw p base T (coins j).1 (coins j).2.1)).symm
  have bs (i : Slot u c) : body (slots.symm i) = (coreCipher (primitives p base T) cfg.keys core i).1 := by
    dsimp only [body,Figure5SharedRows.Seeded.trueBody]
    rw [Equiv.apply_symm_apply,pubs]
    exact (Figure5CoeffPKE.enc_raw p base T (cfg.pubs i.1) (core i).1.1 (core i).2.1).symm
  have cts : (fun i => (body (slots.symm i),(core i).1.2)) = coreCipher (primitives p base T) cfg.keys core := by
    funext i
    exact Prod.ext (bs i) rfl
  unfold fromClock fromLabels
  rw [pubs,cts]
  rfl

end
end Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock
