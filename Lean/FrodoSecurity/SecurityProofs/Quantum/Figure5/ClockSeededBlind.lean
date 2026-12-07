import SecurityProofs.Quantum.Figure5.ClockSaltBlind
import SecurityProofs.Quantum.Figure5.ExpansionTransfer.SharedTransfer

/-! Exact ideal seeded-design averaging for a terminal address event.
The clock builder sees the public keys, bodies and salts, but no hidden
message or prekey tape; the latter are used only in the terminal event. -/
namespace Frodo.Security.Figure5ClockBlind
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture Figure5MultiParallelCPA Figure5MixtureSecurity
open Frodo.Security.Figure5SharedRows.Seeded
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5Profile.finitePub Figure5QuantumCPA.bodyFinite
set_option linter.unusedSectionVars false
set_option maxRecDepth 7000
set_option maxHeartbeats 520000
open private Figure5QuantumCPA.atom_bind from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private Figure5SharedExpansion.mean_comm from SecurityProofs.Quantum.Figure5.ExpansionTransfer.SharedTransfer
open private Figure5ClockBlind.success_cap from SecurityProofs.Quantum.Figure5.ClockSaltBlind
variable {p : Profile} {I : Type} [Fintype I] {u c N Q : ℕ}

/-- The acceptance event is applied to the one address already emitted. -/
def terminalTest (C : Clock I (Addr p) Q) (mark : Finset (Addr p)) (pos : 0<Q) : PMF Bool :=
  PMF.bernoulliENNReal (ENNReal.ofReal (C.success mark)) (by
    rw [←ENNReal.ofReal_one]; exact ENNReal.ofReal_le_ofReal (Figure5ClockBlind.success_cap C pos mark))

@[simp] theorem terminalTest_win (C : Clock I (Addr p) Q) (mark : Finset (Addr p)) (pos : 0<Q) :
    Hybrid.win (terminalTest C mark pos) = C.success mark := by
  have nn : 0 ≤ C.success mark := Finset.sum_nonneg fun _ _ => ENNReal.toReal_nonneg
  simp [Hybrid.win,terminalTest,PMF.bernoulliENNReal,ENNReal.toReal_ofReal nn]

/-- Salt repetitions are charged under the original uniform law, not
conditioned away from the public labels or the controller. This statement
makes no independence claim in the real seeded design. -/
theorem ideal_recovery_mean (base : Ietf.Primitives) (z : Fin u → Ietf.Bytes 16) (recv : Fin N → Fin u)
    (msg : MultiSecrets p u c → Fin N → Field p) (η : ℕ) (pos : 0<Q)
    (C : (Slot u c → Salt p) → (Fin u → Pub p) → (Fin N → Body p) → Clock I (Addr p) Q) :
    mean (SHAKEMatrix.flat (Slot u c → Salt p)) (fun salts =>
      mean (SHAKEMatrix.flat (MultiSecrets p u c)) (fun hidden =>
        Hybrid.win (event base z recv (msg hidden)
          (fun pk ct => terminalTest (C salts pk ct) (multiMarked p salts hidden) pos) false false))) ≤
      (η : ℝ)/Fintype.card (Field p) +
        (((u*c).choose (η+1):ℕ):ℝ)/(Fintype.card (Salt p):ℝ)^η := by
  let μ := SHAKEMatrix.flat (Slot u c → Salt p)
  let ν := SHAKEMatrix.flat (MultiSecrets p u c)
  let m0 : Fin N → Field p := fun _ => Vector.replicate p.secBytes 0
  have point (salts : Slot u c → Salt p) (hidden : MultiSecrets p u c) :
      Hybrid.win (event base z recv (msg hidden)
        (fun pk ct => terminalTest (C salts pk ct) (multiMarked p salts hidden) pos) false false) =
      mean (publicDesigns (p:=p) base z false) (fun X => mean (encLabels recv X false) fun rs =>
        (C salts (pub base z X) (cts base m0 rs)).success (multiMarked p salts hidden)) := by
    rw [ideal_blind base z recv (msg hidden) m0]
    simp only [event,Hybrid.win,Figure5QuantumCPA.atom_bind]
    apply congrArg (mean (publicDesigns (p:=p) base z false)); funext X
    apply congrArg (mean (encLabels recv X false)); funext rs
    exact terminalTest_win _ _ pos
  simp only [point]
  rw [show (mean μ (fun salts => mean ν (fun hidden => mean (publicDesigns (p:=p) base z false) (fun X =>
    mean (encLabels recv X false) fun rs =>
      (C salts (pub base z X) (cts base m0 rs)).success (multiMarked p salts hidden))))) =
    mean (publicDesigns (p:=p) base z false) (fun X => mean (encLabels recv X false) fun rs =>
      mean μ (fun salts => mean ν (fun hidden =>
        (C salts (pub base z X) (cts base m0 rs)).success (multiMarked p salts hidden)))) from ?_]
  · apply (mean_mono _ fun X _ => mean_mono _ fun rs _ =>
        uniform_salt_recovery pos η (fun salts => C salts (pub base z X) (cts base m0 rs))) |>.trans
    simpa only [const_mean] using (le_rfl :
      ((η : ℝ)/Fintype.card (Field p) + (((u*c).choose (η+1):ℕ):ℝ)/(Fintype.card (Salt p):ℝ)^η) ≤ _)
  · let S := fun (salts : Slot u c → Salt p) (hidden : MultiSecrets p u c)
        (X : Fin u → KeyDesign p) (rs : Fin N → EncLabels p) =>
        (C salts (pub base z X) (cts base m0 rs)).success (multiMarked p salts hidden)
    have e (salts : Slot u c → Salt p) :
        mean ν (fun hidden => mean (publicDesigns (p:=p) base z false) (fun X =>
          mean (encLabels recv X false) (S salts hidden X))) =
        mean (publicDesigns (p:=p) base z false) (fun X => mean (encLabels recv X false) fun rs =>
          mean ν (fun hidden => S salts hidden X rs)) := by
      rw [Figure5SharedExpansion.mean_comm ν (publicDesigns (p:=p) base z false)]
      apply congrArg (mean (publicDesigns (p:=p) base z false)); funext X
      exact Figure5SharedExpansion.mean_comm ν _ _
    change (mean μ (fun salts => mean ν (fun hidden => mean (publicDesigns (p:=p) base z false) (fun X =>
      mean (encLabels recv X false) (S salts hidden X))))) = _
    simp only [e]
    rw [Figure5SharedExpansion.mean_comm μ (publicDesigns (p:=p) base z false)]
    apply congrArg (mean (publicDesigns (p:=p) base z false)); funext X
    exact Figure5SharedExpansion.mean_comm μ _ _

end
end Frodo.Security.Figure5ClockBlind
