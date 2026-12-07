import SecurityProofs.Quantum.Figure5.ExtractTerminalCPA

/-! With no external public queries, even the challenge-conditioned
recorded terminal decapsulation is exactly independent of programming F
at the challenge. The two instances share their full compressed G₂ state. -/
namespace Frodo.Security.Figure5ExtractSchedule
open Frodo Figure5Profile Figure5QuantumCPA Figure5ExtractGates Figure5ExtractReply
open QuantumPuncture QROM QuantumDecapInstrument
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
local instance (priority := 2000) deriveEqTerminalZero (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _
set_option maxRecDepth 6000
set_option maxHeartbeats 250000
set_option linter.unusedSectionVars false
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]
open private typed_f from SecurityProofs.Quantum.Figure5.ExtractTerminalCPA

theorem terminal_off (pr : Ietf.Primitives) (pk : Pub p) (sk : Algebraic.Mat p.d p.n 8)
    (d fb : Field p) (ch ct : Cipher p) (legal : ct≠ch) (k z : Field p) (f : F p)
    (V : Field p → Finset Z) (v : Input p Z) :
    let r := fun h => wireRequest p pk sk d fb ct (Figure5MeasuredCCA.rawFinal p h)
    Measured.run .sim pr (terminal (r (Function.update f (ch.1,ch.2,k) z)) V) v =
      Measured.run .sim pr (terminal (r f) V) v := by
  intro r
  let ft := Function.update f (ch.1,ch.2,k) z
  have same (t : Option (Derive p)) (db : Figure5ExtractQuery.Database p) :
      simulatedReply pr (r ft) t db = simulatedReply pr (r f) t db := by
    rw [←wire_key pr pk sk d fb ct (Figure5MeasuredCCA.rawFinal p ft),←wire_key pr pk sk d fb ct (Figure5MeasuredCCA.rawFinal p f),typed_f,typed_f]
    apply Function.update_of_ne
    intro eq
    exact legal (congrArg (fun j : Final p => (j.1,j.2.1)) eq)
  have e (t : Option (Derive p)) (k' : Field p) : Measured.branch .sim pr (r ft) v t k' =
      Measured.branch .sim pr (r f) v t k' := by
    ext ⟨zz,db⟩
    simp only [Measured.branch,WithLp.equiv_symm_apply,PiLp.toLp_apply,Measured.key,same];rfl
  simp only [terminal,Measured.run]
  apply Finset.sum_congr rfl
  intro o _
  rw [e o.1 o.2]

theorem terminal_zero (pr : Ietf.Primitives) (keys : PMF (Pub p)) (sk : Pub p → Algebraic.Mat p.d p.n 8)
    (fb : Field p) (ψ : Pub p → State Z) (unit : ∀ pk, ‖ψ pk‖=1) (A : ResponseFamily p Z) :
    Figure5ExtractGame.game pr keys (measuredExperiment pr sk fb ψ unit A) true =
      Figure5ExtractGame.game pr keys (measuredExperiment pr sk fb ψ unit A) false := by
  rw [Figure5ExtractGame.coupled,Figure5ExtractGame.coupled]
  apply congrArg (PMF.bind (joint p keys))
  funext t
  rcases t with ⟨⟨pk,m,r⟩,⟨s,g⟩,⟨h,z,f⟩,k⟩
  let c := (pke p pr).encrypt pk m r
  let T := A pk c s z (g pk)
  have e := terminal_off pr pk (sk pk) (g pk) fb (c,s) T.ct T.legal k z f T.visible (pinned (g pk,m,s) (r,k) (ψ pk))
  simp only [Figure5ExtractGame.branch,if_true,if_false,Bool.false_eq_true,measuredExperiment]
  congr 1
  exact congrArg ENNReal.ofReal e

end
end Frodo.Security.Figure5ExtractSchedule
