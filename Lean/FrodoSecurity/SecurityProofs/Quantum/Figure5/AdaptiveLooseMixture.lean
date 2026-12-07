import SecurityProofs.Quantum.Figure5.AdaptiveLooseSecurity

/-! One PKE experiment with public expansion and independent auxiliary
simulation coins. The strategy, including both initial state and schedule,
can depend on the sampled context. -/
namespace Frodo.Security.Figure5MeasuredCCA.Loose.Context
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence
open Figure5MixtureSecurity SHAKEMatrix Figure5Expansion QuantumAdaptiveLoose
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance 2000] Figure5MeasuredCCA.deriveEq
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxHeartbeats 400000
set_option maxRecDepth 6000
variable {p : Profile} {E Z : Type} [Fintype E] [Fintype Z] [LinearOrder (Derive p)]
open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure from SecurityProofs.Quantum.Figure5.QuantumRecovery

def law (p : Profile) (μ : PMF E) := μ.bind fun e => (tableLaw p).map (fun t => (e,t))

theorem joint_mean (μ : PMF E) (φ : E × Table p → ℝ) :
    mean (law p μ) φ = mean μ (fun e => mean (tableLaw p) (fun t => φ (e,t))) := by
  simp only [law,PMF.map,Figure5QuantumCPA.mean_bind,Figure5QuantumCPA.mean_pure,Function.comp_apply]

abbrev StrategyFamily (p : Profile) (E Z : Type) [Fintype Z] := E → Table p → Strategy p Z

def publicGame (base : Ietf.Primitives) (μ : PMF E) (A : StrategyFamily p E Z) (b : Bool) :=
  mean (law p μ) fun h =>
    let pr := primitives p base h.2
    coupled pr (seededKeys p pr) (A h.1 h.2) b false

def advantage (base : Ietf.Primitives) (μ : PMF E) (A : StrategyFamily p E Z) :=
  let pr := fun h : E × Table p => primitives p base h.2
  sharedAdv (law p μ) pr (fun h => seededKeys p (pr h))
    (fun h fb => extend (Prefix.family (pr h) (A h.1 h.2) fb))

theorem public_recovery (base : Ietf.Primitives) (μ : PMF E) (A : StrategyFamily p E Z) (B : QROM.Budget)
    (cap : ∀e t, boundedStrategy (A e t) B) :
    let q := B.q+B.qF
    |publicGame base μ A true-publicGame base μ A false| ≤
      carryCost q*occScale p (B.q+B.qD)+4*Real.sqrt ((q:ℝ)*(advantage base μ A+blindLoss p q)) := by
  intro q
  let pr := fun h : E × Table p => primitives p base h.2
  let keys := fun h => seededKeys p (pr h)
  let A' := fun h : E × Table p => A h.1 h.2
  let mon := fun h => Prefix.family (pr h) (A' h)
  let C := carryCost q
  have hc : 0≤C := by dsimp [C,carryCost];positivity
  have localEnv (t : E × Table p) := coins_envelope (keys t) (x:=answerCoins (pr t) (A' t) true)
    (y:=answerCoins (pr t) (A' t) false) (e:=occCoins (pr t) (A' t) C) (h:=hitCoins (pr t) (mon t)) (q:=q)
    (fun pk fb g ms r z f k => ⟨(hit_bounds ..).1,session_recovery (pr t) (A' t) B (cap t.1 t.2) pk fb g ms r z f k⟩)
  apply (mean_envelope (law p μ) localEnv).2.trans
  apply add_le_add
  · exact (mean_mono _ fun t _ => occCoins_le (pr t) (keys t) (A' t) B (cap t.1 t.2) C hc).trans_eq (const_mean ..)
  · exact mul_le_mul_of_nonneg_left (Real.sqrt_le_sqrt (mul_le_mul_of_nonneg_left
      (monitor_bound (law p μ) pr keys mon q (fun t => Prefix.family_cap (pr t) (A' t) B (cap t.1 t.2)))
      (Nat.cast_nonneg q))) (by norm_num)

end
end Frodo.Security.Figure5MeasuredCCA.Loose.Context
