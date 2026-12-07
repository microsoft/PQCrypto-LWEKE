import SecurityProofs.Quantum.Figure5.AdaptiveLooseMixture
import SecurityProofs.Quantum.Figure5.AdaptiveLooseContextSource

/-! Single-user security with arbitrary finite auxiliary simulation randomness
and a strategy specialized to each realized expansion table. -/
namespace Frodo.Security.Figure5MeasuredCCA.Loose.Context
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture
open Figure5MixtureSecurity SHAKEMatrix Figure5Expansion QuantumAdaptiveLoose
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance 2000] Figure5MeasuredCCA.deriveEq
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxHeartbeats 400000
set_option maxRecDepth 6500
variable {p : Profile} {E Z : Type} [Fintype E] [Fintype Z] [LinearOrder (Derive p)]
open private Frodo.Security.Figure5MeasuredCCA.Loose.register_inhabited from SecurityProofs.Quantum.Figure5.AdaptiveLooseSecurity

def source (base : Ietf.Primitives) (μ : PMF E) (A : StrategyFamily p E Z) (b : Bool) :=
  mean μ fun e => mean (tableLaw p) fun t => frozenSource base t (A e t) b

theorem source_const (base : Ietf.Primitives) (μ : PMF E) (A : Strategy p Z) (b : Bool) :
    source base μ (fun _ _ => A) b = sourceGame base A b := by
  unfold source
  rw [const_mean]
  exact mean_switch (tableLaw p) (flat (Coins p)) _

def bound (p : Profile) (B : QROM.Budget) (ε : ℝ) : ℝ :=
  let q := B.q+B.qF
  carryCost q*occScale p (B.q+B.qD)+4*Real.sqrt ((q:ℝ)*(ε+blindLoss p q))+
    2*(QROM.simulationLoss B/2+QROM.correctnessLoss B+plantCost p B.q B.qD+((B.qF:ℝ)+B.qD)*PreHash.price p)

/-- The bit is chosen once and the tester is run once, with the auxiliary
simulation randomness independent of the seeded challenge and target key. -/
theorem source_security (base : Ietf.Primitives) (μ : PMF E) (A : StrategyFamily p E Z) (B : QROM.Budget)
    (cap : ∀e T,boundedStrategy (A e T) B) (spread : B.gamma≤8*p.seedSEBytes) (delta : table4 p≤B.delta) :
    |source base μ A true-source base μ A false| ≤ bound p B (advantage base μ A) := by
  let e := Classical.choose μ.support_nonempty
  let t := Classical.choose (tableLaw p).support_nonempty
  let w := Classical.choice (Frodo.Security.Figure5MeasuredCCA.Loose.register_inhabited base (A e t))
  let L := QROM.simulationLoss B/2+QROM.correctnessLoss B+plantCost p B.q B.qD+((B.qF:ℝ)+B.qD)*PreHash.price p
  have h (b : Bool) : |source base μ A b-publicGame base μ A b|≤L := by
    unfold source publicGame
    rw [joint_mean]
    exact avg_gap μ _ _ L (fun i => table_late base (A i) B (cap i) w spread delta b)
  have e1 := h true
  have e0 := h false
  rw [abs_sub_comm] at e0
  have late := public_recovery base μ A B cap
  dsimp only at late
  unfold bound
  dsimp only [L] at e0 e1 ⊢
  linarith only [e1,e0,late,abs_sub_le (source base μ A true) (publicGame base μ A true) (source base μ A false),
    abs_sub_le (publicGame base μ A true) (publicGame base μ A false) (source base μ A false)]

end
end Frodo.Security.Figure5MeasuredCCA.Loose.Context
