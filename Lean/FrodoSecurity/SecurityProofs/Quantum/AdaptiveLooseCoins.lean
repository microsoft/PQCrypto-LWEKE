import SecurityProofs.Quantum.AdaptiveLoosePKE
import SecurityProofs.Quantum.Figure5.AdaptiveLooseCoupled

/-! Exact sampling order for a PKE monitor that starts its adaptive prefix
on its own state. The retained message is used only by the test for a hit. -/
namespace Frodo.Security.QuantumAdaptiveLoose
open Frodo Figure5Profile Figure5QuantumCPA Figure5QuantumMonitor Figure5MixtureSecurity SHAKEMatrix 
open QuantumPuncture QROM Figure5MeasuredCCA Figure5MeasuredCCA.Loose
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxRecDepth 6000
set_option maxHeartbeats 400000
variable {p : Profile} {I T : Type} [Fintype I] [Fintype T]
open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure Figure5QuantumCPA.preDraw Figure5QuantumCPA.postDraw
  from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private Figure5MeasuredCCA.avg_pair from SecurityProofs.Quantum.Figure5.MeasuredPublic
open private QuantumAdaptiveLoose.expected from SecurityProofs.Quantum.AdaptiveLoosePKE
abbrev KeyCoins (p : Profile) :=
  Pub p → Field p → G₁ p → (Field p × Salt p) → Seed p → Field p → F p → Field p → ℝ

def observeDraw (f : KeyCoins p) (fb : Field p) : Draw p → ℝ
  | ((pk,m,r),(s,g),(_,z,F₀),k) => f pk fb g (m,s) r z F₀ k

theorem coins_joint (keys : PMF (Pub p)) (f : KeyCoins p) :
    Loose.coins keys f = mean (flat (Field p)) (fun fb => mean (joint p keys) (observeDraw f fb)) := by
  unfold Loose.coins
  simp only [joint,challenge,privateCoins,Figure5QuantumCPA.preDraw,Figure5QuantumCPA.postDraw,
    Figure5QuantumCPA.mean_bind,Figure5QuantumCPA.mean_pure,observeDraw,const_mean]
  let M := flat (Field p)
  let R := flat (Seed p)
  let S := flat (Salt p)
  let G := flat (G₁ p)
  rw [mean_switch keys M]
  apply congrArg (mean M);funext fb
  apply congrArg (mean keys);funext pk
  simp_rw [Figure5MeasuredCCA.avg_pair (I:=Field p) (J:=Salt p)]
  rw [mean_switch G M]
  apply congrArg (mean M);funext m
  rw [mean_switch G S]
  conv_rhs => rw [mean_switch R S]
  apply congrArg (mean S);funext s
  rw [mean_switch G R]

abbrev ShortFamily (p : Profile) (I : Type) [Fintype I] :=
  Pub p → Body p → Salt p → G₁ p → Field p → F p → Run p I

def extend (A : ShortFamily p I) : Family p I := fun pk c s g _ z f => A pk c s g z f

def hitCoins (pr : Ietf.Primitives) (A : Field p → ShortFamily p I) : KeyCoins p := fun pk fb g ms r z f k =>
  let run := A fb pk ((pke p pr).encrypt pk ms.1 r) ms.2 g z f
  hit run.tree (ms.1,k) run.input

theorem monitor_mean (μ : PMF T) (pr : T→Ietf.Primitives) (keys : T→PMF (Pub p)) (B : T→Field p→ShortFamily p I) :
    mean μ (fun t => Loose.coins (keys t) (hitCoins (pr t) (B t))) =
      Hybrid.win (sharedBranch μ pr keys (fun t fb => extend (B t fb)) true) := by
  rw [QuantumAdaptiveLoose.expected]
  apply congrArg (mean μ);funext t
  rw [coins_joint]
  apply congrArg (mean (flat (Field p)));funext fb
  exact (Figure5QuantumMonitorIND.true_branch (pr t) (keys t) (observe (extend (B t fb))) (valid _)).symm

theorem monitor_bound (μ : PMF T) (pr : T→Ietf.Primitives) (keys : T→PMF (Pub p)) (B : T→Field p→ShortFamily p I)
    (q : ℕ) (cap : ∀t fb,Bounded (extend (B t fb)) q) :
    mean μ (fun t => Loose.coins (keys t) (hitCoins (pr t) (B t))) ≤
      sharedAdv μ pr keys (fun t fb => extend (B t fb)) + blindLoss p q := by
  let A := fun t fb => extend (B t fb)
  have low (t : T) : mean (flat (Field p)) (fun fb => Hybrid.win (seededBranch (pr t) (keys t) (tester (A t fb)) false)) ≤ blindLoss p q :=
    (mean_mono _ (fun fb _ => dummy (pr t) (keys t) (A t fb) q (cap t fb))).trans_eq (const_mean ..)
  have all := (mean_mono μ (fun t _ => low t)).trans_eq (const_mean ..)
  rw [←QuantumAdaptiveLoose.expected] at all
  rw [monitor_mean,shared_gap]
  linarith [le_abs_self (Hybrid.win (sharedBranch μ pr keys A true)-Hybrid.win (sharedBranch μ pr keys A false))]

end
end Frodo.Security.QuantumAdaptiveLoose
