import SecurityProofs.Quantum.Figure5.MeasuredBudget

/-! Honest Figure 5 key and challenge coins for an adaptively timed challenge.
The public circuit and its initial quantum state see only the public key. -/
namespace Frodo.Security.Figure5MeasuredCCA
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QuantumDecapInstrument.Sequence QuantumDecapInstrument.FirstFailure Figure5Expansion
open Figure5MixtureSecurity SHAKEMatrix
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option maxRecDepth 6000
set_option maxHeartbeats 900000
set_option linter.unusedSectionVars false

/-- Independent uniform key-noise seed, matrix-seed input, rejection key,
challenge message, salt, and random comparison key. -/
abbrev Coins (p : Profile) := Seed p × Ietf.Bytes 16 × Field p × Field p × Salt p × Field p
variable {p : Profile} {Z : Type} [Fintype Z]

def setup (pr : Ietf.Primitives) (c : Coins p) (g : G₁ p) (f : F p) : Setup p :=
  let (r,z,fb,m,s,dummy) := c
  let o := AlgebraicIetf.ops p pr
  let ks := Algebraic.pkeKeygen o (o.matrixSeed z) r
  ⟨ks.1,ks.2,fb,g,f,m,s,dummy⟩

theorem setup_honest (base : Ietf.Primitives) (T : Table p) (c : Coins p) (g : G₁ p) (f : F p) :
    let pr := primitives p base T
    let u := setup pr c g f
    (u.pk,u.sk) = Algebraic.pkeKeygen (AlgebraicIetf.ops p pr) ((AlgebraicIetf.ops p base).matrixSeed c.2.1) c.1 := by
  change Algebraic.pkeKeygen (AlgebraicIetf.ops p (primitives p base T)) ((primitives p base T).shake p.xof (Ietf.octets c.2.1) 16) c.1 = _
  rw [master_seed]
  rfl

structure Strategy (p : Profile) (Z : Type) [Fintype Z] where
  initial : Pub p → State Z
  unit : ∀ pk, ‖initial pk‖=1
  play : Pub p → Program p Z true

def boundedStrategy (A : Strategy p Z) (b : QROM.Budget) :=
  ∀ pk, fits (A.play pk) b.q b.qF b.qD

def treeFor (pr : Ietf.Primitives) (u : Setup p) (A : Strategy p Z) (branch : Bool) (w : Z) :=
  lower pr u branch w (A.play u.pk) none

def simulator [LinearOrder (Derive p)] (pr : Ietf.Primitives) (u : Setup p)
    (A : Strategy p Z) (branch : Bool) (w : Z) : ℝ :=
  Measured.run .sim pr (treeFor pr u A branch w) (uniformTable (fresh (A.initial u.pk)))

/-- The simulated branch samples one shared ideal noise expansion and one
independent table for each of the digest and final-hash channels. -/
def simulatedGame [LinearOrder (Derive p)] (base : Ietf.Primitives) (A : Strategy p Z)
    (branch : Bool) (w : Z) : ℝ :=
  mean (flat (Coins p)) fun c => mean (flat (G₁ p)) fun g => mean (flat (F p)) fun f =>
    mean (tableLaw p) fun T => let pr := primitives p base T
                               simulator pr (setup pr c g f) A branch w

theorem mean_switch {I J : Type} [Fintype I] [Fintype J] (μ : PMF I) (ν : PMF J) (k : I → J → ℝ) :
    mean μ (fun i => mean ν (k i)) = mean ν (fun j => mean μ (fun i => k i j)) := by
  simp only [mean,Finset.mul_sum]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl
  intro j _
  exact Finset.sum_congr rfl fun i _ => mul_left_comm ..

open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure from SecurityProofs.Quantum.Figure5.QuantumRecovery

private theorem mean_three {R I J K : Type} [Fintype R] [Fintype I] [Fintype J] [Fintype K]
    (ρ : PMF R) (μ : PMF I) (ν : PMF J) (ξ : PMF K) (split : R → I × J × K)
    (law : ρ.bind (fun r => PMF.pure (split r)) =
      μ.bind (fun i => ν.bind (fun j => ξ.bind (fun k => PMF.pure (i,j,k))))) (u : I → J → K → ℝ) :
    mean ρ (fun r => u (split r).1 (split r).2.1 (split r).2.2) =
      mean μ (fun i => mean ξ (fun k => mean ν (fun j => u i j k))) := by
  have e := congrArg (fun (D : PMF (I × J × K)) => mean D (fun t => u t.1 t.2.1 t.2.2)) law
  change mean (ρ.bind _) _ = mean (μ.bind _) _ at e
  simp only [Figure5QuantumCPA.mean_bind,Figure5QuantumCPA.mean_pure] at e
  exact e.trans (congrArg (mean μ) (funext fun i => mean_switch ν ξ (u i)))

theorem mean_xof (k : G₁ p → G₂ p → F p → ℝ) :
    mean (flat (Raw p)) (fun raw => let v := restrictions p raw; k v.1 v.2.1 v.2.2) =
      mean (flat (G₁ p)) (fun g => mean (flat (F p)) (fun f => mean (flat (G₂ p)) (fun h => k g h f))) :=
  mean_three (flat (Raw p)) (flat (G₁ p)) (flat (G₂ p)) (flat (F p)) (restrictions p)
    (xof_law p (fun g h f => PMF.pure (g,h,f))) k

theorem average_gap {I : Type} [Fintype I] (μ : PMF I) (r s : I → ℝ) (e : ℝ)
    (bound : ∀ i, |r i-s i| ≤ e) : |mean μ r - mean μ s| ≤ e :=
  (QuantumPuncture.mean_abs_diff μ r s).trans ((mean_mono μ (fun i _ => bound i)).trans_eq (const_mean μ e))

end
end Frodo.Security.Figure5MeasuredCCA
