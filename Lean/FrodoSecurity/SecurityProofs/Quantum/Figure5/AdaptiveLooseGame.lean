import SecurityProofs.Quantum.Figure5.AdaptiveLoosePlant

/-! Reduction of the authentic serialized CCA source to an experiment with
independent challenge coins drawn at its adaptively reached issue point. -/
namespace Frodo.Security.Figure5MeasuredCCA.Loose
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence
open QuantumDecapInstrument.Measured QuantumChallengeCell Figure5MixtureSecurity SHAKEMatrix Figure5Expansion
open Frodo.KEM (Profile)
open scoped Classical
open private Figure5MeasuredCCA.avg_pair from SecurityProofs.Quantum.Figure5.MeasuredPublic
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxHeartbeats 380000
set_option maxRecDepth 6500
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

/-- Only the public key and an independent fallback key are used by the
reduction. Prechallenge actions are independent of m,s and the dummy key. -/
def fixedSetup (pk : Pub p) (fb dummy : Field p) (g : G₁ p) (f : F p) : Setup p :=
  publicSetup pk (fb,Vector.replicate _ 0,Vector.replicate _ 0,dummy) g f

def draws (keys : PMF (Pub p)) (φ : Setup p → ℝ) : ℝ :=
  mean keys fun pk => mean (flat (Field p)) fun fb =>
    mean (flat (G₁ p)) fun g => mean (flat (F p)) fun f =>
      mean (flat (Field p)) fun dummy => φ (fixedSetup pk fb dummy g f)

private theorem move_coins (R : Field p → Salt p → Field p → G₁ p → F p → ℝ) :
    mean (flat (Field p × Salt p × Field p)) (fun c => mean (flat (G₁ p)) (fun g =>
      mean (flat (F p)) (R c.1 c.2.1 c.2.2 g))) =
    mean (flat (G₁ p)) (fun g => mean (flat (F p)) (fun f =>
      mean (flat (Field p)) (fun d => mean (flat (Field p × Salt p)) (fun ms => R ms.1 ms.2 d g f)))) := by
  let M := flat (Field p)
  let S := flat (Salt p)
  let G := flat (G₁ p)
  let F₀ := flat (F p)
  rw [mean_switch _ G]
  apply congrArg (mean G); funext g
  rw [mean_switch _ F₀]
  apply congrArg (mean F₀); funext f
  rw [Figure5MeasuredCCA.avg_pair]
  have inner (m : Field p) : mean (flat (Salt p × Field p)) (fun ds => R m ds.1 ds.2 g f) =
      mean M (fun d => mean S (fun s => R m s d g f)) := by
    rw [Figure5MeasuredCCA.avg_pair]
    exact mean_switch S M _
  change mean M (fun m => mean (flat (Salt p × Field p)) (fun ds => R m ds.1 ds.2 g f))=_
  simp only [inner]
  rw [mean_switch M M]
  apply congrArg (mean M);funext d;rw [Figure5MeasuredCCA.avg_pair]

theorem group_public (pr : Ietf.Primitives) (keys : PMF (Pub p)) (A : Strategy p Z) (b : Bool) (w : Z) :
    publicExperiment pr keys A b w = draws keys (fun u =>
      mean (flat (Field p × Salt p)) (fun ms => simulator pr {u with message:=ms.1,salt:=ms.2} A b w)) := by
  unfold publicExperiment draws
  apply congrArg (mean keys); funext pk
  rw [Figure5MeasuredCCA.avg_pair]
  apply congrArg (mean (flat (Field p))); funext fb
  exact move_coins (fun m s d g f => simulator pr (publicSetup pk (fb,m,s,d) g f) A b w)

def plantedGame (base : Ietf.Primitives) (A : Strategy p Z) (bit : Bool) : ℝ :=
  mean (tableLaw p) fun T => let pr := primitives p base T
    draws (seededKeys p pr) (fun u => plant pr u A bit)

private theorem mean_gap {I : Type} [Fintype I] (μ : PMF I) (a b : I → ℝ) (K : ℝ)
    (h : ∀ i, |a i-b i|≤K) : |mean μ a-mean μ b|≤K :=
  (QuantumPuncture.mean_abs_diff ..).trans ((mean_mono μ (fun i _ => h i)).trans_eq (const_mean ..))

theorem simulated_to_plant (base : Ietf.Primitives) (A : Strategy p Z) (B : QROM.Budget)
    (cap : boundedStrategy A B) (bit : Bool) (w : Z) :
    |simulatedGame base A bit w - plantedGame base A bit| ≤ plantCost p B.q B.qD := by
  rw [simulated_public]; unfold plantedGame
  apply mean_gap; intro T
  rw [group_public]; unfold draws
  apply mean_gap; intro pk
  apply mean_gap; intro fb
  apply mean_gap; intro g
  apply mean_gap; intro f
  apply mean_gap; intro d
  exact local_gap _ _ A bit w B.q B.qF B.qD (cap pk)

theorem source_to_plant (base : Ietf.Primitives) (A : Strategy p Z) (B : QROM.Budget)
    (cap : boundedStrategy A B) (w : Z) (spread : B.gamma≤8*p.seedSEBytes) (delta : table4 p≤B.delta) :
    |sourceGame base A true-sourceGame base A false| ≤ |plantedGame base A true-plantedGame base A false| +
      2*plantCost p B.q B.qD + QROM.simulationLoss B + QROM.correctnessLoss B := by
  let S := fun bit => simulatedGame base A bit w
  let P := plantedGame base A
  have h := cca_eq5 base A B cap w spread delta
  have e0 := simulated_to_plant base A B cap false w
  have e1 := simulated_to_plant base A B cap true w
  change |S false-P false|≤_ at e0
  change |S true-P true|≤_ at e1
  rw [abs_sub_comm] at e0
  change _ ≤ |S true-S false|+_+_ at h
  change _ ≤ |P true-P false|+_+_+_
  linarith [abs_sub_le (S true) (P true) (S false),abs_sub_le (P true) (P false) (S false)]

end
end Frodo.Security.Figure5MeasuredCCA.Loose
