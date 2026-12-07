import SecurityProofs.Quantum.Figure5.MeasuredSecurity

/-! Remove the secret matrix from the adaptive extracted-decapsulation game.
The resulting experiment draws only an ordinary seeded FrodoPKE public key
and an independent implicit-rejection key. -/
namespace Frodo.Security.Figure5MeasuredCCA
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QuantumDecapInstrument.Sequence Figure5Expansion Figure5MixtureSecurity SHAKEMatrix
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option maxHeartbeats 850000
set_option maxRecDepth 6500
set_option linter.unusedSectionVars false
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

theorem sim_ignores_secret (pr : Ietf.Primitives) (u : Setup p) (sk : Secret p)
    (b : Bool) (w : Z) {i : Bool} (P : Program p Z i) (hist : Option (Cipher p)) (v) :
    Measured.run .sim pr (lower pr {u with sk := sk} b w P hist) v =
      Measured.run .sim pr (lower pr u b w P hist) v := by
  induction P generalizing hist v with
  | done => rfl
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => exact ih hist _
  | observe L t ih =>
    apply Finset.sum_congr rfl
    exact fun o _ => ih o.2 hist _
  | decap ct t ih =>
    simp only [lower]
    split
    · exact ih none hist v
    · simp only [Measured.run]
      apply Finset.sum_congr rfl
      intro o _
      exact ih (some o.2) hist _
  | challenge t ih =>
    simp only [lower,Measured.run]
    apply Finset.sum_congr rfl
    intro o _
    cases e : o.1 with
    | none => simp only [e]; rfl
    | some y =>
      simp only [e]
      exact ih (publication pr u b y).1 (publication pr u b y).2 _ _

abbrev PublicCoins (p : Profile) := Field p × Field p × Salt p × Field p

private def dummySecret (p : Profile) : Secret p := fun _ _ => ⟨0,by positivity⟩

def publicSetup (pk : Pub p) (c : PublicCoins p) (g : G₁ p) (f : F p) : Setup p :=
  ⟨pk,dummySecret p,c.1,g,f,c.2.1,c.2.2.1,c.2.2.2⟩

def publicExperiment (pr : Ietf.Primitives) (keys : PMF (Pub p)) (A : Strategy p Z)
    (b : Bool) (w : Z) : ℝ :=
  mean keys fun pk => mean (flat (PublicCoins p)) fun c =>
    mean (flat (G₁ p)) fun g => mean (flat (F p)) fun f => simulator pr (publicSetup pk c g f) A b w

open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private SHAKEMatrix.flat_pair from SecurityProofs.Shared.SHAKEMatrix

private theorem avg_pair {I J : Type} [Fintype I] [Fintype J] [Nonempty I] [Nonempty J] (f : I × J → ℝ) :
    mean (flat (I×J)) f = mean (flat I) (fun i => mean (flat J) (fun j => f (i,j))) := by
  rw [←SHAKEMatrix.flat_pair]
  simp only [PMF.map,Figure5QuantumCPA.mean_bind,Function.comp_apply,Figure5QuantumCPA.mean_pure]

private theorem move_last {I J K U : Type} [Fintype I] [Fintype J] [Fintype K] [Fintype U]
    (μ : PMF I) (ν : PMF J) (ξ : PMF K) (η : PMF U) (f : I → J → K → U → ℝ) :
    mean μ (fun i => mean ν (fun j => mean ξ (fun k => mean η (f i j k)))) =
      mean η (fun u => mean μ (fun i => mean ν (fun j => mean ξ (fun k => f i j k u)))) := by
  simp_rw [mean_switch ξ η,mean_switch ν η,mean_switch μ η]

set_option maxRecDepth 8000 in
private theorem frozen_public (pr : Ietf.Primitives) (A : Strategy p Z) (b : Bool) (w : Z) :
    mean (flat (Coins p)) (fun c => mean (flat (G₁ p)) (fun g => mean (flat (F p)) (fun f =>
      simulator pr (setup pr c g f) A b w))) =
      publicExperiment pr (seededKeys p pr) A b w := by
  letI : Fintype (AlgebraicIetf.domains p).MasterSeed := inferInstanceAs (Fintype (Ietf.Bytes 16))
  change mean (flat (Seed p × Ietf.Bytes 16 × PublicCoins p)) _ = publicExperiment pr _ A b w
  rw [avg_pair]
  unfold publicExperiment seededKeys
  simp only [PMF.map,Figure5QuantumCPA.mean_bind,Function.comp_apply,Figure5QuantumCPA.mean_pure]
  apply congrArg (mean (flat (Seed p)))
  funext r
  rw [avg_pair]
  let ν : PMF (Ietf.Bytes 16) := flat _
  let pk (z : Ietf.Bytes 16) : Pub p :=
    (Algebraic.pkeKeygen (AlgebraicIetf.ops p pr) ((AlgebraicIetf.ops p pr).matrixSeed z) r).1
  let test (k : Pub p) : ℝ := mean (flat (PublicCoins p)) fun c =>
    mean (flat (G₁ p)) fun g => mean (flat (F p)) fun f => simulator pr (publicSetup k c g f) A b w
  change mean ν _ = mean (ν.bind (PMF.pure ∘ pk)) test
  have law : mean (ν.bind (PMF.pure ∘ pk)) test = mean ν (fun z => test (pk z)) :=
    (Figure5QuantumCPA.mean_bind ν (PMF.pure ∘ pk) test).trans
      (congrArg (mean ν) (funext fun z => Figure5QuantumCPA.mean_pure (pk z) test))
  rw [law]
  apply congrArg (mean ν)
  funext z
  dsimp only [test]
  apply congrArg (mean (flat (PublicCoins p)))
  funext c
  apply congrArg (mean (flat (G₁ p)))
  funext g
  apply congrArg (mean (flat (F p)))
  funext f
  let u := setup pr (r,z,c) g f
  exact (sim_ignores_secret pr u (dummySecret p) b w (A.play u.pk) none (uniformTable (fresh (A.initial u.pk)))).symm

set_option maxRecDepth 8000 in
theorem simulated_public (base : Ietf.Primitives) (A : Strategy p Z) (b : Bool) (w : Z) :
    simulatedGame base A b w = mean (tableLaw p) (fun T => let pr := primitives p base T
      publicExperiment pr (seededKeys p pr) A b w) := by
  unfold simulatedGame
  rw [move_last]
  apply congrArg (mean (tableLaw p))
  funext T
  exact frozen_public (primitives p base T) A b w

end
end Frodo.Security.Figure5MeasuredCCA
