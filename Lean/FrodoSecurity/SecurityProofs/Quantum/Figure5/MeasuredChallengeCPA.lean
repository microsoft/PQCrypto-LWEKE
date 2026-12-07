import SecurityProofs.Quantum.Figure5.MeasuredPublic
import SecurityProofs.Quantum.Figure5.MeasuredSplit
import SecurityProofs.Quantum.Figure5.ExtractGame

/-! A challenge-first adaptive Figure 5 continuation inside the extractable
CPA game. The continuations see the public key, ciphertext and displayed key.
Their evaluator retains the challenger's pinned oracle cell privately. -/
namespace Frodo.Security.Figure5MeasuredCCA.ChallengeCPA
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QuantumDecapInstrument.Sequence Figure5MixtureSecurity SHAKEMatrix Figure5Expansion
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
local instance (priority := 2000) deriveEq (p : Profile) [l : LinearOrder (Derive p)] : DecidableEq (Derive p) := l.toDecidableEq
set_option maxHeartbeats 180000
set_option maxRecDepth 6500
set_option linter.unusedSectionVars false
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

abbrev Tail (p : Profile) (Z : Type) [Fintype Z] := Pub p → Cipher p → Field p → Program p Z false

def strategy (initial : Pub p → State Z) (unit : ∀ pk, ‖initial pk‖=1) (tail : Tail p Z) : Strategy p Z :=
  ⟨initial,unit,fun pk => .challenge (tail pk)⟩

def afterSetup (pk : Pub p) (fb : Field p) (g : G₁ p) (f : F p) :=
  publicSetup pk (fb,Vector.replicate _ 0,Vector.replicate _ 0,Vector.replicate _ 0) g f

/-- After issue the source tree has no operation that reads the challenge
coins or the hidden bit. Refused calls retain the published ciphertext. -/
theorem after_lower (pr : Ietf.Primitives) (pk : Pub p) (fb m : Field p) (s : Salt p) (dummy : Field p)
    (g : G₁ p) (f : F p) (bit : Bool) (w : Z) {i : Bool} (P : Program p Z i) (spent : i=false)
    (hist : Option (Cipher p)) :
    lower pr (publicSetup pk (fb,m,s,dummy) g f) bit w P hist =
      lower pr (afterSetup pk fb g f) false w P hist := by
  induction P generalizing hist with
  | done => rfl
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => simp only [lower,ih spent] <;> rfl
  | observe label tail ih =>
    simp only [lower]
    congr 1
    funext o
    exact ih o.2 spent hist
  | decap ct tail ih =>
    simp only [lower]
    split
    · exact ih none spent hist
    · congr 1
      funext k
      exact ih (some k) spent hist
  | challenge _ _ => contradiction

private theorem tag_norm (y : Pair p) (v : Ket (Derive p) (Pair p) Z) : ‖tag y v‖=‖v‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  simp only [PiLp.norm_sq_eq_of_L2,Fintype.sum_prod_type]
  rw [Finset.sum_eq_single (some y)]
  · simp [tag]
  · intro a _ ne; simp [tag,ne]
  · simp

theorem pinned_unit (a : Derive p) (y : Pair p) (ψ : State Z) (unit : ‖ψ‖=1) :
    ‖tag y (Figure5ExtractReply.pinned a y ψ)‖=1 := by
  rw [tag_norm]
  apply (sq_eq_sq₀ (norm_nonneg _) zero_le_one).mp
  apply (compress_weight (X:=Derive p) (Y:=Pair p) (Z:=Z) (Figure5ExtractReply.pinned a y ψ)).symm.trans
  have same : QuantumExtract.bornWeight (compress (Figure5ExtractReply.pinned a y ψ)) = ‖QuantumChallengeCell.conditioned a y ψ‖^2 := by
    simp only [QuantumExtract.bornWeight,Figure5ExtractReply.compress_pinned,PiLp.norm_sq_eq_of_L2,Fintype.sum_prod_type]
  let N (dec : DecidableEq (Derive p)) : ℝ :=
    letI := dec
    ‖QuantumChallengeCell.conditioned a y ψ‖
  let dec := (inferInstance : LinearOrder (Derive p)).toDecidableEq
  have from_classical : N (fun x x' => Classical.propDecidable (x=x')) = 1 :=
    QuantumChallengeCell.conditioned_unit a y ψ unit
  exact same.trans (congrArg (·^2) ((congrArg N (Subsingleton.elim dec _)).trans from_classical))

def score (pr : Ietf.Primitives) (fb : Field p) (initial : Pub p → State Z) (tail : Tail p Z) (w : Z)
    (pk : Pub p) (c : Body p) (s : Salt p) (z : Field p) (g : G₁ p) (f : F p) (a : Derive p) (y : Pair p) : ℝ :=
  Measured.run .sim pr (lower pr (afterSetup pk fb g f) false w (tail pk (c,s) z) (some (c,s)))
    (tag y (Figure5ExtractReply.pinned a y (initial pk)))

private theorem valid (pr : Ietf.Primitives) (fb : Field p) (initial : Pub p → State Z) (unit : ∀ pk, ‖initial pk‖=1)
    (tail : Tail p Z) (w : Z) (pk : Pub p) (c : Body p) (s : Salt p) (z : Field p) (g : G₁ p) (f : F p)
    (a : Derive p) (y : Pair p) : score pr fb initial tail w pk c s z g f a y ∈ Set.Icc (0:ℝ) 1 := by
  have h := Measured.run_bounds .sim pr (lower pr (afterSetup pk fb g f) false w (tail pk (c,s) z) (some (c,s)))
    (tag y (Figure5ExtractReply.pinned a y (initial pk)))
  exact ⟨h.1,h.2.trans_eq ((congrArg (·^2) (pinned_unit a y _ (unit pk))).trans (one_pow _))⟩

def experiment (pr : Ietf.Primitives) (fb : Field p) (initial : Pub p → State Z) (unit : ∀ pk, ‖initial pk‖=1)
    (tail : Tail p Z) (w : Z) : Figure5ExtractGame.Experiment p Bool :=
  fun pk c s z g f a y => PMF.bernoulliENNReal (ENNReal.ofReal (score pr fb initial tail w pk c s z g f a y)) (by
    rw [←ENNReal.ofReal_one]
    exact ENNReal.ofReal_le_ofReal (valid pr fb initial unit tail w pk c s z g f a y).2)

theorem win_experiment (pr : Ietf.Primitives) (fb : Field p) (initial : Pub p → State Z) (unit : ∀ pk, ‖initial pk‖=1)
    (tail : Tail p Z) (w : Z) (pk : Pub p) (c : Body p) (s : Salt p) (z : Field p) (g : G₁ p) (f : F p)
    (a : Derive p) (y : Pair p) :
    Hybrid.win (experiment pr fb initial unit tail w pk c s z g f a y) = score pr fb initial tail w pk c s z g f a y :=
  ENNReal.toReal_ofReal (valid pr fb initial unit tail w pk c s z g f a y).1

open private Figure5MeasuredCCA.avg_pair from SecurityProofs.Quantum.Figure5.MeasuredPublic
open private Figure5QuantumCPA.atom_bind from SecurityProofs.Quantum.Figure5.QuantumRecovery

private theorem win_bind {T : Type} [Fintype T] (μ : PMF T) (k : T → PMF Bool) :
    Hybrid.win (μ.bind k) = mean μ (fun t => Hybrid.win (k t)) := Figure5QuantumCPA.atom_bind ..

private theorem given (pr : Ietf.Primitives) (initial : Pub p → State Z) (unit : ∀ pk, ‖initial pk‖=1)
    (tail : Tail p Z) (w : Z) (bit : Bool) (pk : Pub p) (fb m : Field p) (s : Salt p) (d : Field p) (g : G₁ p) (f : F p) :
    simulator pr (publicSetup pk (fb,m,s,d) g f) (strategy initial unit tail) bit w =
      mean (flat (Pair p)) (fun y => let c := (pke p pr).encrypt pk m y.1
        score pr fb initial tail w pk c s (if bit then f (c,s,y.2) else d) g f (g pk,m,s) y) := by
  unfold simulator treeFor strategy
  rw [given_pair]
  apply congrArg (mean (flat (Pair p)))
  funext y
  dsimp only [publication,score,publicSetup,targetAddress]
  apply congrArg (fun t => Measured.run .sim pr t _)
  exact after_lower pr pk fb m s d g f bit w _ rfl _

theorem public_game (pr : Ietf.Primitives) (keys : PMF (Pub p)) (initial : Pub p → State Z)
    (unit : ∀ pk, ‖initial pk‖=1) (tail : Tail p Z) (w : Z) (bit : Bool) :
    publicExperiment pr keys (strategy initial unit tail) bit w =
      mean (flat (Field p)) (fun fb => Hybrid.win
        (Figure5ExtractGame.game pr keys (experiment pr fb initial unit tail w) bit)) := by
  unfold publicExperiment
  simp only [PublicCoins,Figure5MeasuredCCA.avg_pair]
  rw [mean_switch keys (flat (Field p))]
  apply congrArg (mean (flat (Field p)))
  funext fb
  unfold Figure5ExtractGame.game
  simp only [win_bind]
  apply congrArg (mean keys)
  funext pk
  apply congrArg (mean (flat (Field p)))
  funext m
  apply congrArg (mean (flat (Salt p)))
  funext s
  simp only [given]
  cases bit
  · simp only [Bool.false_eq_true,if_false,win_bind,win_experiment]
    rw [mean_switch (flat (Field p)) (flat (G₁ p))]
    apply congrArg (mean (flat (G₁ p)))
    funext g
    rw [mean_switch (flat (Field p)) (flat (F p))]
    simp_rw [mean_switch (flat (Field p)) (flat (Pair p))]
    rw [mean_switch (flat (F p)) (flat (Pair p))]
  · simp only [if_true,win_experiment,const_mean]
    apply congrArg (mean (flat (G₁ p)))
    funext g
    exact mean_switch (flat (F p)) (flat (Pair p)) _

/-- The source simulator for a challenge-first attacker is exactly the
extractable CPA experiment, averaged over the same public expansion and
the independent rejection key. The pinned state still supports arbitrary
coherent oracle calls and legal adaptive classical decapsulation. -/
theorem simulated_game (base : Ietf.Primitives) (initial : Pub p → State Z) (unit : ∀ pk, ‖initial pk‖=1)
    (tail : Tail p Z) (w : Z) (bit : Bool) :
    simulatedGame base (strategy initial unit tail) bit w =
      mean (tableLaw p) (fun T => let pr := primitives p base T
        mean (flat (Field p)) (fun fb => Hybrid.win
          (Figure5ExtractGame.game pr (seededKeys p pr) (experiment pr fb initial unit tail w) bit))) := by
  rw [simulated_public]
  apply congrArg (mean (tableLaw p))
  exact funext fun T => public_game (primitives p base T) _ initial unit tail w bit

end
end Frodo.Security.Figure5MeasuredCCA.ChallengeCPA
