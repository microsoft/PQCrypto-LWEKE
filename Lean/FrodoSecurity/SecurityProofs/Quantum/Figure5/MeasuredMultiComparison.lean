import SecurityProofs.Quantum.Figure5.MeasuredMultiHonestKeys

/-! An authentic adaptive multi-user fixed-Gen Figure 5 game executes over
one shared typed ROM and one expansion table. Replace all its measured
classical replies in one comparison, leaving the resulting simulated query
program open for a parallel-depth reduction. This result does not bound that
program's remaining challenge-key advantage. -/
namespace Frodo.Security.Figure5MeasuredMulti
open Frodo Games Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QuantumDecapInstrument.Sequence QuantumDecapInstrument.FirstFailure
open QuantumDecapInstrument.MeasuredComparison Figure5Expansion Figure5MixtureSecurity SHAKEMatrix
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 850000
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)] {u : ℕ}

/-- Simulated decapsulations share the same measured compressed oracle. Their
private extraction results are not part of the adversarial transcript. -/
def simulatedGame (base : Ietf.Primitives) (A : Strategy p Z u)
    (cap : ℕ) (real : Bool) (w : Z) : ℝ :=
  mean (flat (Fin u → KeyCoins p)) fun coins => mean (flat (Tape p u cap)) fun tape =>
    mean (tableLaw p) fun T => mean (flat (G₁ p)) fun g => mean (flat (F p)) fun f =>
      let pr := primitives p base T
      let cfg := generate pr coins tape g f
      Measured.run .sim pr (treeFor pr cfg A real w) (uniformTable (stateFor cfg A))

private theorem withSetup_swap (score : (Fin u → KeyCoins p) → Tape p u cap →
    Figure5Expansion.Table p → G₁ p → F p → ℝ) :
    (mean (flat (Fin u → KeyCoins p)) fun coins => mean (flat (Tape p u cap)) fun tape =>
        mean (tableLaw p) fun T => mean (flat (G₁ p)) fun g => mean (flat (F p)) fun f => score coins tape T g f) =
    (mean (flat (Fin u → KeyCoins p)) fun coins => mean (flat (Tape p u cap)) fun tape =>
        mean (flat (G₁ p)) fun g => mean (flat (F p)) fun f => mean (tableLaw p) fun T => score coins tape T g f) := by
  apply congrArg (mean (flat (Fin u → KeyCoins p))); funext coins
  apply congrArg (mean (flat (Tape p u cap))); funext tape
  rw [Figure5MeasuredCCA.mean_switch (tableLaw p) (flat (G₁ p))]
  apply congrArg (mean (flat (G₁ p))); funext g
  exact Figure5MeasuredCCA.mean_switch (tableLaw p) (flat (F p)) (fun T f => score coins tape T g f)

/-- With a certified global issuance cap `c`, the transition needs only
`b.totalQueries + c` reads, not one run for each of the `u * cap` slots. -/
theorem source_sim_gap_of_issuance (base : Ietf.Primitives) (A : Strategy p Z u)
    (cap c : ℕ) (b : QROM.Budget)
    (fit : ∀ pk, fits (A.play pk) (Hist.empty : History p u cap) b.q b.qF b.qD c)
    (real : Bool) (w : Z) :
    |sourceGame base A cap real - simulatedGame base A cap real w| ≤
      jointBranchLoss p u (b.totalQueries + c) b.qD := by
  rw [source_law base A cap real w]
  unfold loweredGame simulatedGame
  rw [withSetup_swap,withSetup_swap]
  apply Figure5MeasuredCCA.average_gap; intro coins
  apply Figure5MeasuredCCA.average_gap; intro tape
  apply Figure5MeasuredCCA.average_gap; intro g
  apply Figure5MeasuredCCA.average_gap; intro f
  let cfg := fun T => generate (primitives p base T) coins tape g f
  let tr := fun T => treeFor (primitives p base T) (cfg T) A real w
  exact joint_branch p base (fun j => (AlgebraicIetf.ops p base).matrixSeed (coins j).2.1)
    (fun j => (coins j).1) tr (b.totalQueries + c) b.qD
    (fun T => treeFor_honestKeys base T coins tape g f A real w)
    (fun T => treeFor_within _ _ A real w b c (fit (cfg T).pubs))
    (fun T => lower_visible _ _ real w _ Hist.empty)
    (fun T => stateFor (cfg T) A) (fun T => stateFor_norm (cfg T) A)

/-- In the default game the pathwise adversarial budgets and per-user cap
imply the global issuance cap `u * cap`. No assumption that the adversary
actually requests each challenge is made. -/
theorem source_sim_gap (base : Ietf.Primitives) (A : Strategy p Z u)
    (cap : ℕ) (b : QROM.Budget) (ok : boundedStrategy A b)
    (real : Bool) (w : Z) :
    |sourceGame base A cap real - simulatedGame base A cap real w| ≤
      jointBranchLoss p u (b.totalQueries + u * cap) b.qD := by
  apply source_sim_gap_of_issuance base A cap (u*cap) b _ real w
  intro pk
  simpa only [remaining_empty] using
    fits_of_public (A.play pk) (Hist.empty : History p u cap) b.q b.qF b.qD (ok pk)

/-- Main-term coefficient one for the simultaneous real-to-simulated CCA
transition. Only the explicit simulator/correctness losses are paid for the
two branches. No statement equating `simulatedGame` with a CPA game is used. -/
theorem source_cca_bound_by_joint_sim (base : Ietf.Primitives) (A : Strategy p Z u)
    (cap : ℕ) (b : QROM.Budget) (ok : boundedStrategy A b) (w : Z) :
    |sourceGame base A cap true - sourceGame base A cap false| ≤
      |simulatedGame base A cap true w - simulatedGame base A cap false w| +
        2 * jointBranchLoss p u (b.totalQueries + u * cap) b.qD := by
  let R := sourceGame base A cap
  let S := fun bit => simulatedGame base A cap bit w
  have h₁ := source_sim_gap base A cap b ok true w
  have h₀ := source_sim_gap base A cap b ok false w
  rw [abs_sub_comm] at h₀
  have tri₁ := abs_sub_le (R true) (S true) (R false)
  have tri₂ := abs_sub_le (S true) (S false) (R false)
  linarith only [h₁,h₀,tri₁,tri₂]

end
end Frodo.Security.Figure5MeasuredMulti
