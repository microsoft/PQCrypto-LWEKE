import SecurityProofs.Quantum.Figure5.MeasuredGame
import SecurityProofs.Quantum.Figure5.MeasuredSource
import SecurityProofs.Quantum.MeasuredSharpComparison

/-! The shared serialized transform table, seeded key generation, adaptive
challenge timing and public challenge blacklist of single-user Figure 5.
The comparison is for either choice of the challenger's hidden bit. -/
namespace Frodo.Security.Figure5MeasuredCCA
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QuantumDecapInstrument.Sequence QuantumDecapInstrument.FirstFailure Figure5Expansion
open Figure5MixtureSecurity SHAKEMatrix Figure5ExpansionAtom ExtractableFrodoFailure
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option maxRecDepth 6500
set_option maxHeartbeats 850000
set_option linter.unusedSectionVars false
variable {p : Profile} {Z : Type} [Fintype Z]

def sourceGame (base : Ietf.Primitives) (A : Strategy p Z) (branch : Bool) : ℝ :=
  mean (flat (Coins p)) fun c => mean (tableLaw p) fun T =>
    let pr := primitives p base T
    mean (flat (Raw p)) fun raw =>
      let v := restrictions p raw
      let u := setup pr c v.1 v.2.2
      direct pr u branch v.2.1 (A.play u.pk) none (A.initial u.pk)

def ordinary (pr : Ietf.Primitives) (u : Setup p) (A : Strategy p Z) (branch : Bool) : ℝ :=
  mean (flat (G₂ p)) fun h => direct pr u branch h (A.play u.pk) none (A.initial u.pk)

theorem source_law (base : Ietf.Primitives) (A : Strategy p Z) (branch : Bool) :
    sourceGame base A branch =
      mean (flat (Coins p)) (fun c => mean (flat (G₁ p)) fun g => mean (flat (F p)) fun f =>
        mean (tableLaw p) fun T => let pr := primitives p base T
                                   ordinary pr (setup pr c g f) A branch) := by
  apply congrArg (mean (flat (Coins p)))
  funext c
  let val := fun T (g : G₁ p) (h : G₂ p) (f : F p) =>
    let pr := primitives p base T
    let u := setup pr c g f
    direct pr u branch h (A.play u.pk) none (A.initial u.pk)
  let k := fun T (g : G₁ p) (f : F p) => mean (flat (G₂ p)) (fun h => val T g h f)
  trans mean (tableLaw p) (fun T => mean (flat (G₁ p)) fun g => mean (flat (F p)) (k T g))
  · apply congrArg (mean (tableLaw p))
    funext T
    exact mean_xof (val T)
  · rw [mean_switch (tableLaw p) (flat (G₁ p))]
    apply congrArg (mean (flat (G₁ p)))
    funext g
    exact mean_switch (tableLaw p) (flat (F p)) (fun T => k T g)

variable [LinearOrder (Derive p)]

private theorem fixed_sharp (base : Ietf.Primitives) (A : Strategy p Z) (b : QROM.Budget) (cap : boundedStrategy A b)
    (branch : Bool) (w : Z) (spread : b.gamma ≤ 8*p.seedSEBytes)
    (c : Coins p) (g : G₁ p) (f : F p) :
    let pr := primitives p base
    let u := fun T => setup (pr T) c g f
    |mean (tableLaw p) (fun T => ordinary (pr T) (u T) A branch) -
      mean (tableLaw p) (fun T => simulator (pr T) (u T) A branch w)| ≤
      QROM.simulationLoss b / 2 + 8*((b.q:ℝ)+1+b.qD)^2*(tableFailureMass p).toReal + exceptionalBound p := by
  intro pr u
  let tree := fun T => treeFor (pr T) (u T) A branch w
  let ψ := fun T => fresh (p:=p) (A.initial (u T).pk)
  let a := (AlgebraicIetf.ops p base).matrixSeed c.2.1
  have hon (T) : honestTree p base T a c.1 (tree T) :=
    lower_honest base T a c.1 _ _ (setup_honest base T c g f) branch w (A.play (u T).pk) none 
  have bounds (T) : within (tree T) (b.q+1) b.qD :=
    lower_within _ _ branch w _ none b.q b.qF b.qD (cap (u T).pk)
  have unit (T) : ‖ψ T‖=1 := (fresh_norm _).trans (A.unit _)
  have e := MeasuredComparison.sharp_branch_raw b p base a c.1 tree (b.q+1)
    (by unfold QROM.Budget.totalQueries; omega) hon bounds spread ψ unit
    (fun T => lower_visible (pr T) (u T) branch w _ none)
  let R := fun T => MeasNoRecord.run (pr T) true (tree T) (uniformTable (ψ T))
  have re (T) : R T = ordinary (pr T) (u T) A branch :=
    uniform_lower (pr T) (u T) branch w (A.play (u T).pk) none (A.initial (u T).pk)
  change |mean (tableLaw p) R - _| ≤ _ at e
  simpa only [funext re,Nat.cast_add,Nat.cast_one] using! e

theorem sharp_branch (base : Ietf.Primitives) (A : Strategy p Z) (b : QROM.Budget) (cap : boundedStrategy A b)
    (branch : Bool) (w : Z) (spread : b.gamma ≤ 8*p.seedSEBytes) :
    |sourceGame base A branch - simulatedGame base A branch w| ≤
      QROM.simulationLoss b / 2 + 8*((b.q:ℝ)+1+b.qD)^2*(tableFailureMass p).toReal + exceptionalBound p := by
  rw [source_law]
  apply average_gap
  intro c
  apply average_gap
  intro g
  apply average_gap
  exact fun f => fixed_sharp base A b cap branch w spread c g f

/-- Per-branch simulation for every honest Frodo profile, on one shared
wire-format XOF and one shared ideal expansion, including the honest read
made when the challenge is requested. -/
theorem branch_gap (base : Ietf.Primitives) (A : Strategy p Z) (b : QROM.Budget) (cap : boundedStrategy A b)
    (branch : Bool) (w : Z) (spread : b.gamma ≤ 8*p.seedSEBytes)
    (delta : Figure5Expansion.table4 p ≤ b.delta) :
    |sourceGame base A branch - simulatedGame base A branch w| ≤
      QROM.simulationLoss b + QROM.correctnessLoss b := by
  apply (sharp_branch base A b cap branch w spread).trans
  have h := MeasuredComparison.table4_cost b p (b.q+1) (by unfold QROM.Budget.totalQueries; omega) delta
  simp only [Nat.cast_add,Nat.cast_one] at h
  have nonneg : 0 ≤ QROM.simulationLoss b := by unfold QROM.simulationLoss; positivity
  linarith


/-- A normalized single-user IND comparison. The spreadness allowance pays
for both true and random branches together. -/
theorem cca_gap (base : Ietf.Primitives) (A : Strategy p Z) (b : QROM.Budget) (cap : boundedStrategy A b)
    (w : Z) (spread : b.gamma ≤ 8*p.seedSEBytes) :
    |sourceGame base A true - sourceGame base A false| ≤
      |simulatedGame base A true w - simulatedGame base A false w| + QROM.simulationLoss b +
      16*((b.q:ℝ)+1+b.qD)^2*(tableFailureMass p).toReal + 2*exceptionalBound p := by
  have e := sharp_branch base A b cap true w spread
  have f := sharp_branch base A b cap false w spread
  rw [abs_sub_comm] at f
  linarith [abs_sub_le (sourceGame base A true) (simulatedGame base A true w) (sourceGame base A false),
    abs_sub_le (simulatedGame base A true w) (simulatedGame base A false w) (sourceGame base A false)]

/-- A count-only sufficient condition for the normalized source comparison to
fit Eq. (5). Direct final-hash queries never populate the G₂ database. -/
theorem cca_eq5_of_counts (base : Ietf.Primitives) (A : Strategy p Z) (b : QROM.Budget) (cap : boundedStrategy A b)
    (w : Z) (spread : b.gamma ≤ 8*p.seedSEBytes) (delta : table4 p ≤ b.delta)
    (counts : 16*((b.q:ℝ)+1+b.qD)^2 + 2 ≤ 10*((b.totalQueries:ℝ)+b.qD+1)^2) :
    |sourceGame base A true - sourceGame base A false| ≤
      |simulatedGame base A true w - simulatedGame base A false w| + QROM.simulationLoss b + QROM.correctnessLoss b := by
  apply (cca_gap base A b cap w spread).trans
  have mass := (tableFailureMass_lt p).le.trans delta
  have rare := (MeasuredComparison.exception_le_table4 p).trans delta
  have coeff : 0 ≤ 16*((b.q:ℝ)+1+b.qD)^2 := by positivity
  have add := add_le_add (mul_le_mul_of_nonneg_left mass coeff)
    (mul_le_mul_of_nonneg_left rare (by norm_num : (0:ℝ)≤2))
  have top := mul_le_mul_of_nonneg_right counts (ENNReal.toReal_nonneg.trans mass)
  rw [add_mul] at top
  unfold QROM.correctnessLoss
  linarith

end
end Frodo.Security.Figure5MeasuredCCA
