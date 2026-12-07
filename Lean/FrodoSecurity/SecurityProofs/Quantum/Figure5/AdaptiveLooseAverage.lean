import SecurityProofs.Quantum.Figure5.AdaptiveLooseOccupancy
import SecurityProofs.Quantum.AdaptiveLooseCoins

/-! Average the measured reference observer over exactly the coins of the
seeded PKE experiment. The square root is taken after averaging the table. -/
namespace Frodo.Security.Figure5MeasuredCCA.Loose
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence
open Figure5MixtureSecurity SHAKEMatrix Figure5Expansion QuantumAdaptiveLoose
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance 2000] Figure5MeasuredCCA.deriveEq
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxHeartbeats 600000
set_option maxRecDepth 6500
variable {p : Profile} {I Z : Type} [Fintype I] [Fintype Z] [LinearOrder (Derive p)]

def envelope (q : ℕ) (x y e h : ℝ) := 0≤h ∧ |x-y| ≤ e+4*Real.sqrt ((q:ℝ)*h)

theorem mean_envelope {O : Type} [Fintype O] (μ : PMF O) {q : ℕ} {x y e h : O→ℝ}
    (point : ∀o,envelope q (x o) (y o) (e o) (h o)) :
    envelope q (mean μ x) (mean μ y) (mean μ e) (mean μ h) := by
  refine ⟨Finset.sum_nonneg (fun i _ => mul_nonneg ENNReal.toReal_nonneg (point i).1),?_⟩
  have a := (mean_abs_diff μ x y).trans (mean_mono μ fun o _ => (point o).2)
  rw [mean_add,mean_scale] at a
  apply a.trans (add_le_add_right (mul_le_mul_of_nonneg_left _ (by norm_num : (0:ℝ)≤4)) _)
  exact (mean_sqrt μ (fun o => (q:ℝ)*h o) (fun o => mul_nonneg (Nat.cast_nonneg _) (point o).1)).trans_eq (congrArg Real.sqrt (mean_scale ..))

theorem coins_envelope (keys : PMF (Pub p)) {x y e h : KeyCoins p} {q : ℕ}
    (point : ∀pk fb g ms r z f k,envelope q (x pk fb g ms r z f k) (y pk fb g ms r z f k)
        (e pk fb g ms r z f k) (h pk fb g ms r z f k)) :
    envelope q (coins keys x) (coins keys y) (coins keys e) (coins keys h) := by
  unfold coins
  iterate 8 (apply mean_envelope; intro)
  apply point

def occCoins (pr : Ietf.Primitives) (A : Strategy p Z) (C : ℝ) : KeyCoins p :=
  fun pk fb g ms _ _ f _ => occRun pr (cleanSetup pk fb g f) A ms C

private theorem avg_le {O : Type} [Fintype O] (μ : PMF O) {f : O→ℝ} {c : ℝ} (h : ∀o,f o≤c) :
    mean μ f≤c := (mean_mono μ fun o _ => h o).trans_eq (const_mean ..)

theorem occCoins_le (pr : Ietf.Primitives) (keys : PMF (Pub p)) (A : Strategy p Z) (B : QROM.Budget)
    (cap : boundedStrategy A B) (C : ℝ) (hc : 0≤C) :
    coins keys (occCoins pr A C) ≤ C*occScale p (B.q+B.qD) := by
  unfold coins occCoins
  iterate 3 (apply avg_le; intro)
  simp only [const_mean]
  rw [mean_switch]
  apply avg_le; intro f
  exact prefix_occupied pr _ A B cap C hc

def answerCoins (pr : Ietf.Primitives) (A : Strategy p Z) (b : Bool) : KeyCoins p :=
  fun pk fb g ms r z f k =>
    let ch := ((pke p pr).encrypt pk ms.1 r,ms.2)
    session pr A pk fb g f (changed b f ch k z) ch z ms.1 (r,k)

theorem coupled_recovery {T : Type} [Fintype T] (μ : PMF T) (pr : T→Ietf.Primitives) (keys : T→PMF (Pub p))
    (A : Strategy p Z) (B : QROM.Budget) (cap : boundedStrategy A B)
    (observer : T → Field p → ShortFamily p I) (q : ℕ) (C : ℝ) (hc : 0≤C)
    (budget : ∀t fb,Bounded (extend (observer t fb)) q)
    (point : ∀t pk fb g ms r z f k,
      |answerCoins (pr t) A true pk fb g ms r z f k-answerCoins (pr t) A false pk fb g ms r z f k| ≤
        occCoins (pr t) A C pk fb g ms r z f k+
          4*Real.sqrt ((q:ℝ)*hitCoins (pr t) (observer t) pk fb g ms r z f k)) :
    |mean μ (fun t => coupled (pr t) (keys t) A true false)-mean μ (fun t => coupled (pr t) (keys t) A false false)| ≤
      C*occScale p (B.q+B.qD)+4*Real.sqrt ((q:ℝ)*(sharedAdv μ pr keys (fun t fb=>extend (observer t fb))+blindLoss p q)) := by
  have localEnv (t : T) := coins_envelope (keys t) (x:=answerCoins (pr t) A true) (y:=answerCoins (pr t) A false)
    (e:=occCoins (pr t) A C) (h:=hitCoins (pr t) (observer t)) (q:=q)
    (fun pk fb g ms r z f k => ⟨(hit_bounds ..).1,point t pk fb g ms r z f k⟩)
  apply (mean_envelope μ localEnv).2.trans
  apply add_le_add (avg_le μ fun t => occCoins_le (pr t) (keys t) A B cap C hc)
  exact mul_le_mul_of_nonneg_left (Real.sqrt_le_sqrt (mul_le_mul_of_nonneg_left
    (monitor_bound μ pr keys observer q budget) (Nat.cast_nonneg q))) (by norm_num)

end
end Frodo.Security.Figure5MeasuredCCA.Loose
