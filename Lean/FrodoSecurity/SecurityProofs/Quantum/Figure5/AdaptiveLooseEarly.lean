import SecurityProofs.Quantum.Figure5.AdaptiveLooseStable
import SecurityProofs.Quantum.Figure5.EarlyFMeasuredPrefix

/-! The full source has an unmodified, challenge-independent prefix even
when it makes measured decapsulations and coherent F calls before issue. -/
namespace Frodo.Security.Figure5MeasuredCCA.Loose
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence
open QuantumDecapInstrument.Measured Figure5MixtureSecurity SHAKEMatrix Figure5Expansion
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance 2000] Figure5MeasuredCCA.deriveEq
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxHeartbeats 520000
set_option maxRecDepth 6500
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

theorem avg_gap {I : Type} [Fintype I] (μ : PMF I) (a b : I → ℝ) (K : ℝ)
    (h : ∀ i, |a i-b i|≤K) : |mean μ a-mean μ b|≤K :=
  (QuantumPuncture.mean_abs_diff ..).trans ((mean_mono μ (fun i _ => h i)).trans_eq (const_mean ..))

theorem early_cost (pr : Ietf.Primitives) (keys : PMF (Pub p)) (A : Strategy p Z) (B : QROM.Budget)
    (cap : boundedStrategy A B) :
    |coupled pr keys A true true-coupled pr keys A true false|≤((B.qF:ℝ)+B.qD)*PreHash.price p := by
  unfold coupled coins
  apply avg_gap;intro pk
  apply avg_gap;intro fb
  apply avg_gap;intro g
  apply avg_gap;intro ms
  apply avg_gap;intro r
  apply avg_gap;intro z
  apply avg_gap;intro f
  let ch : Cipher p := ((pke p pr).encrypt pk ms.1 r,ms.2)
  let fs := fun k : Field p => changed true f ch k z
  let u := cleanSetup pk fb g f
  let H := fun (k : Field p) => post (Z:=Z) pr (cleanSetup pk fb g (fs k)) ch z ms.1 (r,k)
  have off (k) (a : Final p) (nok : a.2.2≠k) : fs k a = u.f a := by
    have ne : a ≠ (ch.1,ch.2,k) := fun e => nok (congrArg (fun j : Final p => j.2.2) e)
    simp only [fs,changed,if_true,Function.update_of_ne ne];rfl
  let v := rooted u A
  have e := PreHash.reprogram pr u fs off (fun _ => D) H (fun _ E => D_stable pr E)
    (fun k t => post_stable pr (cleanSetup pk fb g (fs k)) ch z ms.1 (r,k) t)
    (A.play pk) B.q B.qF B.qD (cap pk) v
  apply (QuantumPuncture.mean_abs_diff _ _ _).trans
  apply e.trans_eq
  have one : ‖v‖=1 := (uniform_norm (A.initial pk)).trans (A.unit pk)
  rw [one];ring

def lateGame (base : Ietf.Primitives) (A : Strategy p Z) (b : Bool) :=
  mean (tableLaw p) fun T => let pr := primitives p base T
    coupled pr (seededKeys p pr) A b false

theorem false_early (pr : Ietf.Primitives) (keys : PMF (Pub p)) (A : Strategy p Z) :
    coupled pr keys A false true = coupled pr keys A false false := rfl

theorem source_to_late (base : Ietf.Primitives) (A : Strategy p Z) (B : QROM.Budget)
    (cap : boundedStrategy A B) (w : Z) (spread : B.gamma≤8*p.seedSEBytes) (delta : table4 p≤B.delta) :
    |sourceGame base A true-sourceGame base A false| ≤ |lateGame base A true-lateGame base A false| +
      ((B.qF:ℝ)+B.qD)*PreHash.price p+2*plantCost p B.q B.qD+QROM.simulationLoss B+QROM.correctnessLoss B := by
  have h := source_to_plant base A B cap w spread delta
  have same : plantedGame base A false=lateGame base A false := by
    unfold plantedGame lateGame
    apply congrArg (mean (tableLaw p));funext T
    exact (coupled_law _ _ A false).trans (false_early ..)
  have e : |plantedGame base A true-lateGame base A true|≤((B.qF:ℝ)+B.qD)*PreHash.price p := by
    apply avg_gap;intro T
    rw [coupled_law]
    exact early_cost _ _ A B cap
  rw [same] at h
  linarith [abs_sub_le (plantedGame base A true) (lateGame base A true) (lateGame base A false)]

end
end Frodo.Security.Figure5MeasuredCCA.Loose
