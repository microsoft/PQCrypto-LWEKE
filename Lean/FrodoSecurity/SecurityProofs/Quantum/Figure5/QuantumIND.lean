import SecurityProofs.Quantum.Figure5.QuantumRecovery
import SecurityProofs.Figure5.FreshPKEGame

/-! One-ciphertext IND-CPA consequence of the finite post-challenge
Figure 5 reduction for seeded FrodoPKE. The two testers differ only in the
private hash table supplied to the measured quantum circuit. -/
namespace Frodo.Security.Figure5QuantumCPA
open Frodo Figure5Profile SHAKEMatrix Figure5MixtureSecurity QROM
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] bodyFinite Figure5Profile.finitePub
set_option maxHeartbeats 750000

open private atom_bind mean_bind mean_pure hidden from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private Figure5FreshPKE.fair_score from SecurityProofs.Figure5.FreshPKEGame

variable {p : Profile} {W : Type} [Fintype W] {q : ℕ}

theorem zero_query_cpa (base : Ietf.Primitives) (keys : PMF (Pub p)) (A : Attack p W 0) :
    kemGame base keys A true = kemGame base keys A false := by
  rw [game_coupled,game_coupled]
  congr 1
  funext t
  obtain ⟨⟨pk,m,r⟩,⟨s,g⟩,⟨h,z,f⟩,k⟩ := t
  let C := A pk ((pke p base).encrypt pk m r) s z
  have e : C.gates = [] := List.length_eq_zero_iff.mp C.count
  let c := (pke p base).encrypt pk m r
  let h' := Function.update h (g pk,m,s) (r,k)
  change readout C (oracle p g h' (Function.update f (c,s,k) z)) = readout C (oracle p g h' f)
  ext b
  simp only [readout,PMF.bernoulliENNReal_apply,score,e,run,List.foldl_nil]

def seededKeys (p : Profile) (base : Ietf.Primitives) : PMF (Pub p) :=
  (flat (Seed p)).bind fun r => (flat (Ietf.Bytes 16)).map fun z =>
    let o := AlgebraicIetf.ops p base
    (Algebraic.pkeKeygen o (o.matrixSeed z) r).1

def seededBranch {St : Type} (base : Ietf.Primitives) (keys : PMF (Pub p))
    (A : Figure5FreshPKE.Tester p St) (b : Bool) : PMF Bool :=
  keys.bind fun pk => (A.choose pk).bind fun t => (flat (Seed p)).bind fun r =>
    A.guess t.2.2 ((pke p base).encrypt pk (if b then t.2.1 else t.1) r)

def seededGame {St : Type} (base : Ietf.Primitives) (keys : PMF (Pub p)) (A : Figure5FreshPKE.Tester p St) : PMF Bool :=
  (flat Bool).bind fun b => (seededBranch base keys A b).map fun v => v == b

def indTester (R : Pub p → Body p → PMF (Option (Field p))) : Figure5FreshPKE.Tester p (Pub p × Field p) where
  choose pk := (flat (Field p)).map fun m => (Vector.replicate p.secBytes 0,m,pk,m)
  guess st c := (R st.1 c).map fun o => decide (o = some st.2)

def seededAdv {St : Type} (base : Ietf.Primitives) (keys : PMF (Pub p)) (A : Figure5FreshPKE.Tester p St) : ℝ :=
  2*|Hybrid.win (seededGame base keys A)-1/2|

theorem seeded_gap {St : Type} (base : Ietf.Primitives) (keys : PMF (Pub p)) (A : Figure5FreshPKE.Tester p St) :
    seededAdv base keys A = |Hybrid.win (seededBranch base keys A true) - Hybrid.win (seededBranch base keys A false)| := by
  let f := seededBranch base keys A
  change 2*|Hybrid.win ((flat Bool).bind fun b => (f b).map fun v => v == b)-1/2| = _
  rw [Figure5FreshPKE.fair_score,← abs_of_nonneg (by norm_num : (0:ℝ) ≤ 2),← abs_mul]
  apply congrArg abs
  simp only [abs_of_nonneg (by norm_num : (0:ℝ) ≤ 2)]
  have one := (AdaptiveNoise.mass_sum (f false)).tsum_eq
  simp only [tsum_fintype,Fintype.sum_bool,AdaptiveNoise.mass] at one
  change 2*(((f false false).toReal + (f true true).toReal)/2-1/2) =
    (f true true).toReal - (f false true).toReal
  linarith

private theorem win_identify {M : Type} [DecidableEq (Option M)] (D : PMF (Option M)) (m : M) :
    Hybrid.win (D.map (fun o => decide (o = some m))) = (D (some m)).toReal := by
  unfold Hybrid.win
  rw [PMF.map_apply,tsum_eq_single (some m)]
  · simp
  · intro i hi
    simp [hi]

theorem recovery_to_ind (base : Ietf.Primitives) (keys : PMF (Pub p)) (R : Pub p → Body p → PMF (Option (Field p))) :
    recoverySuccess base keys R ≤ seededAdv base keys (indTester R) + (Fintype.card (Field p) : ℝ)⁻¹ := by
  let f := seededBranch base keys (indTester R)
  have yes : Hybrid.win (f true) = recoverySuccess base keys R := by
    simp only [f,seededBranch,indTester,PMF.bind_map,Function.comp_apply,if_true,
      Hybrid.win,atom_bind,recoverySuccess,challenge,mean_bind,mean_pure]
    congr 1; funext pk; congr 1; funext m; congr 1; funext r
    exact win_identify (R pk ((pke p base).encrypt pk m r)) m 
  have no : Hybrid.win (f false) ≤ (Fintype.card (Field p) : ℝ)⁻¹ := by
    unfold f seededBranch indTester
    simp only [PMF.bind_map,Function.comp_def,Bool.false_eq_true,if_false]
    conv_lhs =>
      arg 1; arg 2; ext pk; rw [PMF.bind_comm (flat (Field p)) (flat (Seed p))]
    simp only [Hybrid.win,atom_bind]
    refine le_trans (mean_mono _ (g:=fun _ => (Fintype.card (Field p) : ℝ)⁻¹) ?_) (const_mean ..).le
    intro pk _
    refine le_trans (mean_mono _ (g:=fun _ => (Fintype.card (Field p) : ℝ)⁻¹) ?_) (const_mean ..).le
    intro r _
    have onlyM (m : Field p) := win_identify (R pk ((pke p base).encrypt pk (Vector.replicate p.secBytes 0) r)) m
    simp only [Hybrid.win] at onlyM
    simp only [onlyM]
    exact hidden _
  rw [seeded_gap,←yes]
  exact le_trans (by linarith [le_abs_self (Hybrid.win (f true) - Hybrid.win (f false))]) (add_le_add_right no _)

theorem single_target_ind (base : Ietf.Primitives) (keys : PMF (Pub p)) (A : Attack p W q) (pos : 0 < q) :
    |Hybrid.win (kemGame base keys A true) - Hybrid.win (kemGame base keys A false)| ≤
      let δ := (Fintype.card (Field p) : ℝ)⁻¹
      2*q*(Real.sqrt (seededAdv base keys (indTester (recover A pos true)) + δ) +
        Real.sqrt δ + Real.sqrt (seededAdv base keys (indTester (recover A pos false)) + δ)) := by
  apply (single_target_cpa base keys A pos).trans
  exact mul_le_mul_of_nonneg_left
    (add_le_add (add_le_add (Real.sqrt_le_sqrt (recovery_to_ind ..)) le_rfl)
      (Real.sqrt_le_sqrt (recovery_to_ind ..))) (by positivity)

end
end Frodo.Security.Figure5QuantumCPA
