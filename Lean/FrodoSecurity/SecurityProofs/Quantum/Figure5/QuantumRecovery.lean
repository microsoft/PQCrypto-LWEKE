import SecurityProofs.Quantum.Figure5.QuantumFind

/-! Averaging the one-target quantum Figure 5 hybrid. The two recovery
algorithms take only an ordinary FrodoPKE public key and one ciphertext. -/
namespace Frodo.Security.Figure5QuantumCPA
open Frodo Figure5Profile SHAKEMatrix Figure5MixtureSecurity
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] bodyFinite Figure5Profile.finitePub
set_option maxRecDepth 6000
set_option maxHeartbeats 900000

abbrev Pre (p : Profile) := Salt p × G₁ p
abbrev Post (p : Profile) := G₂ p × Field p × F p
abbrev Coins (p : Profile) := Pre p × Post p × Field p
abbrev Draw (p : Profile) := (Pub p × Field p × Seed p) × Coins p

private def preDraw (p : Profile) : PMF (Pre p) :=
  (flat (Salt p)).bind fun s => (flat (G₁ p)).bind fun g => PMF.pure (s,g)

private def postDraw (p : Profile) : PMF (Post p) :=
  (flat (G₂ p)).bind fun h => (flat (Field p)).bind fun z => (flat (F p)).bind fun f => PMF.pure (h,z,f)

def privateCoins (p : Profile) : PMF (Coins p) :=
  (preDraw p).bind fun u => (postDraw p).bind fun t => (flat (Field p)).bind fun k => PMF.pure (u,t,k)

def challenge (p : Profile) (keys : PMF (Pub p)) : PMF (Pub p × Field p × Seed p) :=
  keys.bind fun pk => (flat (Field p)).bind fun m => (flat (Seed p)).bind fun r => PMF.pure (pk,m,r)

def joint (p : Profile) (keys : PMF (Pub p)) : PMF (Draw p) :=
  (challenge p keys).bind fun d => (privateCoins p).bind fun t => PMF.pure (d,t)

variable {p : Profile} {W : Type} [Fintype W] {q : ℕ}

def kemGame (base : Ietf.Primitives) (keys : PMF (Pub p)) (A : Attack p W q) (b : Bool) : PMF Bool :=
  keys.bind fun pk => (flat (Field p)).bind fun m => (flat (Salt p)).bind fun s =>
    actual p base pk m s b (fun g h f c z => readout (A pk c s z) (oracle p g h f))

def coupled (base : Ietf.Primitives) (A : Attack p W q) (b : Bool) : Draw p → PMF Bool
  | ((pk,m,r),(s,g),(h,z,f),k) =>
    let c := (pke p base).encrypt pk m r
    let h' := Function.update h (g pk,m,s) (r,k)
    let f' := if b then Function.update f (c,s,k) z else f
    readout (A pk c s z) (oracle p g h' f')

open private SHAKEMatrix.flat_pair from SecurityProofs.Shared.SHAKEMatrix

private theorem rearrange {X : Type} (K : Pre p → Pair p → Post p → PMF X) :
    (preDraw p).bind (fun u => (flat (Pair p)).bind fun v => (postDraw p).bind (K u v)) =
    (flat (Seed p)).bind fun r => (privateCoins p).bind fun ⟨u,t,k⟩ => K u (r,k) t := by
  rw [← SHAKEMatrix.flat_pair (Seed p) (Field p)]
  simp only [PMF.bind_bind,PMF.bind_map,Function.comp_apply,privateCoins,PMF.pure_bind]
  rw [PMF.bind_comm (preDraw p) (flat (Seed p))]
  congr 1; funext r; congr 1; funext u
  exact PMF.bind_comm (flat (Field p)) (postDraw p) _

theorem game_coupled (base : Ietf.Primitives) (keys : PMF (Pub p)) (A : Attack p W q) (b : Bool) :
    kemGame base keys A b = (joint p keys).bind (coupled base A b) := by
  unfold kemGame joint challenge
  simp only [PMF.bind_bind,PMF.pure_bind]
  congr 1; funext pk; congr 1; funext m
  simp_rw [actual_eq_programmed]
  let K : Pre p → Pair p → Post p → PMF Bool := fun u v t =>
    coupled base A b ((pk,m,v.1),u,t,v.2)
  simpa only [preDraw,postDraw,PMF.bind_bind,PMF.pure_bind,programmed,K,coupled] using rearrange K

private theorem atom_bind {T Y : Type} [Fintype T] (D : PMF T) (f : T → PMF Y) (y : Y) :
    ((D.bind f) y).toReal = mean D (fun t => (f t y).toReal) := by
  simp only [mean,PMF.bind_apply,tsum_fintype]
  rw [ENNReal.toReal_sum (fun t _ => ENNReal.mul_ne_top (D.apply_ne_top _) ((f t).apply_ne_top _))]
  simp only [ENNReal.toReal_mul]

private theorem mean_bind {T Z : Type} [Fintype T] [Fintype Z] (D : PMF T) (f : T → PMF Z) (g : Z → ℝ) :
    mean (D.bind f) g = mean D (fun t => mean (f t) g) := by
  simp only [mean,atom_bind,Finset.sum_mul,Finset.mul_sum,mul_assoc]
  exact Finset.sum_comm

private theorem mean_pure {T : Type} [Fintype T] (t : T) (g : T → ℝ) :
    mean (PMF.pure t) g = g t := by
  classical
  simp [mean,PMF.pure_apply,apply_ite,ite_mul]

def recover (A : Attack p W q) (positive : 0 < q) (mode : Bool) (pk : Pub p) (c : Body p) : PMF (Option (Field p)) :=
  (privateCoins p).bind fun ⟨(s,g),(h,z,f),k⟩ => extract A positive pk c s z k g h f mode

def recoverySuccess (base : Ietf.Primitives) (keys : PMF (Pub p)) (R : Pub p → Body p → PMF (Option (Field p))) : ℝ :=
  mean (challenge p keys) fun ⟨pk,m,r⟩ => (R pk ((pke p base).encrypt pk m r) (some m)).toReal

private def recoveryAt (base : Ietf.Primitives) (A : Attack p W q) (positive : 0 < q) (mode : Bool) :
    Draw p → ℝ
  | ((pk,m,r),(s,g),(h,z,f),k) =>
    (extract A positive pk ((pke p base).encrypt pk m r) s z k g h f mode (some m)).toReal

private def keyAt (base : Ietf.Primitives) (A : Attack p W q) (positive : 0 < q) : Draw p → ℝ
  | ((pk,m,r),(s,g),(h,z,f),k) =>
    (extractKey A positive pk ((pke p base).encrypt pk m r) s z g h f (some k)).toReal

private theorem recovery_mean (base : Ietf.Primitives) (keys : PMF (Pub p)) (A : Attack p W q) (pos : 0 < q) (b : Bool) :
    mean (joint p keys) (recoveryAt base A pos b) = recoverySuccess base keys (recover A pos b) := by
  simp only [joint,mean_bind,mean_pure,recoverySuccess,recover,atom_bind]
  rfl

private theorem hidden {I : Type} [Fintype I] [Nonempty I] (μ : PMF (Option I)) :
    mean (flat I) (fun i => (μ (some i)).toReal) ≤ (Fintype.card I : ℝ)⁻¹ := by
  have one := const_mean μ (1:ℝ)
  simp only [mean,mul_one,Fintype.sum_option] at one
  simp only [mean,flat,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,ENNReal.toReal_natCast,← Finset.mul_sum]
  calc
    _ ≤ (Fintype.card I : ℝ)⁻¹ * 1 := mul_le_mul_of_nonneg_left (by linarith [ENNReal.toReal_nonneg (a:=μ none)]) (by positivity)
    _ = _ := mul_one _

private theorem key_mean (base : Ietf.Primitives) (keys : PMF (Pub p)) (A : Attack p W q) (pos : 0 < q) :
    mean (joint p keys) (keyAt base A pos) ≤ (Fintype.card (Field p) : ℝ)⁻¹ := by
  simp only [joint,privateCoins,mean_bind,mean_pure]
  refine le_trans (mean_mono _ (g:=fun _ => (Fintype.card (Field p) : ℝ)⁻¹) ?_) (const_mean ..).le
  rintro ⟨pk,m,r⟩ _
  refine le_trans (mean_mono _ (g:=fun _ => (Fintype.card (Field p) : ℝ)⁻¹) ?_) (const_mean ..).le
  rintro ⟨s,g⟩ _
  refine le_trans (mean_mono _ (g:=fun _ => (Fintype.card (Field p) : ℝ)⁻¹) ?_) (const_mean ..).le
  rintro ⟨h,z,f⟩ _
  exact hidden (extractKey A pos pk ((pke p base).encrypt pk m r) s z g h f)

/-- Single post-challenge Figure 5 CPA for any public-key distribution.
Both base recovery algorithms receive an ordinary FrodoPKE ciphertext of a
uniform random message under fresh, uniform encryption coins. -/
theorem single_target_cpa (base : Ietf.Primitives) (keys : PMF (Pub p)) (A : Attack p W q) (pos : 0 < q) :
    |Hybrid.win (kemGame base keys A true) - Hybrid.win (kemGame base keys A false)| ≤
      2*q*(Real.sqrt (recoverySuccess base keys (recover A pos true)) +
        Real.sqrt ((Fintype.card (Field p) : ℝ)⁻¹) +
        Real.sqrt (recoverySuccess base keys (recover A pos false))) := by
  let D := joint p keys
  let a := fun t => Hybrid.win (coupled base A true t)
  let b := fun t => Hybrid.win (coupled base A false t)
  let f := recoveryAt base A pos true
  let g := keyAt base A pos
  let h := recoveryAt base A pos false
  have point : ∀ t : Draw p, |a t - b t| ≤ 2*q*(Real.sqrt (f t) + Real.sqrt (g t) + Real.sqrt (h t)) := by
    rintro ⟨⟨pk,m,r⟩,⟨s,g₁⟩,⟨g₂,z,F₀⟩,k⟩
    simp only [a,b,coupled,if_true,Bool.false_eq_true,if_false,win_readout]
    exact programmed_gap A pos base pk m s g₁ g₂ F₀ (r,k) z
  have avg := (QuantumPuncture.mean_abs_diff D a b).trans (mean_mono D (fun t _ => point t))
  rw [mean_scale,mean_add,mean_add] at avg
  have s₁ := mean_sqrt D f (fun _ => ENNReal.toReal_nonneg)
  have s₂ := (mean_sqrt D g (fun _ => ENNReal.toReal_nonneg)).trans (Real.sqrt_le_sqrt (key_mean base keys A pos))
  have s₃ := mean_sqrt D h (fun _ => ENNReal.toReal_nonneg)
  have bound := avg.trans (mul_le_mul_of_nonneg_left (add_le_add (add_le_add s₁ s₂) s₃) (by positivity))
  rw [←recovery_mean base keys A pos true,←recovery_mean base keys A pos false]
  simpa only [game_coupled,Hybrid.win,atom_bind] using! bound

end
end Frodo.Security.Figure5QuantumCPA
