import SecurityProofs.Quantum.Figure5.QuantumMonitorIND
import SecurityProofs.Quantum.Figure5.QuantumXOF

/-! The single-challenge Figure 5 CPA game for a quantum measurement. The
challenge and the measurement query the same serialized ideal table. A
pointwise oracle comparison and a dummy-branch first-hit estimate yield one
ordinary seeded-PKE IND tester. -/
namespace Frodo.Security.Figure5QuantumMonitorGame
open Frodo Figure5Profile Figure5QuantumCPA Figure5QuantumMonitorIND Figure5MixtureSecurity SHAKEMatrix
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option maxHeartbeats 750000
set_option maxRecDepth 6000
open private Figure5QuantumCPA.rearrange Figure5QuantumCPA.preDraw Figure5QuantumCPA.postDraw
  Figure5QuantumCPA.atom_bind from SecurityProofs.Quantum.Figure5.QuantumRecovery

abbrev Measurement (p : Profile) := Pub p → Body p → Salt p → Field p → G₁ p → G₂ p → F p → PMF Bool

variable {p : Profile}

def game (base : Ietf.Primitives) (keys : PMF (Pub p)) (A : Measurement p) (b : Bool) : PMF Bool :=
  keys.bind fun pk => (flat (Raw p)).bind fun t =>
    let w := restrictions p t
    (flat (Field p)).bind fun m => (flat (Salt p)).bind fun s =>
      let e := encaps p base w.1 w.2.1 w.2.2 pk m s
      let read := fun z => A pk e.1.1 s z w.1 w.2.1 w.2.2
      if b then read e.2 else (flat (Field p)).bind read

def branch (base : Ietf.Primitives) (A : Measurement p) (b : Bool) : Draw p → PMF Bool
  | ((pk,m,r),(s,g),(h,z,f),k) =>
    let c := (pke p base).encrypt pk m r
    A pk c s z g (Function.update h (g pk,m,s) (r,k)) (if b then Function.update f (c,s,k) z else f)

theorem coupled_game (base : Ietf.Primitives) (keys : PMF (Pub p)) (A : Measurement p) (b : Bool) :
    game base keys A b = (joint p keys).bind (branch base A b) := by
  unfold game joint challenge
  simp only [PMF.bind_bind,PMF.pure_bind]
  congr 1; funext pk
  rw [PMF.bind_comm (flat (Raw p)) (flat (Field p))]
  congr 1; funext m
  rw [PMF.bind_comm (flat (Raw p)) (flat (Salt p))]
  trans (flat (Salt p)).bind (fun s => actual p base pk m s b (fun g h f c z => A pk c s z g h f))
  · congr 1; funext s
    exact xof_law p (fun g h f => let e := encaps p base g h f pk m s
      let read := fun z => A pk e.1.1 s z g h f
      if b then read e.2 else (flat (Field p)).bind read)
  simp_rw [actual_eq_programmed]
  let K : Pre p → Pair p → Post p → PMF Bool := fun u v t =>
    branch base A b ((pk,m,v.1),u,t,v.2)
  simpa only [Figure5QuantumCPA.preDraw,Figure5QuantumCPA.postDraw,PMF.bind_bind,PMF.pure_bind,programmed,K,branch]
    using Figure5QuantumCPA.rearrange K

theorem advantage (base : Ietf.Primitives) (keys : PMF (Pub p)) (A : Measurement p)
    (obs : Obs p) (ok : Valid obs) (depth : ℕ) (β : ℝ)
    (localGap : ∀ t, |Hybrid.win (branch base A true t) - Hybrid.win (branch base A false t)| ≤
      2*Real.sqrt ((depth:ℝ)*atChallenge base obs t))
    (blind : ∀ pk c s g h z f, mean (flat (Field p)) (fun m => mean (flat (Field p))
      (fun k => obs pk c s g h z f m k)) ≤ β) :
    |Hybrid.win (game base keys A true) - Hybrid.win (game base keys A false)| ≤
      2*Real.sqrt ((depth:ℝ)*(seededAdv base keys (tester obs ok) + β)) := by
  let D := joint p keys
  let a := fun t => Hybrid.win (branch base A true t)
  let b := fun t => Hybrid.win (branch base A false t)
  let f := atChallenge base obs
  have nonneg (t : Draw p) : 0 ≤ f t := by
    rcases t with ⟨⟨pk,m,r⟩,⟨s,g⟩,⟨h,z,F₀⟩,k⟩
    exact (ok pk _ s g h z F₀ m k).1
  have tri := (QuantumPuncture.mean_abs_diff D a b).trans (mean_mono D fun t _ => localGap t)
  rw [mean_scale] at tri
  have conc := mean_sqrt D (fun t => (depth:ℝ)*f t) (fun t => mul_nonneg (Nat.cast_nonneg _) (nonneg t))
  rw [mean_scale] at conc
  have mid := tri.trans (mul_le_mul_of_nonneg_left conc (by norm_num))
  have ind := Figure5QuantumMonitorIND.bound base keys obs ok β blind
  have result := mid.trans (mul_le_mul_of_nonneg_left (Real.sqrt_le_sqrt
    (mul_le_mul_of_nonneg_left ind (Nat.cast_nonneg depth))) (by norm_num))
  simpa only [coupled_game,Hybrid.win,Figure5QuantumCPA.atom_bind] using! result

end
end Frodo.Security.Figure5QuantumMonitorGame
