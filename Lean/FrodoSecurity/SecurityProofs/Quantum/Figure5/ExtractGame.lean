import SecurityProofs.Quantum.Figure5.ExtractMonitor

/-! Challenge-first Figure 5 with a private compressed derivation oracle.
The challenger obtains a pair of coins and prekey at its honest derivation
address. A downstream oracle implementation can initialize its G₂ state
conditioned on that read. The final-hash table is sampled once. -/
namespace Frodo.Security.Figure5ExtractGame
open Frodo Figure5Profile Figure5QuantumCPA Figure5MixtureSecurity SHAKEMatrix
open Figure5ExtractMonitor (Family)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option maxHeartbeats 700000
set_option maxRecDepth 6000
open private Figure5QuantumCPA.rearrange Figure5QuantumCPA.preDraw Figure5QuantumCPA.postDraw
  Figure5QuantumCPA.atom_bind from SecurityProofs.Quantum.Figure5.QuantumRecovery

/-- The last two arguments specify the measured private database cell. -/
abbrev Experiment (p : Profile) (X : Type) :=
  Pub p → Body p → Salt p → Field p → G₁ p → F p → Derive p → Pair p → PMF X

variable {p : Profile} {X I : Type} [Fintype I]

def game (base : Ietf.Primitives) (keys : PMF (Pub p)) (K : Experiment p X) (b : Bool) : PMF X :=
  keys.bind fun pk => (flat (Field p)).bind fun m => (flat (Salt p)).bind fun s =>
    (flat (G₁ p)).bind fun g => (flat (Pair p)).bind fun v => (flat (F p)).bind fun f =>
      let c := (pke p base).encrypt pk m v.1
      let read := fun z => K pk c s z g f (g pk,m,s) v
      if b then read (f (c,s,v.2)) else (flat (Field p)).bind read

def branch (base : Ietf.Primitives) (K : Experiment p X) (b : Bool) : Draw p → PMF X
  | ((pk,m,r),(s,g),(_,z,f),k) =>
    let c := (pke p base).encrypt pk m r
    K pk c s z g (if b then Function.update f (c,s,k) z else f) (g pk,m,s) (r,k)

theorem coupled (base : Ietf.Primitives) (keys : PMF (Pub p)) (K : Experiment p X) (b : Bool) :
    game base keys K b = (joint p keys).bind (branch base K b) := by
  unfold game joint challenge
  simp only [PMF.bind_bind,PMF.pure_bind]
  congr 1; funext pk; congr 1; funext m
  let L : Pre p → Pair p → Post p → PMF X := fun u v t =>
    branch base K b ((pk,m,v.1),u,t,v.2)
  apply Eq.trans _ (Figure5QuantumCPA.rearrange L)
  simp only [Figure5QuantumCPA.preDraw,Figure5QuantumCPA.postDraw,PMF.bind_bind,PMF.pure_bind,L,branch,PMF.bind_const]
  congr 1; funext s; congr 1; funext g; congr 1; funext v
  cases b
  · exact PMF.bind_comm (flat (F p)) (flat (Field p)) _
  · exact Figure5FreshMatrixOracle.program ((pke p base).encrypt pk m v.1,s,v.2) (fun f z => K pk _ s z g f (g pk,m,s) v)

/-- Average over the honest challenge before taking square roots. The
cell-conditioning error is additive and charged once per comparison. -/
theorem to_pke (base : Ietf.Primitives) (keys : PMF (Pub p)) (K : Experiment p Bool)
    (A : Family p I) (d q : ℕ) (err : ℝ)
    (cap : ∀ pk c s g h z f, (A pk c s g h z f).gates.length ≤ q)
    (localGap : ∀ t, |Hybrid.win (branch base K true t) - Hybrid.win (branch base K false t)| ≤
      err + 2*Real.sqrt ((d:ℝ)*Figure5QuantumMonitorIND.atChallenge base (Figure5ExtractMonitor.observe A) t)) :
    |Hybrid.win (game base keys K true) - Hybrid.win (game base keys K false)| ≤
      err + 2*Real.sqrt ((d:ℝ)*(seededAdv base keys (Figure5ExtractMonitor.tester A) +
        4*(q:ℝ)/(Fintype.card (Field p):ℝ))) := by
  let D := joint p keys
  let a := fun t => Hybrid.win (branch base K true t)
  let b := fun t => Hybrid.win (branch base K false t)
  let f := Figure5QuantumMonitorIND.atChallenge base (Figure5ExtractMonitor.observe A)
  have nonneg (t : Draw p) : 0 ≤ f t := by
    rcases t with ⟨⟨pk,m,r⟩,⟨s,g⟩,⟨h,z,F₀⟩,k⟩
    exact (Figure5ExtractMonitor.observe_valid A pk _ s g h z F₀ m k).1
  have tri := (QuantumPuncture.mean_abs_diff D a b).trans (mean_mono D fun t _ => localGap t)
  rw [mean_add,const_mean,mean_scale] at tri
  have conc := mean_sqrt D (fun t => (d:ℝ)*f t) (fun t => mul_nonneg (Nat.cast_nonneg _) (nonneg t))
  rw [mean_scale] at conc
  have ind := Figure5ExtractMonitor.monitor_to_ind base keys A q cap
  have ans := tri.trans (add_le_add_right (mul_le_mul_of_nonneg_left
    (conc.trans (Real.sqrt_le_sqrt (mul_le_mul_of_nonneg_left ind (Nat.cast_nonneg d)))) (by norm_num)) err)
  simpa only [coupled,Hybrid.win,Figure5QuantumCPA.atom_bind] using! ans

end
end Frodo.Security.Figure5ExtractGame
