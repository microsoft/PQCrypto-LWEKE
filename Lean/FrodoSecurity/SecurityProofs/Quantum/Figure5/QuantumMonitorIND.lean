import SecurityProofs.Quantum.Figure5.QuantumIND

/-! A one-ciphertext PKE tester for Figure 5 monitor events. The tester
retains the random challenge message, privately samples the reference
tables and the hidden prekey, and returns the monitor's measured bit. -/
namespace Frodo.Security.Figure5QuantumMonitorIND
open Frodo Figure5QuantumCPA Figure5Profile Figure5MixtureSecurity SHAKEMatrix
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option maxRecDepth 6000
set_option maxHeartbeats 700000
open private Figure5QuantumCPA.atom_bind Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure
  Figure5QuantumCPA.preDraw Figure5QuantumCPA.postDraw from SecurityProofs.Quantum.Figure5.QuantumRecovery

/-- Arguments are the challenge public key and ciphertext, salt, G₁, G₂,
displayed key, F, retained challenge message and privately sampled prekey. -/
abbrev Obs (p : Profile) :=
  Pub p → Body p → Salt p → G₁ p → G₂ p → Field p → F p → Field p → Field p → ℝ

def Valid {p : Profile} (obs : Obs p) : Prop :=
  ∀ pk c s g h z f m k, obs pk c s g h z f m k ∈ Set.Icc (0:ℝ) 1

variable {p : Profile}

private def bit (v : ℝ) (ok : v ∈ Set.Icc (0:ℝ) 1) : PMF Bool :=
  PMF.bernoulliENNReal (ENNReal.ofReal v) (by rw [←ENNReal.ofReal_one]; exact ENNReal.ofReal_le_ofReal ok.2)

private theorem win_bit (v : ℝ) (ok : v ∈ Set.Icc (0:ℝ) 1) : Hybrid.win (bit v ok) = v :=
  ENNReal.toReal_ofReal ok.1

def tester (obs : Obs p) (ok : Valid obs) : Figure5FreshPKE.Tester p (Pub p × Field p) where
  choose pk := (flat (Field p)).map fun m => (Vector.replicate p.secBytes 0,m,pk,m)
  guess st c := (privateCoins p).bind fun ⟨⟨s,g⟩,⟨h,z,f⟩,k⟩ =>
    bit (obs st.1 c s g h z f st.2 k) (ok ..)

def atChallenge (base : Ietf.Primitives) (obs : Obs p) : Draw p → ℝ
  | ((pk,m,r),(s,g),(h,z,f),k) => obs pk ((pke p base).encrypt pk m r) s g h z f m k

private theorem commute {X Y : Type} [Fintype X] [Fintype Y] (μ : PMF X) (ν : PMF Y) (f : X → Y → ℝ) :
    mean μ (fun x => mean ν (fun y => f x y)) = mean ν (fun y => mean μ (fun x => f x y)) := by
  simp only [mean, Finset.mul_sum]
  rw [Finset.sum_comm]
  exact Finset.sum_congr rfl fun _ _ => Finset.sum_congr rfl fun _ _ => mul_left_comm ..

private theorem mean_upper {X : Type} [Fintype X] (μ : PMF X) {f : X → ℝ} {β : ℝ}
    (h : ∀ x, f x ≤ β) : mean μ f ≤ β :=
  (mean_mono μ (g:=fun _ => β) (fun x _ => h x)).trans_eq (const_mean μ β)

private theorem win_bind {X : Type} [Fintype X] (μ : PMF X) (f : X → PMF Bool) :
    Hybrid.win (μ.bind f) = mean μ (fun x => Hybrid.win (f x)) := Figure5QuantumCPA.atom_bind .. 

theorem true_branch (base : Ietf.Primitives) (keys : PMF (Pub p)) (obs : Obs p) (ok : Valid obs) :
    Hybrid.win (seededBranch base keys (tester obs ok) true) = mean (joint p keys) (atChallenge base obs) := by
  simp only [seededBranch,tester,PMF.bind_map,Function.comp_apply,if_true,win_bind,joint,challenge,
    Figure5QuantumCPA.mean_bind,Figure5QuantumCPA.mean_pure,atChallenge,win_bit]

theorem dummy_branch (base : Ietf.Primitives) (keys : PMF (Pub p)) (obs : Obs p) (ok : Valid obs) (β : ℝ)
    (blind : ∀ pk c s g h z f, mean (flat (Field p)) (fun m => mean (flat (Field p))
      (fun k => obs pk c s g h z f m k)) ≤ β) :
    Hybrid.win (seededBranch base keys (tester obs ok) false) ≤ β := by
  simp only [seededBranch,tester,PMF.bind_map,Function.comp_apply,Bool.false_eq_true,if_false,win_bind,
    privateCoins,Figure5QuantumCPA.mean_bind,Figure5QuantumCPA.mean_pure,win_bit]
  apply mean_upper; intro pk
  rw [commute (flat (Field p)) (flat (Seed p))]
  apply mean_upper; intro r
  rw [commute (flat (Field p)) (Figure5QuantumCPA.preDraw p)]
  apply mean_upper; rintro ⟨s,g⟩
  rw [commute (flat (Field p)) (Figure5QuantumCPA.postDraw p)]
  apply mean_upper; rintro ⟨h,z,f⟩
  apply blind

/-- The only input to this PKE test from outside is its ordinary public
key and single challenge ciphertext. The dummy ciphertext is independent
of both the retained message and the fresh prekey. -/
theorem bound (base : Ietf.Primitives) (keys : PMF (Pub p)) (obs : Obs p) (ok : Valid obs) (β : ℝ)
    (blind : ∀ pk c s g h z f, mean (flat (Field p)) (fun m => mean (flat (Field p))
      (fun k => obs pk c s g h z f m k)) ≤ β) :
    mean (joint p keys) (atChallenge base obs) ≤ seededAdv base keys (tester obs ok) + β := by
  rw [seeded_gap,←true_branch base keys obs ok]
  have h := dummy_branch base keys obs ok β blind
  linarith [le_abs_self (Hybrid.win (seededBranch base keys (tester obs ok) true) -
    Hybrid.win (seededBranch base keys (tester obs ok) false))]

end
end Frodo.Security.Figure5QuantumMonitorIND
