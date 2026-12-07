import SecurityProofs.Quantum.Figure5.QuantumMonitor
import SecurityProofs.Quantum.Figure5.QuantumMonitorIND

/-! A first-hit monitor for compound oracle circuits, including the
compressed G₂ database as part of the state. The reference oracle may
entangle all registers. The marked set depends only on the public address
wire and the two privately chosen values. -/
namespace Frodo.Security.Figure5ExtractMonitor
open Frodo Figure5Profile Figure5QuantumCPA Figure5MixtureSecurity SHAKEMatrix
open Figure5QuantumMonitor (Secrets marksAddress)
open QuantumPuncture QROM
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
variable {p : Profile} {I : Type} [Fintype I]
set_option maxHeartbeats 600000
set_option maxRecDepth 6000
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub

def locus (addr : I → Addr p) (t : Secrets p) : Finset I :=
  Finset.univ.filter fun i => marksAddress (addr i) t

def layer (addr : I → Addr p) (t : Secrets p) (H U : Unitary I) : Layer I :=
  ⟨U,H,H,locus addr t,fun _ => rfl⟩

def hit (addr : I → Addr p) (gates : List (Unitary I)) (H : Unitary I)
    (ψ : State I) (m k : Field p) : ℝ :=
  find (gates.map (layer addr (m,k) H)) ψ

theorem hit_nonneg (addr : I → Addr p) (gates : List (Unitary I)) (H : Unitary I)
    (ψ : State I) (m k : Field p) : 0 ≤ hit addr gates H ψ m k := find_nonneg ..

theorem hit_le_one (addr : I → Addr p) (gates : List (Unitary I)) (H : Unitary I)
    (ψ : State I) (unit : ‖ψ‖=1) (m k : Field p) : hit addr gates H ψ m k ≤ 1 := by
  have law := mass_conservation (gates.map (layer addr (m,k) H)) ψ
  rw [unit,one_pow] at law
  exact (le_add_of_nonneg_right (sq_nonneg _)).trans law.le

private theorem one_layer (addr : I → Addr p) (ψ : State I) (unit : ‖ψ‖=1) :
    (∑ t : Secrets p, acceptMass (locus addr t) ψ) ≤ Fintype.card (Field p) := by
  have expand (t : Secrets p) : acceptMass (locus addr t) ψ = ∑ i, if marksAddress (addr i) t then ‖ψ i‖^2 else 0 := by
    simp [acceptMass,locus,Finset.sum_filter]
  simp_rw [expand]
  rw [Finset.sum_comm]
  calc
    _ ≤ ∑ i, (Fintype.card (Field p):ℝ)*‖ψ i‖^2 := by
      apply Finset.sum_le_sum; intro i _
      rw [←Finset.sum_filter,Finset.sum_const,nsmul_eq_mul]
      exact mul_le_mul_of_nonneg_right (Nat.cast_le.mpr (Figure5QuantumMonitor.count (addr i))) (sq_nonneg _)
    _ = _ := by rw [←Finset.mul_sum,←PiLp.norm_sq_eq_of_L2 (fun _ : I => ℂ) ψ,unit,one_pow,mul_one]

private theorem exposure (addr : I → Addr p) (gates : List (Unitary I)) (H : Unitary I)
    (ψ : State I) (unit : ‖ψ‖=1) :
    (∑ t : Secrets p, ∑ j, referenceMass (gates.map (layer addr t H)) ψ j) ≤
      (gates.length:ℝ)*Fintype.card (Field p) := by
  induction gates generalizing ψ with
  | nil => simp
  | cons U us ih =>
    have split (t : Secrets p) : (∑ j, referenceMass ((U::us).map (layer addr t H)) ψ j) =
        acceptMass (locus addr t) (U ψ) + ∑ j, referenceMass (us.map (layer addr t H)) (H (U ψ)) j := by
      change (∑ j : Fin ((us.map (layer addr t H)).length+1), referenceMass ((U::us).map (layer addr t H)) ψ j) = _
      rw [Fin.sum_univ_succ]; rfl
    simp_rw [split]
    rw [Finset.sum_add_distrib]
    have one := one_layer addr (U ψ) (by simpa using unit)
    have rest := ih (H (U ψ)) (by simpa using unit)
    simp only [List.length_cons,Nat.cast_add,Nat.cast_one,add_mul,one_mul]
    linarith

theorem blind (addr : I → Addr p) (gates : List (Unitary I)) (H : Unitary I)
    (ψ : State I) (unit : ‖ψ‖=1) :
    mean (flat (Field p)) (fun m => mean (flat (Field p)) (fun k => hit addr gates H ψ m k)) ≤
      4*(gates.length:ℝ)/(Fintype.card (Field p):ℝ) := by
  rw [Figure5QuantumMonitor.flat_pair_mean (fun t => hit addr gates H ψ t.1 t.2)]
  have h := Finset.sum_le_sum (s:=Finset.univ) fun (t : Secrets p) _ => union_bound (gates.map (layer addr t H)) ψ
  rw [←Finset.mul_sum] at h
  have bound := h.trans (mul_le_mul_of_nonneg_left (exposure addr gates H ψ unit) (by norm_num))
  change (∑ t : Secrets p, find (gates.map (layer addr t H)) ψ)/(Fintype.card (Secrets p):ℝ) ≤ _
  rw [Fintype.card_prod,Nat.cast_mul,←div_div]
  gcongr
  apply (div_le_iff₀ (by exact_mod_cast Fintype.card_pos (α:=Field p))).mpr
  simpa [mul_assoc] using bound

/-- All reference-circuit data can depend on the public challenge, on the
displayed key, and on the tester's independent coins. Neither private marked
value is supplied to the circuit or its unitaries. -/
structure Run (p : Profile) (I : Type) [Fintype I] where
  address : I → Addr p
  gates : List (Unitary I)
  oracle : Unitary I
  input : State I
  unit : ‖input‖=1

abbrev Family (p : Profile) (I : Type) [Fintype I] :=
  Pub p → Body p → Salt p → G₁ p → G₂ p → Field p → F p → Run p I

def observe (A : Family p I) : Figure5QuantumMonitorIND.Obs p :=
  fun pk c s g h z f m k => let u := A pk c s g h z f; hit u.address u.gates u.oracle u.input m k

theorem observe_valid (A : Family p I) : Figure5QuantumMonitorIND.Valid (observe A) := by
  intro pk c s g h z f m k
  let u := A pk c s g h z f
  exact ⟨hit_nonneg ..,hit_le_one _ _ _ _ u.unit ..⟩

def tester (A : Family p I) := Figure5QuantumMonitorIND.tester (observe A) (observe_valid A)

theorem monitor_to_ind (base : Ietf.Primitives) (keys : PMF (Pub p)) (A : Family p I) (q : ℕ)
    (cap : ∀ pk c s g h z f, (A pk c s g h z f).gates.length ≤ q) :
    mean (joint p keys) (Figure5QuantumMonitorIND.atChallenge base (observe A)) ≤
      seededAdv base keys (tester A) + 4*(q:ℝ)/(Fintype.card (Field p):ℝ) := by
  apply Figure5QuantumMonitorIND.bound base keys (observe A) (observe_valid A)
  intro pk c s g h z f
  let u := A pk c s g h z f
  apply (blind u.address u.gates u.oracle u.input u.unit).trans
  gcongr
  exact cap ..

end
end Frodo.Security.Figure5ExtractMonitor
