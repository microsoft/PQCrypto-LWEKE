import SecurityProofs.Quantum.RewindTransfer
import SecurityProofs.Quantum.RewindOccupancy

/-! Accounting for adaptive challenge reads. The local compressed-cell
estimate and the identification of the game endpoints are hypotheses.
The sum over histories, composition in overlap, conversion to a decision
gap, and combination with the rewind bounds are proved here. -/
namespace Frodo.Security.QuantumPuncture.Rewind
open Finset
open scoped Classical
noncomputable section

variable {H I J M T S : Type} [Fintype H] [Fintype I] [Fintype J] [Fintype M]
  [Nonempty M] [Fintype T] [Fintype S] [Nonempty S]

/-- X and Y are norms of history components (including the fresh draw).
x and y are the corresponding norms on the occupied subspace. -/
structure ReadStep (H : Type) [Fintype H] (a h loss : ℝ) where
  X : H → ℝ
  Y : H → ℝ
  x : H → ℝ
  y : H → ℝ
  totalX : ∑ i, X i ^ 2 ≤ 1
  totalY : ∑ i, Y i ^ 2 ≤ 1
  occupiedX : ∑ i, x i ^ 2 ≤ h
  occupiedY : ∑ i, y i ^ 2 ≤ h
  cell : loss ≤ ∑ i, (2*a^2*X i*Y i + a*x i*Y i + (1+a)*x i*y i)

theorem ReadStep.bound {a h loss : ℝ} (r : ReadStep H a h loss)
    (ha : 0 ≤ a) (small : a ≤ 1/2) : loss ≤ 5/2*a^2 + 2*h := by
  have localBound (i : H) :
      2*a^2*r.X i*r.Y i + a*r.x i*r.Y i + (1+a)*r.x i*r.y i ≤
      a^2*r.X i^2 + (3/2*a^2)*r.Y i^2 + 5/4*r.x i^2 + 3/4*r.y i^2 := by
    have cross : (1+a)*r.x i*r.y i ≤ 3/4*(r.x i^2 + r.y i^2) := by
      nlinarith only [mul_nonneg (show 0 ≤ 1+a by linarith) (sq_nonneg (r.x i - r.y i)),
        mul_nonneg (sub_nonneg.mpr small) (add_nonneg (sq_nonneg (r.x i)) (sq_nonneg (r.y i)))]
    linarith only [cross, sq_nonneg (a*r.X i-a*r.Y i),sq_nonneg (r.x i-a*r.Y i)]
  apply r.cell.trans
  apply (sum_le_sum (fun i _ => localBound i)).trans
  simp only [sum_add_distrib, ←mul_sum]
  linarith only [mul_le_mul_of_nonneg_left r.totalX (sq_nonneg a),
    mul_le_mul_of_nonneg_left r.totalY (sq_nonneg a),r.occupiedX,r.occupiedY]

def overlap (u v : State I) : ℝ := (inner (𝕜:=ℂ) u v).re

/-- A pair of purified computations, aligned by issuance number. Common
intervening isometries preserve overlap. Inactive histories may be padded. -/
structure Coupling (I H : Type) [Fintype I] [Fintype H] (N : ℕ) (a h : ℝ) where
  left : ℕ → State I
  right : ℕ → State I
  event : Finset I
  initial : overlap (left 0) (right 0) = 1
  step : ∀ i, i < N → ReadStep H a h
    (overlap (left i) (right i) - overlap (left (i+1)) (right (i+1)))
  finalL : ‖left N‖ = 1
  finalR : ‖right N‖ = 1

def readCost (N : ℕ) (a h : ℝ) := Real.sqrt (N * (5*a^2 + 4*h))

theorem decision_from_losses {N : ℕ} {a h : ℝ} (L R : ℕ → State I) (event : Finset I)
    (initial : overlap (L 0) (R 0) = 1) (finalL : ‖L N‖ = 1) (finalR : ‖R N‖ = 1)
    (loss : ∀ i, i < N → overlap (L i) (R i) - overlap (L (i+1)) (R (i+1)) ≤
      5/2 * a^2 + 2*h) :
    |QROM.acceptMass event (L N) - QROM.acceptMass event (R N)| ≤ readCost N a h := by
  have cost := sum_le_sum (s := range N) (fun i hi => loss i (mem_range.mp hi))
  rw [sum_range_sub' (fun i => overlap (L i) (R i)), initial,
    sum_const,card_range,nsmul_eq_mul] at cost
  apply (QuantumHybrid.acceptMass_diff_le _ _ _ finalL finalR).trans
  apply Real.le_sqrt_of_sq_le
  rw [norm_sub_sq (𝕜:=ℂ),finalL,finalR]
  unfold overlap at cost
  change (1:ℝ)^2 - 2 * (inner (𝕜:=ℂ) (L N) (R N)).re + 1^2 ≤ _
  linarith

theorem Coupling.decision {N : ℕ} {a h : ℝ} (c : Coupling I H N a h)
    (ha : 0 ≤ a) (small : a ≤ 1/2) :
    |QROM.acceptMass c.event (c.left N) - QROM.acceptMass c.event (c.right N)| ≤
      readCost N a h := by
  exact decision_from_losses c.left c.right c.event c.initial c.finalL c.finalR
    (fun i hi => (c.step i hi).bound ha small)

omit [Nonempty M] in
/-- The law of the salt tape can be a marginal of the setup, so the
ciphertexts, coins and circuit may be correlated with the salts. -/
theorem average_cost {PK : Type} (p : J → PK) (w : T → ℝ) (nonneg : ∀ t, 0 ≤ w t)
    (A : T → Trial I J M) (salt : T → J → S)
    (law : ∀ f : (J → S) → ℝ, avg w (fun t => f (salt t)) =
      (∑ s, f s) / Fintype.card (J → S))
    (q : ℕ) (slots : ∀ t, budget (A t).probes ≤ q * occupancy p (salt t)) :
    guessCost w A ≤ 8 * q * (1 + ((Fintype.card J).choose 2:ℝ)/Fintype.card S) /
      Fintype.card M := by
  have occ := occupancy_mean p S
  rw [← law (fun s => (occupancy p s:ℝ))] at occ
  apply le_trans _ (div_le_div_of_nonneg_right
    (mul_le_mul_of_nonneg_left occ (by positivity : (0:ℝ) ≤ 8*q)) (Nat.cast_nonneg _))
  unfold guessCost avg
  rw [mul_sum, sum_div]
  apply sum_le_sum
  intro t _
  have cost : (budget (A t).probes:ℝ) ≤ q * (occupancy p (salt t):ℝ) := by
    exact_mod_cast slots t
  apply (mul_le_mul_of_nonneg_left (div_le_div_of_nonneg_right
    (mul_le_mul_of_nonneg_left cost (by norm_num : (0:ℝ) ≤ 8)) (Nat.cast_nonneg _)) (nonneg t)).trans_eq
  ring

/-- Visible conditional output of a changed game. Ineligible setups can
give any answer probability in [0,1]. -/
def Trial.output (a : Trial I J M) (b : Bool) : ℝ :=
  QROM.acceptMass a.E (run true (if b then a.left else a.right) a.x)

def Trial.bad (a : Trial I J M) : ℝ := if a.eligible a.tape then 0 else 1

/-- Endpoint identities are for the two bit games separately. The history
index H and the purified game basis V need not agree with the probe basis. -/
structure Endpoints (V H : Type) [Fintype V] [Fintype H]
    (w : T → ℝ) (A : T → Trial I J M) (N : ℕ) (a h : ℝ) where
  path : Bool → Coupling V H N a h
  changed : Bool → T → ℝ
  prob : ∀ b t, 0 ≤ changed b t ∧ changed b t ≤ 1
  reference : ∀ b t, (A t).eligible (A t).tape → changed b t = (A t).output b
  terminal : ∀ b, QROM.acceptMass (path b).event ((path b).right N) = avg w (changed b)

variable {V : Type} [Fintype V] {w : T → ℝ} {A : T → Trial I J M} {N : ℕ} {a h : ℝ}

def Endpoints.actual (e : Endpoints V H w A N a h) (b : Bool) : ℝ :=
  QROM.acceptMass (e.path b).event ((e.path b).left N)

omit [Fintype J] [Fintype M] [Nonempty M] in
theorem compare_outputs (hw : ∀ t, 0 ≤ w t) (f : Bool → T → ℝ)
    (prob : ∀ b t, 0 ≤ f b t ∧ f b t ≤ 1)
    (agree : ∀ b t, (A t).eligible (A t).tape → f b t = (A t).output b) :
    |avg w (f true) - avg w (f false)| ≤
      avg w (fun t => (A t).bad) + 2 * avg w (fun t => (A t).gap) := by
  have point (t : T) : |f true t - f false t| ≤
      (A t).bad + 2*(A t).gap := by
    unfold Trial.gap Trial.bad
    split
    next ok =>
      rw [agree true t ok, agree false t ok]
      simp only [Trial.output, ↓reduceIte, Bool.false_eq_true]
      linarith
    next =>
      have ht := prob true t
      have hf := prob false t
      exact abs_le.mpr ⟨by linarith,by linarith⟩
  unfold avg
  rw [← sum_sub_distrib, mul_sum, ←sum_add_distrib]
  apply (abs_sum_le_sum_abs ..).trans
  apply sum_le_sum
  intro t _
  rw [←mul_sub,abs_mul,abs_of_nonneg (hw t)]
  apply (mul_le_mul_of_nonneg_left (point t) (hw t)).trans_eq
  ring

omit [Fintype J] [Fintype M] [Nonempty M] in
theorem Endpoints.compare (e : Endpoints V H w A N a h) (hw : ∀ t, 0 ≤ w t)
    (ha : 0 ≤ a) (small : a ≤ 1/2) :
    |e.actual true - e.actual false| / 2 ≤ readCost N a h +
      avg w (fun t => (A t).bad) / 2 + avg w (fun t => (A t).gap) := by
  have close (b : Bool) : |e.actual b - avg w (e.changed b)| ≤ readCost N a h := by
    rw [← e.terminal b]
    exact (e.path b).decision ha small
  have changed := compare_outputs (A:=A) hw e.changed e.prob e.reference
  have first := abs_sub_le (e.actual true) (avg w (e.changed true)) (e.actual false)
  have last := abs_sub_le (avg w (e.changed true)) (avg w (e.changed false)) (e.actual false)
  rw [abs_sub_comm (avg w (e.changed false))] at last
  linarith [close true,close false]

theorem gap_rates (hw : ∀ t, 0 ≤ w t) (d L : ℕ) (depth : ∀ t, (A t).probes.length ≤ d)
    (hL : 1 ≤ L) (size : 2*d ≤ L^2) (B : ℝ)
    (cap : guessCost w A ≤ 8*B / Fintype.card M) :
    avg w (fun t => (A t).gap) ≤
      min (2*d*bias w A id + 8*d*B / Fintype.card M)
          (4*bias w A (RewindAmplify.success L) +
            16*((4*(L:ℝ)^2-1)/3)*B / Fintype.card M) := by
  apply le_min
  · apply (unamplified w hw A d depth).trans
    apply le_of_le_of_eq (add_le_add le_rfl (mul_le_mul_of_nonneg_left cap (Nat.cast_nonneg d)))
    ring
  · apply (amplified w hw A d L depth hL size).trans
    have one : 1 ≤ (L:ℝ) := by exact_mod_cast hL
    have k : 0 ≤ 2*((4*(L:ℝ)^2-1)/3) := by nlinarith
    apply le_of_le_of_eq (add_le_add le_rfl (mul_le_mul_of_nonneg_left cap k))
    ring

/-- Two time/advantage choices under the same per-read and endpoint
hypotheses. B bounds the mean number of candidate (slot,message) pairs,
summed over the forward layers. -/
theorem Endpoints.rates (e : Endpoints V H w A N a h) (hw : ∀ t, 0 ≤ w t)
    (ha : 0 ≤ a) (small : a ≤ 1/2) (d L : ℕ) (depth : ∀ t, (A t).probes.length ≤ d)
    (hL : 1 ≤ L) (size : 2*d ≤ L^2)
    (ρ B : ℝ) (rare : avg w (fun t => (A t).bad) ≤ ρ)
    (cap : guessCost w A ≤ 8*B / Fintype.card M) :
    |e.actual true - e.actual false| / 2 ≤ readCost N a h + ρ/2 +
      min (2*d*bias w A id + 8*d*B / Fintype.card M)
          (4*bias w A (RewindAmplify.success L) +
            16*((4*(L:ℝ)^2-1)/3)*B / Fintype.card M) := by
  apply (e.compare hw ha small).trans
  apply add_le_add (by linarith only [rare])
  exact gap_rates hw d L depth hL size B cap

end
end Frodo.Security.QuantumPuncture.Rewind
