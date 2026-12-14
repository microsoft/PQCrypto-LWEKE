import SecurityProofs.Quantum.Rewind
import SecurityProofs.AppendixC.MultiUserReject

/-! One fixed reference computation with parallel address tests. The
reference gates may act on a compressed database and private measurement
records. For each basis input a test lists the possible (slot, message)
matches. Its cost is a bound on the size of this list, not the number of
distinct users in the experiment. -/
namespace Frodo.Security.QuantumPuncture.Rewind
open scoped Classical
open Finset
noncomputable section

structure Probe (I J M : Type) [Fintype I] where
  prepare : Unitary I
  reference : Unitary I
  candidates : I → Finset (J × M)
  cost : ℕ
  bound : ∀ i, (candidates i).card ≤ cost

variable {I J M : Type} [Fintype I]

def Probe.layer (m : J → M) (p : Probe I J M) : Layer I where
  prepare := p.prepare
  reference := p.reference
  changed := p.reference
  marked := univ.filter fun i => ∃ a ∈ p.candidates i, m a.1 = a.2
  same := by simp

def Probe.back (p : Probe I J M) : Probe I J M :=
  { p with prepare := p.reference.symm, reference := p.prepare.symm }

def Probe.reflection (E : Finset I) : Probe I J M where
  prepare := phase E
  reference := LinearIsometryEquiv.refl ℂ _
  candidates := fun _ => ∅
  cost := 0
  bound := by simp

def budget (ps : List (Probe I J M)) : ℕ := (ps.map Probe.cost).sum

private theorem inverse_probe (p : Probe I J M) (m : J → M) :
    inverseLayer (Probe.layer m p) = Probe.layer m p.back := by
  unfold inverseLayer Probe.back Probe.layer
  congr 1
  ext v i
  simp

private theorem expand (ps : List (Probe I J M)) (m : J → M) (E : Finset I) :
    monitorLayers (ps.map (Probe.layer m)) E =
      (ps ++ Probe.reflection E :: ps.reverse.map Probe.back).map (Probe.layer m) := by
  have ref : turn E = Probe.layer m (Probe.reflection E) := by simp [turn,Probe.layer,Probe.reflection]
  simp only [monitorLayers, backward, ← List.map_reverse, List.map_append, List.map_cons,
    List.map_map,ref]
  congr 2
  exact List.map_congr_left fun p _ => inverse_probe p m

variable [Fintype J] [Fintype M]

private theorem count_marks (p : Probe I J M) (i : I) :
    (univ.filter (fun m : J → M => i ∈ (Probe.layer m p).marked)).card * Fintype.card M ≤
      p.cost * Fintype.card (J → M) := by
  let hits := fun a : J × M => univ.filter (fun m : J → M => m a.1 = a.2)
  have covers : univ.filter (fun m : J → M => i ∈ (Probe.layer m p).marked) ⊆
      (p.candidates i).biUnion hits := by
    intro m hm
    simpa [mem_biUnion,hits,Probe.layer] using hm
  calc
    _ ≤ (∑ a ∈ p.candidates i, (hits a).card) * Fintype.card M :=
      Nat.mul_le_mul_right _ ((card_le_card covers).trans card_biUnion_le)
    _ = ∑ _ ∈ p.candidates i, Fintype.card (J → M) := by
      rw [sum_mul]
      exact sum_congr rfl fun a _ => MultiUserReject.fixed_count J M a.1 a.2
    _ ≤ _ := by simpa using Nat.mul_le_mul_right (Fintype.card (J → M)) (p.bound i)

private theorem mass_sum (p : Probe I J M) (x : State I) (unit : ‖x‖=1) :
    (∑ m : J → M, QROM.acceptMass (Probe.layer m p).marked x) * (Fintype.card M : ℝ) ≤
      (p.cost:ℝ) * Fintype.card (J → M) := by
  have eq (m : J → M) : QROM.acceptMass (Probe.layer m p).marked x =
      ∑ i, if i ∈ (Probe.layer m p).marked then ‖x i‖^2 else 0 := by simp [QROM.acceptMass]
  simp_rw [eq]
  rw [sum_comm, sum_mul]
  calc
    _ ≤ ∑ i, (p.cost:ℝ) * Fintype.card (J → M) * ‖x i‖^2 := by
      refine sum_le_sum fun i _ => ?_
      rw [← sum_filter, sum_const, nsmul_eq_mul, mul_right_comm]
      exact mul_le_mul_of_nonneg_right (by exact_mod_cast count_marks p i) (sq_nonneg _)
    _ = _ := by rw [← mul_sum, ← PiLp.norm_sq_eq_of_L2 (fun _ : I => ℂ) x,unit,one_pow,mul_one]

private theorem total_mass (ps : List (Probe I J M)) (x : State I) (unit : ‖x‖=1) :
    (∑ m : J → M, ∑ j, referenceMass (ps.map (Probe.layer m)) x j) * (Fintype.card M : ℝ) ≤
      (budget ps:ℝ) * Fintype.card (J → M) := by
  induction ps generalizing x with
  | nil => simp [budget]
  | cons p ps ih =>
    have split (m : J → M) :
        (∑ j, referenceMass ((p::ps).map (Probe.layer m)) x j) =
        QROM.acceptMass (Probe.layer m p).marked (p.prepare x) +
          ∑ j, referenceMass (ps.map (Probe.layer m)) (p.reference (p.prepare x)) j := by
      rw [List.map_cons]
      change (∑ j : Fin ((ps.map (Probe.layer m)).length+1), _) = _
      rw [Fin.sum_univ_succ]
      simp [referenceMass,Probe.layer]
    simp_rw [split]
    rw [sum_add_distrib,add_mul]
    have now := mass_sum p (p.prepare x) (by simpa using unit)
    have later := ih (p.reference (p.prepare x)) (by simpa using unit)
    simpa only [budget,List.map_cons,List.sum_cons,Nat.cast_add,add_mul] using add_le_add now later

/-- Dummy experiment: the entire reference trajectory, including
the reverse computation, is independent of the hidden message tape. -/
theorem independent [Nonempty M] (ps : List (Probe I J M)) (E : Finset I) (x : State I) (unit : ‖x‖=1) :
    (∑ m : J → M, find (monitorLayers (ps.map (Probe.layer m)) E) x) /
        (Fintype.card (J → M):ℝ) ≤ 8 * (budget ps:ℝ) / Fintype.card M := by
  let allSteps := ps ++ Probe.reflection E :: ps.reverse.map Probe.back
  have count : budget allSteps = 2 * budget ps := by
    simp [allSteps, budget, Probe.reflection, Function.comp_def, Probe.back, two_mul]
  have u := sum_le_sum (s:=univ) fun (m : J → M) _ =>
    union_bound (allSteps.map (Probe.layer m)) x
  rw [←mul_sum] at u
  simp_rw [expand]
  apply (div_le_div_iff₀ (by exact_mod_cast Fintype.card_pos : (0:ℝ) < Fintype.card (J → M))
    (by exact_mod_cast Fintype.card_pos : (0:ℝ) < Fintype.card M)).mpr
  refine (mul_le_mul_of_nonneg_right u (Nat.cast_nonneg _)).trans ?_
  have tm := total_mass allSteps x unit
  rw [count, Nat.cast_mul, Nat.cast_ofNat] at tm
  linarith

end
end Frodo.Security.QuantumPuncture.Rewind
