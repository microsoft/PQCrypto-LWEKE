import SecurityProofs.Quantum.Find

/-! A semiclassical query monitor. At each oracle layer it measures whether
the input lies in a marked subspace. A hit stops the run. The unnormalized
surviving branch keeps the outcome probabilities of all preceding misses.
The sum of the first-hit probabilities controls the change in a final
measurement at square-root cost in the number of oracle layers. -/
namespace Frodo.Security.QuantumPuncture
open scoped ENNReal
noncomputable section
variable {I : Type} [Fintype I]
abbrev State (I : Type) [Fintype I] := EuclideanSpace ℂ I
abbrev Unitary (I : Type) [Fintype I] := State I ≃ₗᵢ[ℂ] State I

/-- The branch surviving the measurement on `marked`. -/
def keep (marked : Finset I) (ψ : State I) : State I := by
  classical
  exact (WithLp.equiv 2 (I → ℂ)).symm (fun i => if i ∈ marked then 0 else ψ i)

theorem removed_sq (marked : Finset I) (ψ : State I) :
    ‖ψ-keep marked ψ‖^2 = QROM.acceptMass marked ψ := by
  classical
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : I => ℂ)]
  unfold QROM.acceptMass
  trans ∑ i : I, if i ∈ marked then ‖ψ i‖^2 else 0
  · apply Finset.sum_congr rfl; intro i _
    change ‖ψ i - (if i ∈ marked then 0 else ψ i)‖^2 = _
    split <;> simp_all
  · simp

theorem mass_split (marked : Finset I) (ψ : State I) :
    QROM.acceptMass marked ψ + ‖keep marked ψ‖^2 = ‖ψ‖^2 := by
  classical
  have outside : ‖keep marked ψ‖^2 = QROM.acceptMass markedᶜ ψ := by
    rw [PiLp.norm_sq_eq_of_L2 (fun _ : I => ℂ)]
    unfold QROM.acceptMass
    trans ∑ i : I, if i ∈ markedᶜ then ‖ψ i‖^2 else 0
    · apply Finset.sum_congr rfl; intro i _
      change ‖if i ∈ marked then 0 else ψ i‖^2 = _
      by_cases h : i ∈ marked <;> simp [h]
    · rw [←Finset.sum_filter]; apply Finset.sum_congr _ (fun _ _ => rfl); ext; simp
  rw [outside, QROM.acceptMass, QROM.acceptMass, Finset.sum_add_sum_compl,
    PiLp.norm_sq_eq_of_L2 (fun _ : I => ℂ)]

structure Layer (I : Type) [Fintype I] where
  prepare : Unitary I
  reference : Unitary I
  changed : Unitary I
  marked : Finset I
  /-- Both query operations agree on every input that survives the check. -/
  same : ∀ ψ, reference (keep marked ψ) = changed (keep marked ψ)

def next (step : Layer I) (ψ : State I) := step.reference (keep step.marked (step.prepare ψ))

def run (b : Bool) : List (Layer I) → State I → State I
  | [], ψ => ψ
  | q::qs, ψ => run b qs ((if b then q.changed else q.reference) (q.prepare ψ))

def survivor : List (Layer I) → State I → State I
  | [], ψ => ψ
  | q::qs, ψ => survivor qs (next q ψ)

/-- Born mass of the event that the first hit occurs at the specified layer. -/
def firstHit : (steps : List (Layer I)) → State I → Fin steps.length → ℝ
  | [], _, j => j.elim0
  | q::qs, ψ, j => Fin.cases (QROM.acceptMass q.marked (q.prepare ψ)) (firstHit qs (next q ψ)) j

theorem firstHit_nonneg (qs : List (Layer I)) (ψ : State I) (j : Fin qs.length) : 0 ≤ firstHit qs ψ j := by
  induction qs generalizing ψ with
  | nil => exact j.elim0
  | cons q qs ih =>
    exact Fin.cases (QROM.acceptMass_nonneg _ _) (fun i => ih _ i) j

def find (steps : List (Layer I)) (ψ : State I) := ∑ j, firstHit steps ψ j

theorem find_cons (q : Layer I) (qs : List (Layer I)) (ψ : State I) :
    find (q::qs) ψ = QROM.acceptMass q.marked (q.prepare ψ) + find qs (next q ψ) := by
  unfold find
  change (∑ j : Fin (qs.length+1), firstHit (q::qs) ψ j) = _
  rw [Fin.sum_univ_succ]
  simp [firstHit]

theorem mass_conservation (qs : List (Layer I)) (ψ : State I) :
    find qs ψ + ‖survivor qs ψ‖^2 = ‖ψ‖^2 := by
  induction qs generalizing ψ with
  | nil => simp [find,survivor]
  | cons q qs ih =>
    rw [find_cons,survivor,add_assoc,ih,next,LinearIsometryEquiv.norm_map,mass_split,LinearIsometryEquiv.norm_map]

/-- A distribution on the first measured layer, with none for all misses. -/
def monitor (qs : List (Layer I)) (ψ : State I) (unit : ‖ψ‖=1) : PMF (Option (Fin qs.length)) :=
  PMF.ofFintype (fun | none => ENNReal.ofReal (‖survivor qs ψ‖^2)
                      | some j => ENNReal.ofReal (firstHit qs ψ j)) (by
    rw [Fintype.sum_option, ←ENNReal.ofReal_sum_of_nonneg (fun j _ => firstHit_nonneg qs ψ j),
      ← ENNReal.ofReal_add (sq_nonneg _) (Finset.sum_nonneg fun j _ => firstHit_nonneg qs ψ j),add_comm]
    rw [←find,mass_conservation,unit]; norm_num)

theorem monitor_hit (qs : List (Layer I)) (ψ : State I) (unit : ‖ψ‖=1) :
    (∑ j, (monitor qs ψ unit (some j)).toReal) = find qs ψ := by
  simp only [monitor,PMF.ofFintype_apply,ENNReal.toReal_ofReal (firstHit_nonneg ..),find]

private theorem norm_run (b : Bool) (qs : List (Layer I)) (ψ : State I) : ‖run b qs ψ‖=‖ψ‖ := by
  induction qs generalizing ψ with
  | nil => rfl
  | cons q qs ih => rw [run,ih,LinearIsometryEquiv.norm_map,LinearIsometryEquiv.norm_map]

private theorem dist_run (b : Bool) (qs : List (Layer I)) (ψ φ : State I) :
    dist (run b qs ψ) (run b qs φ) = dist ψ φ := by
  induction qs generalizing ψ φ with
  | nil => rfl
  | cons q qs ih => rw [run,run,ih,LinearIsometryEquiv.dist_map,LinearIsometryEquiv.dist_map]

private theorem distance (b : Bool) (qs : List (Layer I)) (ψ : State I) :
    dist (run b qs ψ) (survivor qs ψ) ≤ ∑ j, Real.sqrt (firstHit qs ψ j) := by
  induction qs generalizing ψ with
  | nil => simp [run,survivor]
  | cons q qs ih =>
    change _ ≤ ∑ j : Fin (qs.length+1), Real.sqrt (firstHit (q::qs) ψ j)
    rw [run,survivor,Fin.sum_univ_succ]
    simp only [firstHit,Fin.cases_zero,Fin.cases_succ]
    apply (dist_triangle _ (run b qs (next q ψ)) _).trans
    apply add_le_add _ (ih (next q ψ))
    rw [dist_run]
    have same : next q ψ = (if b then q.changed else q.reference) (keep q.marked (q.prepare ψ)) := by
      cases b
      · rfl
      · exact q.same _
    rw [same,LinearIsometryEquiv.dist_map,dist_eq_norm,←removed_sq,Real.sqrt_sq (norm_nonneg _)]

/-- Ordinary coherent queries that differ only on the marked subspaces.
The circuit may query any number of addresses in parallel within a layer. -/
theorem acceptance (qs : List (Layer I)) (ψ : State I) (unit : ‖ψ‖=1) (U : Unitary I) (ok : Finset I) :
    |QROM.acceptMass ok (U (run false qs ψ))-QROM.acceptMass ok (U (run true qs ψ))| ≤
      2 * Real.sqrt ((qs.length : ℝ)*find qs ψ) := by
  have d := dist_triangle (run false qs ψ) (survivor qs ψ) (run true qs ψ)
  rw [dist_comm (survivor qs ψ) (run true qs ψ)] at d
  have m := QuantumHybrid.acceptMass_diff_le ok (U (run false qs ψ)) (U (run true qs ψ))
    (by simp [norm_run,unit]) (by simp [norm_run,unit])
  rw [← map_sub,LinearIsometryEquiv.norm_map,← dist_eq_norm] at m
  have cs := Real.sum_sqrt_mul_sqrt_le (s:=Finset.univ) (f:=fun _ : Fin qs.length => (1:ℝ))
    (g:=firstHit qs ψ) (fun _ => zero_le_one) (fun i => firstHit_nonneg qs ψ i)
  simp only [Real.sqrt_one,one_mul,Finset.sum_const,Finset.card_univ,Fintype.card_fin,nsmul_eq_mul,mul_one] at cs
  rw [Real.sqrt_mul (Nat.cast_nonneg _)]
  unfold find
  linarith [distance false qs ψ, distance true qs ψ]

end
end Frodo.Security.QuantumPuncture
