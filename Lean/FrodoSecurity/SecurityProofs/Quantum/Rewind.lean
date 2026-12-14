import SecurityProofs.Quantum.Union

/-! A monitored forward run followed, on a miss, by a decision phase
and a monitored inverse run. Only the reference circuit is needed for
the monitor. The changed gates may act on an entire oracle database. -/
namespace Frodo.Security.QuantumPuncture.Rewind
open private norm_run distance from SecurityProofs.Quantum.Puncture
open scoped Classical
noncomputable section
variable {I : Type} [Fintype I]
set_option maxHeartbeats 900000

/-- Move the inverse reference gate into the preparation. This lets
both inverse experiments use the original input projector. -/
def inverseLayer (q : Layer I) : Layer I where
  prepare := q.reference.symm
  reference := q.prepare.symm
  changed := q.reference.trans (q.changed.symm.trans q.prepare.symm)
  marked := q.marked
  same := by
    intro v
    simp only [LinearIsometryEquiv.trans_apply, q.same, LinearIsometryEquiv.symm_apply_apply]

def backward (qs : List (Layer I)) := qs.reverse.map inverseLayer

@[simp] theorem backward_length (qs : List (Layer I)) :
    (backward qs).length = qs.length := by simp [backward]

private theorem run_append (b : Bool) (xs ys : List (Layer I)) (x : State I) :
    run b (xs ++ ys) x = run b ys (run b xs x) := by
  induction xs generalizing x <;> simp_all [run]

private theorem survive_append (xs ys : List (Layer I)) (x : State I) :
    survivor (xs ++ ys) x = survivor ys (survivor xs x) := by
  induction xs generalizing x <;> simp_all [survivor]

private theorem find_append (xs ys : List (Layer I)) (x : State I) :
    find (xs ++ ys) x = find xs x + find ys (survivor xs x) := by
  linarith [mass_conservation (xs ++ ys) x, mass_conservation xs x,
    mass_conservation ys (survivor xs x),
    congrArg (fun w => ‖w‖^2) (survive_append xs ys x)]

private theorem adjoint (b : Bool) (qs : List (Layer I)) (x z : State I) :
    inner (𝕜:=ℂ) (run b qs x) z = inner (𝕜:=ℂ) x (run b (backward qs) z) := by
  induction qs generalizing x with
  | nil => rfl
  | cons q qs ih =>
    rw [show backward (q::qs) = backward qs ++ [inverseLayer q] by simp [backward],
      run_append, run, ih]
    cases b <;> simp [run, inverseLayer, LinearIsometryEquiv.inner_map_eq_flip]

private theorem orthogonal (s : Finset I) (x z : State I) :
    inner (𝕜:=ℂ) (x - keep s x) (keep s z) = 0 := by
  rw [PiLp.inner_apply]
  refine Finset.sum_eq_zero fun i _ => ?_
  change inner (𝕜:=ℂ) (x i - (if i ∈ s then 0 else x i)) (if i ∈ s then 0 else z i) = 0
  split <;> simp

/-- A first-hit amplitude encounters the backwards survivor only on a
reverse hit. This second factor removes the square root in the bound. -/
private theorem cross (b : Bool) (qs : List (Layer I)) (x z : State I) :
    ‖inner (𝕜:=ℂ) (run b qs x - survivor qs x) z‖ ≤
      (∑ j, Real.sqrt (firstHit qs x j)) *
        (∑ j, Real.sqrt (firstHit (backward qs) z j)) := by
  induction qs generalizing x with
  | nil => simp [run, survivor]
  | cons q qs ih =>
    let tail := run b qs (next q x)
    let w := run b (backward (q::qs)) z
    let v := survivor (backward (q::qs)) z
    let h := q.prepare x - keep q.marked (q.prepare x)
    have orth : inner (𝕜:=ℂ) h (q.prepare v) = 0 := by
      dsimp only [v]
      rw [show backward (q::qs) = backward qs ++ [inverseLayer q] by simp [backward],
        survive_append]
      simp only [survivor, next, inverseLayer, LinearIsometryEquiv.apply_symm_apply]
      exact orthogonal _ _ _
    have fst : inner (𝕜:=ℂ) (run b (q::qs) x - tail) z =
        inner (𝕜:=ℂ) h (q.prepare (w-v)) := by
      let y := q.prepare.symm (keep q.marked (q.prepare x))
      have eq : tail = run b (q::qs) y := by
        cases b <;> simp [tail,y,run,next,q.same]
      rw [eq, inner_sub_left, adjoint, adjoint, ←inner_sub_left,
        map_sub, inner_sub_right, orth, sub_zero]
      have eh : h = q.prepare (x-y) := by simp [h,y]
      rw [eh, LinearIsometryEquiv.inner_map_map]
    let B := ∑ j, Real.sqrt (firstHit (backward (q::qs)) z j)
    have head : ‖inner (𝕜:=ℂ) (run b (q::qs) x - tail) z‖ ≤
        Real.sqrt (QROM.acceptMass q.marked (q.prepare x)) * B := by
      rw [fst, ←removed_sq, Real.sqrt_sq (norm_nonneg _)]
      apply (norm_inner_le_norm _ _).trans
      rw [LinearIsometryEquiv.norm_map, ←dist_eq_norm w v]
      exact mul_le_mul_of_nonneg_left (distance b _ _) (norm_nonneg _)
    have mono : (∑ j, Real.sqrt (firstHit (backward qs) z j)) ≤ B := by
      unfold B
      rw [show backward (q::qs) = backward qs ++ [inverseLayer q] by simp [backward]]
      generalize backward qs = l
      clear * - l z q
      induction l generalizing z with
      | nil => simp [firstHit]
      | cons r rs hi =>
        change (∑ j : Fin (rs.length+1), _) ≤
          ∑ j : Fin ((rs ++ [inverseLayer q]).length+1), _
        rw [Fin.sum_univ_succ, Fin.sum_univ_succ]
        simp only [List.cons_append,firstHit,Fin.cases_zero,Fin.cases_succ]
        exact add_le_add le_rfl (hi _)
    have tailBound := (ih (next q x)).trans
      (mul_le_mul_of_nonneg_left mono (Finset.sum_nonneg fun _ _ => Real.sqrt_nonneg _))
    rw [←sub_add_sub_cancel (run b (q::qs) x) tail (survivor (q::qs) x), inner_add_left]
    apply (norm_add_le _ _).trans
    change _ ≤ (∑ j : Fin (qs.length + 1), Real.sqrt (firstHit (q::qs) x j)) * B
    rw [Fin.sum_univ_succ, add_mul]
    exact add_le_add head tailBound

/-- Negate the amplitudes of all accepting outputs. -/
def phase (E : Finset I) : Unitary I :=
  LinearIsometryEquiv.piLpCongrRight 2 fun i =>
    if i ∈ E then LinearIsometryEquiv.neg ℂ else LinearIsometryEquiv.refl ℂ ℂ

private theorem phase_apply (E : Finset I) (x : State I) (i : I) :
    phase E x i = if i ∈ E then -x i else x i := by
  by_cases h : i ∈ E <;> simp [phase, h]

private theorem phase_symm (E : Finset I) : (phase E).symm = phase E := by
  ext x i
  have p : phase E (phase E x) = x := by
    ext j
    simp only [phase_apply]
    split <;> simp
  exact congrArg (fun v : State I => v i) ((phase E).symm_apply_eq.mpr p.symm)

private theorem phase_expectation (E : Finset I) (x : State I) :
    (inner (𝕜:=ℂ) x (phase E x)).re = ‖x‖^2 - 2 * QROM.acceptMass E x := by
  rw [PiLp.inner_apply, Complex.re_sum, PiLp.norm_sq_eq_of_L2 (fun _ : I => ℂ)]
  have each (i : I) : (inner (𝕜:=ℂ) (x i) (phase E x i)).re =
      ‖x i‖^2 - 2 * (if i ∈ E then ‖x i‖^2 else 0) := by
    have self : (inner (𝕜:=ℂ) (x i) (x i)).re = ‖x i‖^2 :=
      inner_self_eq_norm_sq (𝕜:=ℂ) (x i)
    rw [phase_apply]
    split <;> simp only [inner_neg_right, Complex.neg_re, self] <;> ring
  simp_rw [each, Finset.sum_sub_distrib, ←Finset.mul_sum, ←Finset.sum_filter]
  simp [QROM.acceptMass]

/-- The central phase is free of oracle calls. -/
def turn (E : Finset I) : Layer I where
  prepare := phase E
  reference := LinearIsometryEquiv.refl ℂ _
  changed := LinearIsometryEquiv.refl ℂ _
  marked := ∅
  same := fun _ => rfl

def monitorLayers (qs : List (Layer I)) (E : Finset I) :=
  qs ++ turn E :: backward qs

theorem find_rewind (qs : List (Layer I)) (E : Finset I) (x : State I) :
    find (monitorLayers qs E) x =
      find qs x + find (backward qs) (phase E (survivor qs x)) := by
  have empty (z : State I) : keep ∅ z = z := by ext; simp [keep]
  rw [monitorLayers,find_append,find_cons]
  simp [turn,QROM.acceptMass,next,empty]

private theorem sum_sq (qs : List (Layer I)) (x : State I) :
    (∑ j, Real.sqrt (firstHit qs x j))^2 ≤ qs.length * find qs x := by
  have cs := Real.sum_sqrt_mul_sqrt_le (s:=Finset.univ)
    (f:=fun _ : Fin qs.length => (1:ℝ)) (g:=firstHit qs x)
    (fun _ => zero_le_one) (fun j => firstHit_nonneg qs x j)
  simp only [Real.sqrt_one,one_mul,Finset.sum_const,Finset.card_univ,Fintype.card_fin,
    nsmul_eq_mul,mul_one] at cs
  rw [←Real.sqrt_mul (Nat.cast_nonneg _)] at cs
  exact Real.le_sqrt (Finset.sum_nonneg fun _ _ => Real.sqrt_nonneg _)
    (mul_nonneg (Nat.cast_nonneg _) (Finset.sum_nonneg fun _ _ => firstHit_nonneg ..)) |>.mp cs

private theorem one_side (b : Bool) (qs : List (Layer I)) (E : Finset I) (x : State I) :
    ‖inner (𝕜:=ℂ) (run b qs x) (phase E (run b qs x)) -
      inner (𝕜:=ℂ) (survivor qs x) (phase E (survivor qs x))‖ ≤
      2 * qs.length * find (monitorLayers qs E) x := by
  let y := survivor qs x
  let e := run b qs x - y
  let A := ∑ j, Real.sqrt (firstHit qs x j)
  let B := ∑ j, Real.sqrt (firstHit (backward qs) (phase E y) j)
  have eA : ‖e‖ ≤ A := by
    rw [show e = run b qs x - survivor qs x from rfl, ←dist_eq_norm]
    exact distance ..
  have ee : ‖inner (𝕜:=ℂ) e (phase E e)‖ ≤ A^2 := by
    apply (norm_inner_le_norm _ _).trans
    rw [LinearIsometryEquiv.norm_map, ←sq]
    exact pow_le_pow_left₀ (norm_nonneg _) eA 2
  have ey : ‖inner (𝕜:=ℂ) e (phase E y)‖ ≤ A * B := cross b qs x _
  have ye : ‖inner (𝕜:=ℂ) y (phase E e)‖ ≤ A * B := by
    rw [norm_inner_symm, LinearIsometryEquiv.inner_map_eq_flip, phase_symm]
    exact ey
  have decomp : inner (𝕜:=ℂ) (run b qs x) (phase E (run b qs x)) - inner (𝕜:=ℂ) y (phase E y) =
      inner (𝕜:=ℂ) e (phase E e) + (inner (𝕜:=ℂ) e (phase E y) + inner (𝕜:=ℂ) y (phase E e)) := by
    dsimp only [e]
    rw [map_sub]
    simp only [inner_sub_left,inner_sub_right]
    abel
  rw [decomp,find_rewind]
  refine (norm_add_le _ _).trans ((add_le_add ee ((norm_add_le _ _).trans
    (add_le_add ey ye))).trans ?_)
  have aa : A^2 ≤ qs.length * find qs x := sum_sq _ _
  have bb : B^2 ≤ qs.length * find (backward qs) (phase E y) := by
    simpa only [backward_length] using sum_sq (backward qs) (phase E y)
  change _ ≤ 2 * qs.length * (find qs x + find (backward qs) (phase E y))
  nlinarith only [aa,bb,sq_nonneg (A-B),sq_nonneg B]

/-- The tester's description omits the changed oracle altogether. -/
def referenceOnly (q : Layer I) : Layer I := {q with changed := q.reference, same := by simp}

private theorem survivor_plain (qs : List (Layer I)) (x : State I) :
    survivor (qs.map referenceOnly) x = survivor qs x := by
  induction qs generalizing x <;> simp_all [survivor, next, referenceOnly]

theorem find_reference (qs : List (Layer I)) (E : Finset I) (x : State I) :
    find (monitorLayers (qs.map referenceOnly) E) x = find (monitorLayers qs E) x := by
  have h : backward (qs.map referenceOnly) = (backward qs).map referenceOnly := by
    simp only [backward, ← List.map_reverse, List.map_map]
    apply List.map_congr_left
    intro q _
    change inverseLayer (referenceOnly q) = referenceOnly (inverseLayer q)
    unfold inverseLayer referenceOnly
    congr 1
    ext v i
    simp
  rw [find_rewind, find_rewind, h, survivor_plain]
  have same (l : List (Layer I)) (u : State I) : find (l.map referenceOnly) u = find l u := by
    have a := mass_conservation (l.map referenceOnly) u
    rw [survivor_plain] at a
    linarith [mass_conservation l u]
  rw [same, same]

/-- Two changes to the *same* reference circuit can be compared at no
additional cost. In the GHS convention the left side is the IND bias. -/
theorem common_reference (l r : List (Layer I)) (E : Finset I) (x : State I)
    (common : l.map referenceOnly = r.map referenceOnly) :
    |QROM.acceptMass E (run true l x) - QROM.acceptMass E (run true r x)| / 2 ≤
      l.length * find (monitorLayers (l.map referenceOnly) E) x := by
  have side (qs : List (Layer I)) := (Complex.abs_re_le_norm _).trans (one_side true qs E x)
  simp only [Complex.sub_re,phase_expectation,norm_run] at side
  have hl := side l
  have hr := side r
  have len : l.length = r.length := by simpa using congrArg List.length common
  have mys : survivor l x = survivor r x := by rw [←survivor_plain l,common,survivor_plain]
  rw [←find_reference l, mys] at hl
  rw [←find_reference r, ←common, ←len] at hr
  have a := abs_le.mp hl
  have b := abs_le.mp hr
  rw [div_le_iff₀ (by norm_num : (0:ℝ) < 2)]
  exact abs_le.mpr ⟨by linarith,by linarith⟩

end
end Frodo.Security.QuantumPuncture.Rewind
