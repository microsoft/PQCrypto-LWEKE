import SecurityProofs.Quantum.RewindRotation

/-! A reversible first-hit monitor. The flag starts at none. Each layer
swaps none with its own label on marked inputs. Earlier labels survive,
and the reference circuit acts on the workspace in every branch. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Flag
open Frodo.Security.RewindAmplify
open scoped Classical
noncomputable section
variable {I J : Type} [Fintype I] [Fintype J]

abbrev Joint (J I : Type) := Option J × I

def branch (x : State (Joint J I)) (a : Option J) : State I :=
  (WithLp.equiv 2 _).symm fun i => x (a,i)

private def liftGate (U : Unitary I) : Unitary (Joint J I) :=
  let rows := (LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ
    (Equiv.sigmaEquivProd (Option J) I).symm).trans
      (LinearIsometryEquiv.piLpCurry ℂ 2 (fun (_ : Option J) (_ : I) => ℂ))
  (rows.trans (LinearIsometryEquiv.piLpCongrRight 2 fun _ => U)).trans rows.symm

private theorem lift_branch (U : Unitary I) (x : State (Joint J I)) (a : Option J) :
    branch (liftGate U x) a = U (branch x a) := by ext; rfl

private def swapMarked (E : Finset I) (j : J) : Equiv.Perm (Joint J I) :=
  (Equiv.prodComm _ _).trans ((Equiv.prodCongrRight fun i =>
    if i ∈ E then Equiv.swap none (some j) else Equiv.refl _).trans (Equiv.prodComm _ _))

private def write (E : Finset I) (j : J) : Unitary (Joint J I) :=
  LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ (swapMarked E j).symm

private theorem write_apply (E : Finset I) (j : J) (x : State (Joint J I))
    (a : Option J) (i : I) :
    branch (write E j x) a i =
      if i ∈ E then branch x (Equiv.swap none (some j) a) i else branch x a i := by
  change x ((if i ∈ E then Equiv.swap none (some j) else Equiv.refl _) a, i) = _
  by_cases h : i ∈ E
  · rw [ite_eq_left h, ite_eq_left h]
    rfl
  · rw [ite_eq_right h, ite_eq_right h]
    rfl

def step (q : Layer I) (j : J) : Unitary (Joint J I) :=
  ((liftGate q.prepare).trans (write q.marked j)).trans (liftGate q.reference)

private theorem step_other (q : Layer I) (j k : J) (x : State (Joint J I)) (ne : k ≠ j) :
    branch (step q j x) (some k) = q.reference (q.prepare (branch x (some k))) := by
  simp only [step, LinearIsometryEquiv.trans_apply, lift_branch]
  apply congrArg q.reference
  ext i
  simp [write_apply, Equiv.swap_apply_of_ne_of_ne, ne, lift_branch]

private theorem step_none (q : Layer I) (j : J) (x : State (Joint J I))
    (fresh : branch x (some j) = 0) :
    branch (step q j x) none = next q (branch x none) := by
  simp only [step, LinearIsometryEquiv.trans_apply, lift_branch, next]
  apply congrArg q.reference
  ext i
  simp [write_apply, lift_branch, fresh, keep]

private theorem step_hit (q : Layer I) (j : J) (x : State (Joint J I))
    (fresh : branch x (some j) = 0) :
    ‖branch (step q j x) (some j)‖^2 = QROM.acceptMass q.marked (q.prepare (branch x none)) := by
  simp only [step, LinearIsometryEquiv.trans_apply, lift_branch, LinearIsometryEquiv.norm_map]
  rw [← removed_sq]
  congr 2
  ext i
  by_cases h : i ∈ q.marked <;> simp [write_apply, lift_branch, fresh, keep, h]

/-- Each layer uses one reference operation, independent of the flag. -/
def circuit : (qs : List (Layer I)) → (Fin qs.length → J) → Unitary (Joint J I)
  | [], _ => LinearIsometryEquiv.refl ℂ _
  | q::qs, e => (step q (e (0 : Fin (qs.length+1)))).trans (circuit qs (fun j => e j.succ))

private theorem saved (qs : List (Layer I)) (e : Fin qs.length → J)
    (x : State (Joint J I)) (k : J) (ne : ∀ j, k ≠ e j) :
    ‖branch (circuit qs e x) (some k)‖ = ‖branch x (some k)‖ := by
  induction qs generalizing x with
  | nil => rfl
  | cons q qs ih =>
    rw [circuit, LinearIsometryEquiv.trans_apply, ih _ _ (fun j => ne j.succ),
      step_other _ _ _ _ (ne (0 : Fin (qs.length+1))), LinearIsometryEquiv.norm_map,
      LinearIsometryEquiv.norm_map]

/-- Each nonempty flag value has exactly the corresponding first-hit mass. -/
theorem branch_mass (qs : List (Layer I)) (e : Fin qs.length → J) (inj : Function.Injective e)
    (x : State (Joint J I)) (fresh : ∀ j, branch x (some (e j)) = 0) (j : Fin qs.length) :
    ‖branch (circuit qs e x) (some (e j))‖^2 = firstHit qs (branch x none) j := by
  induction qs generalizing x with
  | nil => exact j.elim0
  | cons q qs ih =>
    let z := (0 : Fin (qs.length+1))
    have diff (k : Fin qs.length) : e k.succ ≠ e z :=
      fun h => Fin.succ_ne_zero k (inj h)
    have vacant (k : Fin qs.length) : branch (step q (e z) x) (some (e k.succ)) = 0 := by
      rw [step_other _ _ _ _ (diff k), fresh, map_zero, map_zero]
    rw [circuit, LinearIsometryEquiv.trans_apply]
    refine Fin.cases ?_ (fun k => ?_) j
    · rw [saved _ _ _ _ (fun k => (diff k).symm), step_hit _ _ _ (fresh z)]
      simp [firstHit]
    · have tail := ih (fun k => e k.succ) (inj.comp (Fin.succ_injective _)) _ vacant k
      rw [step_none _ _ _ (fresh z)] at tail
      simpa only [firstHit, Fin.cases_succ] using tail

def hits (J I : Type) [Fintype I] [Fintype J] : Finset (Joint J I) :=
  Finset.univ.filter fun w => w.1 ≠ none

private theorem hit_sum (x : State (Joint J I)) :
    QROM.acceptMass (hits J I) x = ∑ j : J, ‖branch x (some j)‖^2 := by
  simp only [QROM.acceptMass, hits, Finset.sum_filter, Fintype.sum_prod_type,
    Fintype.sum_option, PiLp.norm_sq_eq_of_L2 (fun _ : I => ℂ)]
  simp [branch]

theorem circuit_mass (qs : List (Layer I)) (x : State (Joint (Fin qs.length) I))
    (fresh : ∀ j, branch x (some j) = 0) :
    QROM.acceptMass (hits _ _) (circuit qs id x) = find qs (branch x none) := by
  rw [hit_sum, find]
  exact Finset.sum_congr rfl fun j _ => branch_mass qs id Function.injective_id x fresh j

def monitorU (qs : List (Layer I)) (U : Unitary I) : Unitary (Joint (Fin qs.length) I) :=
  (liftGate U).trans (circuit qs id)

theorem monitor_mass (qs : List (Layer I)) (U : Unitary I) (i : I) :
    QROM.acceptMass (hits _ _) (prepared (monitorU qs U) (none,i)) =
      find qs (prepared U i) := by
  rw [prepared, monitorU, LinearIsometryEquiv.trans_apply, circuit_mass]
  · rw [lift_branch]
    unfold prepared
    congr 2
    ext j
    simp [branch, PiLp.single_apply]
  · intro j
    rw [lift_branch]
    apply (map_eq_zero_iff U U.injective).mpr
    ext k
    simp [branch]

theorem amplified_find (qs : List (Layer I)) (U : Unitary I) (i : I) (L : ℕ) :
    (∑ j ∈ Finset.range L, QROM.acceptMass (hits _ _)
      (amplified (monitorU qs U) (none,i) (hits _ _) j)) / L =
      success L (find qs (prepared U i)) := by
  rw [randomized_mass, monitor_mass]

end
end Frodo.Security.QuantumPuncture.Rewind.Flag
