import SecurityProofs.Quantum.RewindIND

/-! Reversible readout at the monitor and probe interfaces. The trace is
chronological. A monitor includes state preparation, a forward pass, the
decision phase and the reverse pass. Inverting a monitor reverses all these
operations. Costs are additive and can price the supplied unitaries separately. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Public.Work
open RewindAmplify
open private expand from SecurityProofs.Quantum.RewindSearch
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 200000
set_option maxRecDepth 5500
variable {I J M : Type} [Fintype I]

/-- The central phase acts on the decision event. It has no candidates. -/
inductive Visit (I J M : Type) [Fintype I]
  | forward (p : Probe I J M)
  | decision (E : Finset I)
  | reverse (p : Probe I J M)

def Visit.probe : Visit I J M → Probe I J M
  | .forward p => p
  | .decision E => Probe.reflection E
  | .reverse p => p.back

def visits (P : Plan I J M) : List (Visit I J M) :=
  P.probes.map Visit.forward ++ Visit.decision P.event :: P.probes.reverse.map Visit.reverse

/-- Identify every charged visit with the layer used by the flag circuit. -/
theorem visits_steps (P : Plan I J M) (m : J → M) :
    (visits P).map (fun v => Probe.layer m v.probe) = P.steps m := by
  rw [Plan.steps, expand]
  simp [visits,Function.comp_def,Visit.probe]

/-- The same rate bounds a probe and its inverse. -/
def Visit.rate (cost : Probe I J M → ℕ) (decision : ℕ) : Visit I J M → ℕ
  | .forward p | .reverse p => cost p
  | .decision _ => decision

theorem visits_cost (P : Plan I J M) (cost : Probe I J M → ℕ) (decision : ℕ) :
    ((visits P).map (Visit.rate cost decision)).sum =
      2 * (P.probes.map cost).sum + decision := by
  simp [visits,Function.comp_def,Visit.rate,List.map_reverse]
  change (P.probes.map cost).sum + (decision + (P.probes.map cost).sum) = _
  omega

/-- Each visit may have its own input basis label. Candidate comparisons
are charged by list width, even when an earlier comparison succeeds. -/
theorem candidate_bound (vs : List (Visit I J M)) (inputs : List I) :
    (List.zipWith (fun v i => (v.probe.candidates i).card) vs inputs).sum ≤
      (vs.map (Visit.rate Probe.cost 0)).sum := by
  induction vs generalizing inputs with
  | nil => simp
  | cons v vs ih =>
    cases inputs with
    | nil => simp
    | cons i inputs =>
      simp only [List.zipWith_cons_cons, List.map_cons, List.sum_cons]
      apply Nat.add_le_add _ (ih inputs)
      cases v with
      | forward p | reverse p => exact p.bound i
      | decision E => simp [Visit.rate,Visit.probe,Probe.reflection]

inductive Op
  | monitor
  | inverse
  | reflectHit
  | reflectInput
deriving DecidableEq

/-- The first application prepares the monitored experiment. Each later
iteration unprepares before the input reflection and then prepares again. -/
def trace : ℕ → List Op
  | 0 => [.monitor]
  | j+1 => trace j ++ [.reflectHit, .inverse, .reflectInput, .monitor]

abbrev Register (P : Plan I J M) (m : J → M) :=
  Flag.Joint (Fin (P.steps m).length) I

section Execution
attribute [local instance 2000] Classical.typeDecidableEq

def gate (P : Plan I J M) (m : J → M) : Op → Unitary (Register P m)
  | .monitor => Flag.monitorU (P.steps m) P.U
  | .inverse => (Flag.monitorU (P.steps m) P.U).symm
  | .reflectHit => phase (Flag.hits _ _)
  | .reflectInput => phase {(none,P.initial)}ᶜ

def execute (P : Plan I J M) (m : J → M) : List Op → Unitary (Register P m)
  | [] => LinearIsometryEquiv.refl ℂ _
  | op::ops => (gate P m op).trans (execute P m ops)

theorem execute_append (P : Plan I J M) (m : J → M) (xs ys : List Op) (v : State (Register P m)) :
    execute P m (xs ++ ys) v = execute P m ys (execute P m xs v) := by
  induction xs generalizing v with
  | nil => rfl
  | cons op xs ih =>
    simp only [List.cons_append,execute,LinearIsometryEquiv.trans_apply,ih]

/-- Exact state equality before the flag measurement in Public.readout.
The unamplified branch uses j = 0. -/
theorem execute_trace (P : Plan I J M) (m : J → M) (j : ℕ) :
    execute P m (trace j) (EuclideanSpace.single (none,P.initial) 1) =
      RewindAmplify.amplified (Flag.monitorU (P.steps m) P.U) (none,P.initial) (Flag.hits _ _) j := by
  induction j with
  | zero => rfl
  | succ j ih =>
    rw [trace,execute_append,ih,RewindAmplify.amplified]
    simp only [execute,gate,reflectPrepared,LinearIsometryEquiv.trans_apply]
    apply congrArg (Flag.monitorU (P.steps m) P.U)
    rfl

end Execution

def charge (ops : List Op) (price : Op → ℕ) := (ops.map price).sum

theorem charge_trace (j : ℕ) (price : Op → ℕ) :
    charge (trace j) price =
      (j+1) * price .monitor + j * price .inverse +
        j * price .reflectHit + j * price .reflectInput := by
  induction j with
  | zero => simp [charge,trace]
  | succ j ih =>
    unfold charge at *
    rw [trace,List.map_append,List.sum_append,ih]
    simp only [List.map_cons,List.sum_cons,List.map_nil,List.sum_nil]
    ring

/-- Price for one operation. The same preparation and per-probe charges
cover the inverse execution, which traverses the visits in reverse order.
The two outer reflections may have different implementations. -/
def price (P : Plan I J M) (prep decision : ℕ) (cost : Probe I J M → ℕ)
    (hit initial : ℕ) : Op → ℕ
  | .monitor => prep + ((visits P).map (Visit.rate cost decision)).sum
  | .inverse => ((visits P).reverse.map (Visit.rate cost decision)).sum + prep
  | .reflectHit => hit
  | .reflectInput => initial

theorem charges (P : Plan I J M) (j prep decision : ℕ) (cost : Probe I J M → ℕ)
    (hit initial : ℕ) :
    charge (trace j) (price P prep decision cost hit initial) =
      (2*j+1) * (prep + 2*(P.probes.map cost).sum + decision) + j*(hit + initial) := by
  rw [charge_trace]
  simp only [price,List.map_reverse,List.sum_reverse,visits_cost]
  ring

theorem worst_case (P : Plan I J M) {L : ℕ} (j : Fin L)
    (prep decision : ℕ) (cost : Probe I J M → ℕ) (hit initial : ℕ) :
    charge (trace j.val) (price P prep decision cost hit initial) ≤
      (2*L-1) * (prep + 2*(P.probes.map cost).sum + decision) + (L-1)*(hit + initial) := by
  rw [charges]
  exact Nat.add_le_add (Nat.mul_le_mul_right _ (by omega)) (Nat.mul_le_mul_right _ (by omega))

theorem invocations (j : ℕ) :
    (trace j).count .monitor = j+1 ∧
    (trace j).count .inverse = j ∧
    (trace j).count .reflectHit = j ∧
    (trace j).count .reflectInput = j := by
  induction j with
  | zero => simp [trace]
  | succ j ih =>
    obtain ⟨f,b,h,i⟩ := ih
    simp [trace,List.count_append,f,b,h,i]

theorem resources (P : Plan I J M) (j : ℕ) :
    (trace j).count .monitor + (trace j).count .inverse = 2*j+1 ∧
    (trace j).count .reflectHit + (trace j).count .reflectInput = 2*j ∧
    charge (trace j) (price P 0 0 Probe.cost 0 0) = (2*j+1)*2*budget P.probes ∧
    charge (trace j) (price P 0 0 (fun _ => 1) 0 0) = (2*j+1)*2*P.probes.length := by
  obtain ⟨f,b,h,i⟩ := invocations j
  have length : (P.probes.map (fun _ => 1 : Probe I J M → ℕ)).sum = P.probes.length := by
    induction P.probes <;> simp_all [Nat.add_comm]
  rw [f,b,h,i,charges,charges,length]
  simp only [budget]
  refine ⟨by omega, by omega, by ring, by ring⟩

theorem resources_fin (P : Plan I J M) {L : ℕ} (j : Fin L) :
    (trace j.val).count .monitor + (trace j.val).count .inverse ≤ 2*L-1 ∧
    (trace j.val).count .reflectHit + (trace j.val).count .reflectInput ≤ 2*(L-1) ∧
    charge (trace j.val) (price P 0 0 Probe.cost 0 0) ≤ (2*L-1)*2*budget P.probes ∧
    charge (trace j.val) (price P 0 0 (fun _ => 1) 0 0) ≤ (2*L-1)*2*P.probes.length := by
  obtain ⟨monitors,reflections,checks,layers⟩ := resources P j.val
  rw [monitors,reflections,checks,layers]
  exact ⟨by omega, by omega, Nat.mul_le_mul_right _ (by omega), Nat.mul_le_mul_right _ (by omega)⟩

/-- The inverse monitor visits the same comparison positions in reverse
order. The input and hit reflections do not read the candidate tape. -/
def positions (P : Plan I J M) : Op → List (Visit I J M)
  | .monitor => visits P
  | .inverse => (visits P).reverse
  | .reflectHit | .reflectInput => []

theorem positions_charge (P : Plan I J M) (ops : List Op) (cost : Probe I J M → ℕ) :
    ((ops.flatMap (positions P)).map (Visit.rate cost 0)).sum =
      charge ops (price P 0 0 cost 0 0) := by
  induction ops with
  | nil => rfl
  | cons op ops ih =>
    unfold charge at *
    cases op <;> simp [positions,price,List.map_append,List.sum_append,ih]

/-- Worst-case comparison count across all visits, allowing a different
basis input at every candidate test. -/
theorem comparisons (P : Plan I J M) (j : ℕ) (inputs : List I) :
    (List.zipWith (fun v i => (v.probe.candidates i).card)
      ((trace j).flatMap (positions P)) inputs).sum ≤ (2*j+1)*2*budget P.probes := by
  apply (candidate_bound _ inputs).trans
  rw [positions_charge,(resources P j).2.2.1]

end
end Frodo.Security.QuantumPuncture.Rewind.Public.Work
