import SecurityProofs.Quantum.JointMeasuredMonitor

/-! A mark-blind address clock on a mixed ordinary reference. Each entered
stage first runs its preparation or private instrument. With a selected
clock, just the chosen address is read and the program stops. Otherwise no
extra address measurement is made and only the ordinary public reply directs
the continuation. The hidden mark family is not an input to this execution. -/
namespace Frodo.Security.QuantumParallel.Shared.AddressClock
open QROM QuantumPuncture
open scoped Classical ENNReal
noncomputable section
set_option maxRecDepth 6500
set_option maxHeartbeats 1300000
set_option linter.unusedSectionVars false

variable {I A O : Type} [Fintype I] [Fintype A]

/-- At the private result `h`, a slot may emit no address. Such a slot still
uses its reserved clock position. `ordinary` does not read the debug labels. -/
structure Stage (I A : Type) [Fintype I] where
  prep : Shared.Control I
  Out : Type
  finiteOut : Fintype Out
  ordinary : prep.Outcome → State I → Out → State I
  ordinary_total : ∀ h v, letI := finiteOut; (∑ o, ‖ordinary h v o‖^2) = ‖v‖^2
  slots : prep.Outcome → ℕ
  label : (h : prep.Outcome) → Fin (slots h) → I → Option A

instance (a : Stage I A) : Fintype a.Out := a.finiteOut

/-- An ordinary public layer, one entry in the list for each charged address.
All labels are sampled hypothetically on the same prepared state. -/
def publicStage (prepare ordinary : Unitary I) (labels : List (I → A)) : Stage I A where
  prep := {
    Outcome := Unit
    finite := inferInstance
    branch v _ := prepare v
    sub _ _ _ := prepare.map_sub ..
    total v := by simp }
  Out := Unit
  finiteOut := inferInstance
  ordinary _ v _ := ordinary v
  ordinary_total _ _ := by simp
  slots _ := labels.length
  label _ j i := some (labels.get j i)

/-- Measured private extraction and an ordinary public reply. There are at
most two positions, and each may be empty even on a nonzero private branch. -/
def measuredStage [Fintype O] (prep : Shared.Control I)
    (ordinary : prep.Outcome → State I → O → State I)
    (total : ∀ h v, (∑ o, ‖ordinary h v o‖^2) = ‖v‖^2)
    (labels : prep.Outcome → Fin 2 → I → Option A) : Stage I A where
  prep := prep
  Out := O
  finiteOut := inferInstance
  ordinary := ordinary
  ordinary_total := total
  slots _ := 2
  label := labels

/-- Public classical observation or issuance with no charged address read. -/
def controlStage (c : Shared.Control I) : Stage I A where
  prep := {
    Outcome := Unit
    finite := inferInstance
    branch v _ := v
    sub _ _ _ := rfl
    total v := by simp }
  Out := c.Outcome
  finiteOut := c.finite
  ordinary _ := c.branch
  ordinary_total _ := c.total
  slots _ := 0
  label _ j := j.elim0

/-- The continuation has only the ordinary public result, never the private
index or the label readout. Analysis still retains unnormalized branches. -/
inductive Tree (I A : Type) [Fintype I] where
  | done (accept : Finset I)
  | node (a : Stage I A) (next : a.Out → Tree I A)

def Fits : Tree I A → ℕ → Prop
  | .done _, _ => True
  | .node a k, Q => ∀ h, a.slots h ≤ Q ∧ ∀ o, Fits (k o) (Q-a.slots h)

def ordinaryScore : Tree I A → State I → ℝ
  | .done E, v => acceptMass E v
  | .node a k, v => ∑ h, ∑ o, ordinaryScore (k o) (a.ordinary h (a.prep.branch v h) o)

def accepts (E : Finset A) : Option A → Prop
  | none => False
  | some a => a ∈ E

/-- The Born mass for scoring one label after the physical clock stopped. -/
def labelMass (E : Finset A) (L : I → Option A) (v : State I) : ℝ :=
  acceptMass (Finset.univ.filter fun i => accepts E (L i)) v

theorem labelMass_nonneg (E : Finset A) (L : I → Option A) (v : State I) : 0 ≤ labelMass E L v :=
  acceptMass_nonneg ..

theorem labelMass_le (E : Finset A) (L : I → Option A) (v : State I) : labelMass E L v ≤ ‖v‖^2 := by
  simp only [labelMass,acceptMass,PiLp.norm_sq_eq_of_L2]
  exact Finset.sum_le_sum_of_subset_of_nonneg (Finset.subset_univ _) (fun _ _ _ => sq_nonneg _)

theorem labelMass_eq_sum (E : Finset A) (L : I → Option A) (v : State I) :
    labelMass E L v = ∑ a ∈ E, labelMass {a} L v := by
  simp only [labelMass,acceptMass,Finset.sum_filter]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl
  intro i _
  cases e : L i with
  | none => simp [accepts]
  | some a => by_cases ha : a ∈ E <;> simp [accepts,Finset.sum_ite_eq,ha]

/-- The union is a single mark test even if several labels name the same
address. The candidate mass counts each charged slot separately. -/
def unionMark {n : ℕ} (E : Finset A) (L : Fin n → I → Option A) : Finset I :=
  Finset.univ.filter fun i => ∃ j, accepts E (L j i)

theorem unionMark_le {n : ℕ} (E : Finset A) (L : Fin n → I → Option A) (v : State I) :
    acceptMass (unionMark E L) v ≤ ∑ j, labelMass E (L j) v := by
  simp only [unionMark,labelMass,acceptMass,Finset.sum_filter]
  rw [Finset.sum_comm]
  apply Finset.sum_le_sum
  intro i _
  by_cases h : ∃ j, accepts E (L j i)
  · obtain ⟨j,hj⟩ := h
    rw [ite_eq_left ⟨j,hj⟩]
    simpa only [ite_eq_left hj] using
      (Finset.single_le_sum (s:=Finset.univ) (f:=fun j => if accepts E (L j i) then ‖v i‖^2 else 0)
        (fun _ _ => ite_nonneg (sq_nonneg _) le_rfl) (Finset.mem_univ j))
  · rw [ite_eq_right h]
    exact Finset.sum_nonneg fun _ _ => ite_nonneg (sq_nonneg _) le_rfl

def exposure (E : Finset A) : Tree I A → State I → ℝ
  | .done _, _ => 0
  | .node a k, v => ∑ h, (
      acceptMass (unionMark E (a.label h)) (a.prep.branch v h) +
      ∑ o, exposure E (k o) (a.ordinary h (a.prep.branch v h) o))

def addressMass (E : Finset A) : Tree I A → State I → ℝ
  | .done _, _ => 0
  | .node a k, v => ∑ h, ((∑ j, labelMass E (a.label h j) (a.prep.branch v h)) +
      ∑ o, addressMass E (k o) (a.ordinary h (a.prep.branch v h) o))

theorem addressMass_nonneg (E : Finset A) (t : Tree I A) (v : State I) : 0 ≤ addressMass E t v := by
  induction t generalizing v with
  | done => exact le_rfl
  | node a k ih =>
    exact Finset.sum_nonneg fun h _ => add_nonneg (Finset.sum_nonneg fun j _ => labelMass_nonneg ..)
      (Finset.sum_nonneg fun o _ => ih o _)

theorem exposure_le_addressMass (E : Finset A) (t : Tree I A) (v : State I) :
    exposure E t v ≤ addressMass E t v := by
  induction t generalizing v with
  | done => exact le_rfl
  | node a k ih =>
    exact Finset.sum_le_sum fun h _ => add_le_add (unionMark_le ..) (Finset.sum_le_sum fun o _ => ih o _)

theorem addressMass_eq_sum (E : Finset A) (t : Tree I A) (v : State I) :
    addressMass E t v = ∑ a ∈ E, addressMass {a} t v := by
  induction t generalizing v with
  | done => simp [addressMass]
  | node a k ih =>
    simp only [addressMass]
    rw [Finset.sum_comm (s:=E)]
    apply Finset.sum_congr rfl
    intro h _
    rw [Finset.sum_add_distrib]
    congr 1
    · rw [Finset.sum_comm (s:=E)]
      exact Finset.sum_congr rfl fun _ _ => labelMass_eq_sum ..
    · rw [Finset.sum_comm (s:=E)]
      exact Finset.sum_congr rfl fun o _ => ih o _

/-- Event evaluation of the stopped physical clock. The event is used only
at the final address, not to decide the branch, stopping clock or label. -/
def clockEvent (E : Finset A) : Tree I A → State I → ℕ → ℝ
  | .done _, _, _ => 0
  | .node a k, v, i => ∑ h,
      if hit : i < a.slots h then labelMass E (a.label h ⟨i,hit⟩) (a.prep.branch v h)
      else ∑ o, clockEvent E (k o) (a.ordinary h (a.prep.branch v h) o) (i-a.slots h)

theorem clock_nonneg (E : Finset A) (t : Tree I A) (v : State I) (i : ℕ) : 0 ≤ clockEvent E t v i := by
  induction t generalizing v i with
  | done => exact le_rfl
  | node a k ih =>
    apply Finset.sum_nonneg
    intro h _
    split
    · exact labelMass_nonneg ..
    · exact Finset.sum_nonneg fun o _ => ih o _ _

theorem clock_le (E : Finset A) (t : Tree I A) (v : State I) (i : ℕ) : clockEvent E t v i ≤ ‖v‖^2 := by
  induction t generalizing v i with
  | done => exact sq_nonneg _
  | node a k ih =>
    apply (Finset.sum_le_sum (g:=fun h => ‖a.prep.branch v h‖^2) (fun h _ => ?_)).trans_eq (a.prep.total v)
    split
    · exact labelMass_le ..
    · exact (Finset.sum_le_sum fun o _ => ih o _ _).trans_eq (a.ordinary_total h _)

theorem clockEvent_eq_sum (E : Finset A) (t : Tree I A) (v : State I) (i : ℕ) :
    clockEvent E t v i = ∑ a ∈ E, clockEvent {a} t v i := by
  induction t generalizing v i with
  | done => simp [clockEvent]
  | node a k ih =>
    simp only [clockEvent]
    rw [Finset.sum_comm (s:=E)]
    apply Finset.sum_congr rfl
    intro h _
    by_cases pos : i < a.slots h
    · simpa only [dite_eq_left pos] using labelMass_eq_sum E (a.label h ⟨i,pos⟩) (a.prep.branch v h)
    · simp only [dite_eq_right pos]
      rw [Finset.sum_comm (s:=E)]
      exact Finset.sum_congr rfl fun o _ => ih o _ _

private theorem splitClock (n Q : ℕ) (head : Fin n → ℝ) (tail : ℕ → ℝ) :
    (∑ i : Fin (n+Q), if pos : i.val < n then head ⟨i.val,pos⟩ else tail (i.val-n)) =
      (∑ j : Fin n, head j) + ∑ j : Fin Q, tail j.val := by
  rw [Fin.sum_univ_add]
  congr 1
  · apply Finset.sum_congr rfl
    intro j _
    simp only [Fin.val_castAdd,dite_eq_left j.isLt]
  · apply Finset.sum_congr rfl
    intro j _
    have no : ¬ n+j.val < n := by omega
    simp only [Fin.val_natAdd,dite_eq_right no,Nat.add_sub_cancel_left]

/-- The finite clock identity is exact on the ordinary Born-weighted paths,
including empty/absent labels and leaves reached before the chosen clock. -/
theorem clock_sum (E : Finset A) (t : Tree I A) (v : State I) (Q : ℕ) (fit : Fits t Q) :
    (∑ i : Fin Q, clockEvent E t v i.val) = addressMass E t v := by
  induction t generalizing v Q with
  | done => simp [clockEvent,addressMass]
  | node a k ih =>
    simp only [clockEvent,addressMass]
    rw [Finset.sum_comm]
    apply Finset.sum_congr rfl
    intro h _
    have q : Q = a.slots h + (Q-a.slots h) := by have := (fit h).1; omega
    calc
      _ = (∑ j : Fin (a.slots h+(Q-a.slots h)),
          if hit : j.val < a.slots h then labelMass E (a.label h ⟨j.val,hit⟩) (a.prep.branch v h)
          else ∑ o, clockEvent E (k o) (a.ordinary h (a.prep.branch v h) o) (j.val-a.slots h)) := by
        rw [←q]
      _ = _ := by
        rw [splitClock (a.slots h) (Q-a.slots h)
          (fun j => labelMass E (a.label h j) (a.prep.branch v h))
          (fun j => ∑ o, clockEvent E (k o) (a.ordinary h (a.prep.branch v h) o) j)]
        congr 1
        rw [Finset.sum_comm]
        exact Finset.sum_congr rfl fun o _ => ih o _ _ ((fit h).2 o)

theorem addressMass_total_le (t : Tree I A) (v : State I) (Q : ℕ) (fit : Fits t Q) :
    addressMass Finset.univ t v ≤ (Q:ℝ)*‖v‖^2 := by
  rw [←clock_sum Finset.univ t v Q fit]
  calc
    _ ≤ ∑ _i : Fin Q, ‖v‖^2 := Finset.sum_le_sum fun i _ => clock_le ..
    _ = _ := by simp

/-- A single optional address with the remaining mass assigned to `none`. -/
private def distribution (f : A → ℝ) (hn : ∀ a, 0 ≤ f a) (hcap : (∑ a, f a) ≤ 1) : PMF (Option A) := by
  refine PMF.ofFintype (fun o : Option A => match o with
    | none => ENNReal.ofReal (1-∑ a, f a)
    | some a => ENNReal.ofReal (f a)) ?_
  rw [Fintype.sum_option,←ENNReal.ofReal_sum_of_nonneg (fun a _ => hn a),
    ←ENNReal.ofReal_add (sub_nonneg.mpr hcap) (Finset.sum_nonneg fun a _ => hn a),sub_add_cancel]
  simp

private theorem distribution_event (f : A → ℝ) (hn : ∀ a, 0 ≤ f a) (hcap : (∑ a, f a) ≤ 1)
    (E : Finset A) : (∑ a ∈ E, (distribution f hn hcap (some a)).toReal) = ∑ a ∈ E, f a := by
  simp only [distribution,PMF.ofFintype_apply,ENNReal.toReal_ofReal (hn _)]

/-- Executing exactly the supplied clock is a mark-independent output law. -/
def recoverAt (t : Tree I A) (v : State I) (unit : ‖v‖=1) (i : ℕ) : PMF (Option A) :=
  distribution (fun a => clockEvent {a} t v i) (fun _ => clock_nonneg ..) (by
    rw [←clockEvent_eq_sum (Finset.univ : Finset A)]
    simpa only [unit,one_pow] using clock_le (Finset.univ : Finset A) t v i)

theorem recoverAt_event (t : Tree I A) (v : State I) (unit : ‖v‖=1) (i : ℕ) (E : Finset A) :
    (∑ a ∈ E, (recoverAt t v unit i (some a)).toReal) = clockEvent E t v i := by
  rw [recoverAt,distribution_event,←clockEvent_eq_sum]

theorem recoverAt_done (E : Finset I) (v : State I) (unit : ‖v‖=1) (i : ℕ) :
    recoverAt (A:=A) (.done E) v unit i = pure none := by
  ext o
  cases o <;> simp [recoverAt,distribution,clockEvent,PMF.pure_apply]

theorem recoverAt_none (t : Tree I A) (v : State I) (unit : ‖v‖=1) (i : ℕ) :
    (recoverAt t v unit i none).toReal = 1-clockEvent Finset.univ t v i := by
  have h := clock_le (Finset.univ : Finset A) t v i
  rw [unit,one_pow] at h
  simp only [recoverAt,distribution,PMF.ofFintype_apply,←clockEvent_eq_sum,
    ENNReal.toReal_ofReal (sub_nonneg.mpr h)]

/-- Execute a single uniformly sampled reserved physical-address clock. An
exhausted branch or unused slot emits `none`. No marks enter this program. -/
def recover (t : Tree I A) (v : State I) (unit : ‖v‖=1) (Q : ℕ) (_fit : Fits t Q) : PMF (Option A) :=
  if pos : 0 < Q then
    letI : Nonempty (Fin Q) := ⟨⟨0,pos⟩⟩
    (PMF.uniformOfFintype (Fin Q)).bind fun i => recoverAt t v unit i.val
  else pure none

theorem recover_eq_clock (t : Tree I A) (v : State I) (unit : ‖v‖=1) (Q : ℕ) (fit : Fits t Q)
    (pos : 0 < Q) :
    letI : Nonempty (Fin Q) := ⟨⟨0,pos⟩⟩
    recover t v unit Q fit = (PMF.uniformOfFintype (Fin Q)).bind (fun i => recoverAt t v unit i.val) := by
  simp only [recover,dite_eq_left pos]

theorem recover_event (t : Tree I A) (v : State I) (unit : ‖v‖=1) (Q : ℕ) (fit : Fits t Q)
    (pos : 0 < Q) (E : Finset A) :
    (∑ a ∈ E, (recover t v unit Q fit (some a)).toReal) = addressMass E t v/(Q:ℝ) := by
  letI : Nonempty (Fin Q) := ⟨⟨0,pos⟩⟩
  calc
    _ = ((Q:ℝ)⁻¹) * (∑ i : Fin Q, ∑ a ∈ E, (recoverAt t v unit i.val (some a)).toReal) := by
      have each (a : A) : (recover t v unit Q fit (some a)).toReal =
          ((Q:ℝ)⁻¹) * ∑ i : Fin Q, (recoverAt t v unit i.val (some a)).toReal := by
        have finite (i : Fin Q) (_hi : i ∈ Finset.univ) :
            ((PMF.uniformOfFintype (Fin Q)) i * (recoverAt t v unit i.val) (some a)) ≠ ⊤ :=
          ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (PMF.apply_ne_top _ _)
        rw [recover_eq_clock t v unit Q fit pos,PMF.bind_apply,tsum_fintype,ENNReal.toReal_sum finite]
        simp only [ENNReal.toReal_mul,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,
          ENNReal.toReal_natCast,Fintype.card_fin,←Finset.mul_sum]
      simp only [each,←Finset.mul_sum]
      rw [Finset.sum_comm]
    _ = _ := by simp only [recoverAt_event,clock_sum E t v Q fit,div_eq_inv_mul]

/-- Scoring any union of marked addresses after emission gives exactly the
uniform average of the actual physical-clock scores. -/
theorem clock_recovery (t : Tree I A) (v : State I) (unit : ‖v‖=1) (Q : ℕ) (fit : Fits t Q)
    (pos : 0 < Q) (E : Finset A) :
    (∑ a ∈ E, (recover t v unit Q fit (some a)).toReal) =
      (∑ i : Fin Q, ∑ a ∈ E, (recoverAt t v unit i.val (some a)).toReal)/(Q:ℝ) := by
  simp only [recoverAt_event,recover_event t v unit Q fit pos,clock_sum E t v Q fit]

/-- Count the number of tapes marking one address. The same ordinary tree
and initial state are used for every tape, while their internal controls may
still be arbitrarily adaptive along that one reference execution. -/
theorem family_address_le {T : Type} [Fintype T] [Nonempty T] (marks : T → Finset A) (k den : ℕ)
    (den_pos : 0 < den)
    (count : ∀ a, (Finset.univ.filter fun s : T => a ∈ marks s).card * den ≤ k * Fintype.card T)
    (t : Tree I A) (v : State I) (unit : ‖v‖=1) (Q : ℕ) (fit : Fits t Q) :
    (∑ s, addressMass (marks s) t v)/(Fintype.card T:ℝ) ≤ (Q:ℝ)*k/den := by
  let weight := fun a : A => addressMass {a} t v
  have rearrange : (∑ s, addressMass (marks s) t v) =
      ∑ a : A, ((Finset.univ.filter fun s => a ∈ marks s).card:ℝ)*weight a := calc
    _ = ∑ s, ∑ a : A, if a ∈ marks s then weight a else 0 := by
      apply Finset.sum_congr rfl
      intro s _
      rw [addressMass_eq_sum,←Finset.sum_filter,Finset.filter_mem_eq_inter,Finset.univ_inter]
    _ = ∑ a : A, ∑ s, if a ∈ marks s then weight a else 0 := Finset.sum_comm
    _ = _ := by
      apply Finset.sum_congr rfl
      intro a _
      rw [←Finset.sum_filter,Finset.sum_const,nsmul_eq_mul]
  have ht : (0:ℝ) < Fintype.card T := by exact_mod_cast Fintype.card_pos
  have hd : (0:ℝ) < den := by exact_mod_cast den_pos
  have bound := addressMass_total_le t v Q fit
  rw [addressMass_eq_sum,unit,one_pow,mul_one] at bound
  change (∑ a, weight a) ≤ (Q:ℝ) at bound
  apply (div_le_div_iff₀ ht hd).mpr
  calc
    _ = ∑ a : A, (((Finset.univ.filter fun s => a ∈ marks s).card:ℝ)*den)*weight a := by
      rw [rearrange,Finset.sum_mul]
      exact Finset.sum_congr rfl fun a _ => mul_right_comm ..
    _ ≤ ∑ a : A, (((k:ℝ)*Fintype.card T)*weight a) := by
      apply Finset.sum_le_sum
      intro a _
      exact mul_le_mul_of_nonneg_right (by exact_mod_cast count a) (addressMass_nonneg ..)
    _ ≤ ((k:ℝ)*Fintype.card T)*Q := by
      rw [←Finset.mul_sum]
      exact mul_le_mul_of_nonneg_left bound (by positivity)
    _ = _ := by ring

theorem family_exposure_le {T : Type} [Fintype T] [Nonempty T] (marks : T → Finset A) (k den : ℕ)
    (den_pos : 0 < den)
    (count : ∀ a, (Finset.univ.filter fun s : T => a ∈ marks s).card * den ≤ k * Fintype.card T)
    (t : Tree I A) (v : State I) (unit : ‖v‖=1) (Q : ℕ) (fit : Fits t Q) :
    (∑ s, exposure (marks s) t v)/(Fintype.card T:ℝ) ≤ (Q:ℝ)*k/den :=
  (div_le_div_of_nonneg_right (Finset.sum_le_sum fun s _ => exposure_le_addressMass (marks s) t v)
    (Nat.cast_nonneg _)).trans (family_address_le marks k den den_pos count t v unit Q fit)

theorem family_recover_le {T : Type} [Fintype T] [Nonempty T] (marks : T → Finset A) (k den : ℕ)
    (den_pos : 0 < den)
    (count : ∀ a, (Finset.univ.filter fun s : T => a ∈ marks s).card * den ≤ k * Fintype.card T)
    (t : Tree I A) (v : State I) (unit : ‖v‖=1) (Q : ℕ) (fit : Fits t Q) (pos : 0 < Q) :
    (∑ s, ∑ a ∈ marks s, (recover t v unit Q fit (some a)).toReal)/(Fintype.card T:ℝ) ≤ (k:ℝ)/den := by
  simp only [recover_event t v unit Q fit pos]
  rw [←Finset.sum_div,div_right_comm]
  apply (div_le_div_of_nonneg_right (family_address_le marks k den den_pos count t v unit Q fit)
    (Nat.cast_nonneg _)).trans_eq
  have hq : (Q:ℝ) ≠ 0 := by exact_mod_cast pos.ne'
  have hd : (den:ℝ) ≠ 0 := by exact_mod_cast den_pos.ne'
  field_simp

/-- Connect any compatible all-miss bound without requiring that its marks
be programmed into this ordinary recovery tree. -/
theorem recover_lower_of_hit (E : Finset A) (t : Tree I A) (v : State I) (unit : ‖v‖=1)
    (Q : ℕ) (fit : Fits t Q) (pos : 0 < Q) (h : ℝ) (bound : h ≤ 4*exposure E t v) :
    h/(4*(Q:ℝ)) ≤ ∑ a ∈ E, (recover t v unit Q fit (some a)).toReal := by
  rw [recover_event t v unit Q fit pos, div_mul_eq_div_div]
  apply div_le_div_of_nonneg_right _ (Nat.cast_nonneg _)
  apply (div_le_iff₀ (by norm_num : (0:ℝ)<4)).mpr
  exact bound.trans (by simpa only [mul_comm] using mul_le_mul_of_nonneg_left (exposure_le_addressMass E t v) (by norm_num : (0:ℝ) ≤ 4))

end
end Frodo.Security.QuantumParallel.Shared.AddressClock
