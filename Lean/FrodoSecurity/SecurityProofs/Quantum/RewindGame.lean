import SecurityProofs.Quantum.RewindIND
import SecurityProofs.Quantum.RewindFrame
import SecurityProofs.Quantum.RewindUnitary

/-! A concrete serial query circuit after switching to the issuance frame.
G uses a compressed database. H reads a classical table at (pk,m,C,s).
The inter-query computation sees the public tape and can retain private
measurement records. A history selector specifies the slots already issued
on each workspace component. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Serial
open Rewind.Frame Public QuantumChallengeCell QuantumDecapInstrument.Sequence
open Frodo SHAKEMatrix Figure5MixtureSecurity RewindAmplify
open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure
  from SecurityProofs.Quantum.Figure5.QuantumRecovery
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 250000
set_option maxRecDepth 3500
set_option pp.maxSteps 300
set_option synthInstance.maxSize 2000

abbrev Basis (Z PK M S R : Type) := Z × DB (Address PK M S) R
abbrev Table (PK M C S K : Type) := Patch.Address PK M C S → K
abbrev Coins (J PK M C S K : Type) := Table PK M C S K × (J → K)

inductive Call (Z J PK M S R C K : Type)
  | g (issued : Z → List J) (p : Port (Address PK M S) R Z)
      (retain : ∀ y z, issued (p.write y z) = issued z)
  | h (issued : Z → List J) (p : Port (Patch.Address PK M C S) K Z)
      (retain : ∀ y z, issued (p.write y z) = issued z)

variable {Z J PK M S R C K : Type} [Fintype Z] [Fintype J] [Fintype PK]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype R] [Nonempty R]
  [Fintype C] [Fintype K] [Nonempty K] [LinearOrder (Address PK M S)]

attribute [local instance 2000] Classical.typeDecidableEq

def Call.address : Call Z J PK M S R C K → Z → Address PK M S
  | .g _ p _ => p.address
  | .h _ p _ => Patch.triple ∘ p.address

def Call.issued : Call Z J PK M S R C K → Z → List J
  | .g js _ _ | .h js _ _ => js

def Call.gate (f : Table PK M C S K) :
    Call Z J PK M S R C K → Unitary (Basis Z PK M S R)
  | .g _ p _ => gRead p
  | .h _ p _ => hashRead p f

def triples (pk : J → PK) (s : J → S) (m : J → M) (j : J) :=
  (pk j,m j,s j)

def Call.marks (o : Call Z J PK M S R C K) (x : J → Address PK M S) :
    Finset (Basis Z PK M S R) :=
  Frame.marks (Address PK M S) R fun z => ∃ j, o.address z = x j

def Call.candidates (o : Call Z J PK M S R C K) (pk : J → PK) (s : J → S)
    (i : Basis Z PK M S R) : Finset (J × M) :=
  let a := o.address i.1
  (fiber pk s (a.1,a.2.2)).image fun j => (j,a.2.1)

structure Op (Z J PK M S R C K : Type) [Fintype Z] [Fintype PK] [Fintype M] [Fintype S]
    [Fintype R] where
  before : Unitary (Basis Z PK M S R)
  call : Call Z J PK M S R C K
  after : Unitary (Basis Z PK M S R)

def probe (pk : J → PK) (s : J → S) (f : Table PK M C S K)
    (op : Op Z J PK M S R C K) :
    Probe (Basis Z PK M S R) J M where
  prepare := op.before
  reference := (op.call.gate f).trans op.after
  candidates := op.call.candidates pk s
  cost := occupancy pk s
  bound _ := Finset.card_image_le.trans (fiber_le_occupancy ..)

theorem mem_frame_marks {X : Type} [Fintype X] (test : Z → Prop) (i : Z × DB X R) :
    i ∈ Frame.marks X R test ↔ test i.1 := by
  simp [Frame.marks]

theorem marks_eq (pk : J → PK) (s : J → S) (m : J → M) (f : Table PK M C S K)
    (op : Op Z J PK M S R C K) :
    ((probe pk s f op).layer m).marked = op.call.marks (triples pk s m) := by
  ext i
  simp only [Probe.layer,probe,Call.marks,mem_frame_marks,Call.candidates,Finset.mem_filter,Finset.mem_univ,
    true_and,Finset.mem_image,mem_fiber,triples]
  let a := op.call.address i.1
  constructor
  · rintro ⟨_,⟨j,hj,rfl⟩,hm⟩
    change (pk j,s j) = (a.1,a.2.2) at hj
    change m j = a.2.1 at hm
    exact ⟨j,by change a = _; rw [hm,(Prod.mk.inj hj).1,(Prod.mk.inj hj).2]⟩
  · rintro ⟨j,hj⟩
    change a = (pk j,m j,s j) at hj
    exact ⟨(j,a.2.1),⟨j,by change (pk j,s j) = (a.1,a.2.2); rw [hj],rfl⟩,
      by change m j = a.2.1; rw [hj]⟩

/-- The operator in coordinates where all earlier challenge swaps
are undone. The private selector is preserved by each response. -/
def Call.inFrame (o : Call Z J PK M S R C K) (x : J → Address PK M S)
    (r : J → R) (f : Table PK M C S K) : Unitary (Basis Z PK M S R) :=
  let U := undo x r o.issued
  U.symm.trans ((o.gate f).trans U)

def change (x : J → Address PK M S) (c : J → C)
    (w : Coins J PK M C S K) (b : Bool) :=
  if b then Patch.patch (Patch.addresses x c) w.1 w.2 else w.1

theorem Call.agree (o : Call Z J PK M S R C K) (x : J → Address PK M S)
    (r : J → R) (c : J → C) (w : Coins J PK M C S K) (b : Bool)
    (v : State (Basis Z PK M S R)) :
    o.gate w.1 (keep (o.marks x) v) = o.inFrame x r (change x c w b) (keep (o.marks x) v) := by
  cases o with
  | g js p retain =>
    simp only [Call.inFrame,Call.gate,Call.issued,gRead_apply,Call.marks,Call.address]
    exact undo_G_conj x r js p retain v
  | h js p retain =>
    simp only [Call.inFrame,Call.gate,Call.issued,Call.marks,Call.address, Function.comp_apply,change]
    exact undo_H_conj x r js p retain c w.2 w.1 b v

abbrev Input (J PK M R S C K : Type) := Draw J PK M R S (Coins J PK M C S K)
def layer (enc : Encrypt PK M R C) (t : Input J PK M R S C K) (b : Bool)
    (op : Op Z J PK M S R C K) : Layer (Basis Z PK M S R) :=
  let x := triples t.pk t.salt t.msg
  let c := ciphertexts enc t.pk t.msg t.coins
  { prepare := op.before
    reference := (op.call.gate t.aux.1).trans op.after
    changed := (op.call.inFrame x t.coins (change x c t.aux b)).trans op.after
    marked := op.call.marks x
    same := fun v => congrArg op.after (op.call.agree x t.coins c t.aux b v) }

theorem layer_eq (enc : Encrypt PK M R C) (t : Input J PK M R S C K) (b : Bool)
    (op : Op Z J PK M S R C K) :
    referenceOnly (layer enc t b op) =
      (probe t.pk t.salt t.aux.1 op).layer t.msg := by
  have eq := marks_eq t.pk t.salt t.msg t.aux.1 op
  simp only [Probe.layer,probe] at eq
  simp only [referenceOnly,layer,Probe.layer,probe]
  congr 1
  exact eq.symm

/-- The inter-query gates contain the reversible controller, with
its history registers and any private measurements. -/
structure Script (Z J PK M S R C K : Type) [Fintype Z] [Fintype PK] [Fintype M]
    [Fintype S] [Fintype R] where
  prepare : Unitary (Basis Z PK M S R)
  start : Basis Z PK M S R
  accept : Finset (Basis Z PK M S R)
  ops : List (Op Z J PK M S R C K)

/-- The script can use the visible challenge tape. The random H table
is supplied to the hash queries alone. -/
abbrev Controller (Z J PK M S R C K : Type) [Fintype Z] [Fintype PK] [Fintype M]
    [Fintype S] [Fintype R] :=
  (J → PK) → (J → S) → (J → K) → (J → C) → Script Z J PK M S R C K

def simulation (A : Controller Z J PK M S R C K) :
    Simulation (Basis Z PK M S R) J PK M S C (Coins J PK M C S K) :=
  fun pk s w ct =>
    let B := A pk s w.2 ct
    ⟨B.prepare,B.start,B.accept,B.ops.map (probe pk s w.1)⟩

def programs (enc : Encrypt PK M R C) (A : Controller Z J PK M S R C K) :
    Programs enc (simulation A) where
  run t b := (A t.pk t.salt t.aux.2 (ciphertexts enc t.pk t.msg t.coins)).ops.map (layer enc t b)
  agree t b _ := by
    simp only [view,simulation,List.map_map, Function.comp_def,layer_eq]

theorem budget_eq (A : Controller Z J PK M S R C K) (pk : J → PK) (s : J → S)
    (w : Coins J PK M C S K) (ct : J → C) :
    budget (simulation A pk s w ct).probes = (A pk s w.2 ct).ops.length * occupancy pk s := by
  change budget ((A pk s w.2 ct).ops.map (probe pk s w.1)) = _
  induction (A pk s w.2 ct).ops with
  | nil => simp [budget]
  | cons op ops ih =>
    unfold budget at *
    simp only [List.map_cons,List.sum_cons,List.length_cons,ih,probe,Nat.add_mul,one_mul]
    exact Nat.add_comm _ _

/-- Execute the serial oracle circuit in the frame of issued swaps.
The same H table is used throughout the run. -/
def execute (x : J → Address PK M S) (r : J → R) (f : Table PK M C S K)
    (ops : List (Op Z J PK M S R C K)) (v : State (Basis Z PK M S R)) :=
  ops.foldl (fun ψ o => o.after (o.call.inFrame x r f (o.before ψ))) v

def response (A : Controller Z J PK M S R C K) (pk : J → PK) (s : J → S)
    (m : J → M) (r : J → R) (ct : J → C) (f : Table PK M C S K) (k : J → K) : ℝ :=
  let B := A pk s k ct
  QROM.acceptMass B.accept (execute (triples pk s m) r f B.ops (prepared B.prepare B.start))

private theorem response_prob (A : Controller Z J PK M S R C K) (pk : J → PK) (s : J → S)
    (m : J → M) (r : J → R) (ct : J → C) (f : Table PK M C S K) (k : J → K) :
    0 ≤ response A pk s m r ct f k ∧ response A pk s m r ct f k ≤ 1 := by
  have h (ops : List (Op Z J PK M S R C K)) (v : State (Basis Z PK M S R)) :
      ‖execute (triples pk s m) r f ops v‖ = ‖v‖ := by
    induction ops generalizing v with
    | nil => rfl
    | cons o ops ih =>
      unfold execute at *
      rw [List.foldl_cons,ih]
      simp
  exact ⟨QROM.acceptMass_nonneg .., QROM.acceptMass_le_one _ _ (by rw [h]; simp [prepared])⟩

/-- Actual H-derived key in the real experiment. G is already in
the issuance frame, with challenge coins sampled independently. -/
def outcome (enc : Encrypt PK M R C) (A : Controller Z J PK M S R C K)
    (t : Input J PK M R S C K) (b : Bool) : ℝ :=
  let c := ciphertexts enc t.pk t.msg t.coins
  let addr := Patch.addresses (triples t.pk t.salt t.msg) c
  response A t.pk t.salt t.msg t.coins c t.aux.1 (if b then t.aux.1 ∘ addr else t.aux.2)

theorem outcome_prob (enc : Encrypt PK M R C) (A : Controller Z J PK M S R C K)
    (t : Input J PK M R S C K) (b : Bool) :
    0 ≤ outcome enc A t b ∧ outcome enc A t b ≤ 1 := response_prob ..

theorem execute_eq (enc : Encrypt PK M R C) (A : Controller Z J PK M S R C K)
    (t : Input J PK M R S C K) (b : Bool) :
    ((programs enc A).trial t).output b =
      response A t.pk t.salt t.msg t.coins (ciphertexts enc t.pk t.msg t.coins)
        (change (triples t.pk t.salt t.msg) (ciphertexts enc t.pk t.msg t.coins) t.aux b)
        t.aux.2 := by
  have eq (ops : List (Op Z J PK M S R C K)) (v : State (Basis Z PK M S R)) :
      run true (ops.map (layer enc t b)) v = execute (triples t.pk t.salt t.msg) t.coins
        (change (triples t.pk t.salt t.msg) (ciphertexts enc t.pk t.msg t.coins) t.aux b) ops v := by
    induction ops generalizing v with
    | nil => rfl
    | cons o ops ih =>
      rw [List.map_cons,run,ih]
      rfl
  cases b <;> simp only [Trial.output,Programs.trial,programs, Bool.false_eq_true, ↓reduceIte,eq]
  all_goals rfl

structure Fallback (T : Type) where
  value : Bool → T → ℝ
  prob : ∀ b t, 0 ≤ value b t ∧ value b t ≤ 1

variable (F : Fallback (Input J PK M R S C K))

def mixed (enc : Encrypt PK M R C) (A : Controller Z J PK M S R C K)
    (b : Bool) (t : Input J PK M R S C K) : ℝ :=
  if eligible t.pk t.salt t.msg then outcome enc A t b else F.value b t

def experiment (keys : PMF (J → PK)) (enc : Encrypt PK M R C)
    (A : Controller Z J PK M S R C K) (b : Bool) : ℝ :=
  avg (weight keys (flat (Coins J PK M C S K))) (mixed F enc A b)

/-- The two circuits can use any common rule for dealing with duplicate tapes. -/
def coupled (enc : Encrypt PK M R C) (A : Controller Z J PK M S R C K)
    (b : Bool) (t : Input J PK M R S C K) : ℝ :=
  if eligible t.pk t.salt t.msg then ((programs enc A).trial t).output b
  else F.value b t

private theorem paired {X : Type} [Fintype X] (x : J → X) (hx : Function.Injective x)
    (F : (X → K) → (J → K) → ℝ) :
    mean (flat ((X → K) × (J → K))) (fun w => F w.1 (w.1 ∘ x)) =
    mean (flat ((X → K) × (J → K))) (fun w => F (Patch.patch x w.1 w.2) w.2) := by
  rw [uniform_mean, uniform_mean, Fintype.card_prod, Nat.cast_mul, Fintype.sum_prod_type,
    Fintype.sum_prod_type]
  simp only [Finset.sum_const,Finset.card_univ,nsmul_eq_mul,← Finset.mul_sum]
  have nz : (Fintype.card (J → K):ℝ) ≠ 0 := by exact_mod_cast Fintype.card_ne_zero
  rw [mul_comm (Fintype.card (X → K):ℝ), mul_div_mul_left _ _ nz]
  rw [mul_comm (Fintype.card (J → K):ℝ)]
  exact Patch.presample x hx F

theorem presample (keys : PMF (J → PK)) (enc : Encrypt PK M R C)
    (A : Controller Z J PK M S R C K) (b : Bool) :
    experiment F keys enc A b =
    avg (weight keys (flat (Coins J PK M C S K))) (coupled F enc A b) := by
  let ν := flat (Coins J PK M C S K)
  change mean (law keys ν) (mixed F enc A b) = mean (law keys ν) (coupled F enc A b)
  have eq (pk : J → PK) (m : J → M) (r : J → R) (s : J → S) :
      mean ν (fun w => mixed F enc A b ⟨pk,m,r,s,w⟩) =
        mean ν (fun w => coupled F enc A b ⟨pk,m,r,s,w⟩) := by
    by_cases good : eligible pk s m
    · simp only [mixed,coupled,good,ite_true,execute_eq]
      cases b
      · simp only [outcome,change,Bool.false_eq_true,↓reduceIte]
      · simp only [outcome,change,↓reduceIte]
        have inj : Function.Injective (triples pk s m) := by
          simp only [eligible,decide_eq_true_eq] at good
          exact good
        let c := ciphertexts enc pk m r
        exact paired _ (Patch.addresses_injective _ c inj) (response A pk s m r c)
    · simp only [mixed,coupled,ite_eq_right good]
  simp only [law,Figure5QuantumCPA.mean_bind,Figure5QuantumCPA.mean_pure,eq]

private theorem coupled_prob (enc : Encrypt PK M R C) (A : Controller Z J PK M S R C K)
    (b : Bool) (t : Input J PK M R S C K) :
    0 ≤ coupled F enc A b t ∧ coupled F enc A b t ≤ 1 := by
  simp only [coupled,execute_eq]
  split
  · exact response_prob ..
  · exact F.prob b t

theorem compare (keys : PMF (J → PK)) (enc : Encrypt PK M R C)
    (A : Controller Z J PK M S R C K) :
    |experiment F keys enc A true - experiment F keys enc A false| / 2 ≤
      ((Fintype.card J).choose 2:ℝ) / (Fintype.card M * (Fintype.card S:ℝ)) / 2 +
      avg (weight keys (flat (Coins J PK M C S K))) (fun t => ((programs enc A).trial t).gap) := by
  rw [presample,presample]
  let ν := flat (Coins J PK M C S K)
  have h := compare_outputs (A := (programs enc A).trial) (w := weight keys ν)
    (fun _ => ENNReal.toReal_nonneg) (coupled F enc A) (coupled_prob F enc A)
    (fun _ _ ok => ite_eq_left ok)
  linarith only [h,rare keys ν (programs enc A)]

/-- Rewind bounds for a concrete serial experiment with independent
challenge coins and actual H-derived keys. No endpoint premise.
Online.Adversary.reads handles the original honest challenge read. -/
theorem transformed (keys : PMF (J → PK)) (enc : Encrypt PK M R C)
    (A : Controller Z J PK M S R C K) (q L : ℕ) (hL : 0 < L) (size : 2*q ≤ L^2)
    (count : ∀ pk s k ct, (A pk s k ct).ops.length ≤ q) :
    let ν := flat (Coins J PK M C S K)
    |experiment F keys enc A true - experiment F keys enc A false| / 2 ≤
      ((Fintype.card J).choose 2:ℝ) / (Fintype.card M * (Fintype.card S:ℝ)) / 2 +
      min (2*q*advantage keys enc (adversary (simulation A) ν .once) +
            8*q*(q*tau J S) / Fintype.card M)
          (4*advantage keys enc (adversary (simulation A) ν (.amplified L hL)) +
            16*((4*(L:ℝ)^2-1)/3)*(q*tau J S) / Fintype.card M) := by
  intro ν
  let G := programs enc A
  have cap := cost keys ν G q (by
    intro pk s w ct
    rw [budget_eq]
    exact Nat.mul_le_mul_right _ (count ..))
  rw [← bias_eq_advantage keys ν G .once, ← bias_eq_advantage keys ν G (.amplified L hL)]
  apply (compare F keys enc A).trans
  apply add_le_add le_rfl
  refine gap_rates (fun _ => ENNReal.toReal_nonneg) q L ?_ hL size _ cap
  intro t
  simp only [Programs.trial,view,simulation,List.length_map]
  exact count ..

end
end Frodo.Security.QuantumPuncture.Rewind.Serial
