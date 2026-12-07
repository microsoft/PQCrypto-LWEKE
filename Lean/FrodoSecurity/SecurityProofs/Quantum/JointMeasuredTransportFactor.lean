import SecurityProofs.Quantum.JointMeasuredTransport

/-! Local constructors for adaptive transport. Private extraction and the
mark test are on the unframed reference; the two actual maps may be supplied
independently, after conjugating into the common edge coordinates. -/
namespace Frodo.Security.QuantumParallel.Shared.Transport
open QROM QuantumPuncture
open scoped Classical
noncomputable section
set_option maxRecDepth 6500
set_option maxHeartbeats 1400000
set_option linter.unusedSectionVars false

open private QuantumPuncture.loss_at from SecurityProofs.Quantum.Union

variable {I H O : Type} [Fintype I] [Fintype H] [Fintype O]

/-- A finite instrument on a common state space. A completed instrument can
label any additional loss as a rejecting outcome; branch maps, and even the
whole instrument in the contractive case, need not be isometries. -/
structure Instrument (I O : Type) [Fintype I] [Fintype O] where
  branch : State I → O → State I
  sub : ∀ u v o, branch (u-v) o = branch u o - branch v o
  bound : ∀ v, (∑ o, ‖branch v o‖^2) ≤ ‖v‖^2

namespace Instrument

def Total (a : Instrument I O) : Prop := ∀ v, (∑ o, ‖a.branch v o‖^2) = ‖v‖^2

theorem dist_sq (a : Instrument I O) (u v : State I) :
    (∑ o, ‖a.branch u o-a.branch v o‖^2) ≤ ‖u-v‖^2 := by
  simpa only [a.sub] using a.bound (u-v)

theorem dist (a : Instrument I O) (u v : State I) :
    l2 (fun o => ‖a.branch u o-a.branch v o‖) ≤ ‖u-v‖ := by
  unfold l2
  exact (Real.sqrt_le_sqrt (a.dist_sq u v)).trans_eq (Real.sqrt_sq (norm_nonneg _))

def ofControl (c : Shared.Control I) : Instrument I c.Outcome where
  branch := c.branch
  sub := c.sub
  bound v := (c.total v).le

theorem ofControl_total (c : Shared.Control I) : (ofControl c).Total := c.total

def ofUnitary (U : Unitary I) : Instrument I Unit where
  branch v _ := U v
  sub _ _ _ := U.map_sub ..
  bound v := by simp

theorem ofUnitary_total (U : Unitary I) : (ofUnitary U).Total := by intro v; simp [ofUnitary]

/-- `input` maps native coordinates to the source-node coordinates; each
`output o` maps native coordinates to the coordinates of that classical edge.
The child can choose a different frame for each outcome, including issuance. -/
def reframe (a : Instrument I O) (input : Unitary I) (output : O → Unitary I) : Instrument I O where
  branch v o := output o (a.branch (input.symm v) o)
  sub u v o := by rw [map_sub,a.sub,map_sub]
  bound v := by
    simp only [LinearIsometryEquiv.norm_map]
    simpa only [LinearIsometryEquiv.norm_map] using a.bound (input.symm v)

@[simp] theorem reframe_branch (a : Instrument I O) (input : Unitary I) (output : O → Unitary I)
    (v : State I) (o : O) : (a.reframe input output).branch (input v) o = output o (a.branch v o) := by
  simp [reframe]

theorem reframe_total (a : Instrument I O) (total : a.Total) (input : Unitary I) (output : O → Unitary I) :
    (a.reframe input output).Total := by
  intro v
  simpa only [reframe,LinearIsometryEquiv.norm_map] using total (input.symm v)

/-- Compose private extraction and outcome-dependent output; retain the
private record as an orthogonal analysis label, not an adversary response. -/
def comp (a : Instrument I H) (b : H → Instrument I O) : Instrument I (H × O) where
  branch v e := (b e.1).branch (a.branch v e.1) e.2
  sub u v e := by rw [a.sub,(b e.1).sub]
  bound v := by
    rw [Fintype.sum_prod_type]
    exact (Finset.sum_le_sum fun i _ => (b i).bound (a.branch v i)).trans (a.bound v)

theorem comp_total (a : Instrument I H) (b : H → Instrument I O) (ha : a.Total) (hb : ∀ i, (b i).Total) :
    (a.comp b).Total := by
  intro v
  unfold comp
  rw [Fintype.sum_prod_type]
  simp only [fun i => hb i (a.branch v i)]
  exact ha v

end Instrument

/-- The reference monitor sits between a private instrument and the public
output instrument. `marked` can be determined by the private result (e.g.
the address chosen after extraction); only the reference has to expose this
factorization. Neither `finish` nor `extract` must be unitary. -/
structure Reference (I H O : Type) [Fintype I] [Fintype H] [Fintype O] where
  extract : Instrument I H
  marked : H → Finset I
  finish : H → Instrument I O

namespace Reference

def ordinary (r : Reference I H O) : Instrument I (H × O) := r.extract.comp r.finish

def miss (r : Reference I H O) (v : State I) (e : H × O) : State I :=
  (r.finish e.1).branch (keep (r.marked e.1) (r.extract.branch v e.1)) e.2

def mass (r : Reference I H O) (v : State I) : ℝ :=
  ∑ i, acceptMass (r.marked i) (r.extract.branch v i)

theorem mass_nonneg (r : Reference I H O) (v : State I) : 0 ≤ r.mass v :=
  Finset.sum_nonneg fun _ _ => acceptMass_nonneg ..

def Total (r : Reference I H O) : Prop := r.extract.Total ∧ ∀ i, (r.finish i).Total

theorem ordinary_total (r : Reference I H O) (h : r.Total) : r.ordinary.Total :=
  Instrument.comp_total _ _ h.1 h.2

theorem miss_le (r : Reference I H O) (v : State I) :
    r.mass v + (∑ e, ‖r.miss v e‖^2) ≤ ‖v‖^2 := by
  rw [Fintype.sum_prod_type]
  change r.mass v + (∑ i, ∑ o, ‖(r.finish i).branch (keep (r.marked i) (r.extract.branch v i)) o‖^2) ≤ _
  apply (add_le_add (le_refl _) (Finset.sum_le_sum fun i _ => (r.finish i).bound _)).trans
  unfold mass
  rw [←Finset.sum_add_distrib]
  simp only [mass_split]
  exact r.extract.bound v

theorem miss_conserves (r : Reference I H O) (h : r.Total) (v : State I) :
    r.mass v + (∑ e, ‖r.miss v e‖^2) = ‖v‖^2 := by
  rw [Fintype.sum_prod_type]
  change r.mass v + (∑ i, ∑ o, ‖(r.finish i).branch (keep (r.marked i) (r.extract.branch v i)) o‖^2) = _
  have eq (i : H) := h.2 i (keep (r.marked i) (r.extract.branch v i))
  simp only [eq,mass,←Finset.sum_add_distrib,mass_split]
  exact h.1 v

/-- Inserting the miss projection before a contractive post-instrument only
improves the local ordinary-versus-miss telescope inequality. -/
theorem telescope (r : Reference I H O) (u v : State I) :
    (∑ e, ‖r.ordinary.branch u e-r.miss v e‖^2) + r.mass v ≤
      ‖u-v‖^2 + 2*(Real.sqrt (r.mass u)*Real.sqrt (r.mass v)) := by
  let a (i : H) := acceptMass (r.marked i) (r.extract.branch u i)
  let b (i : H) := acceptMass (r.marked i) (r.extract.branch v i)
  have an (i : H) : 0 ≤ a i := acceptMass_nonneg ..
  have bn (i : H) : 0 ≤ b i := acceptMass_nonneg ..
  have inner (i : H) : (∑ o, ‖(r.finish i).branch (r.extract.branch u i) o -
      (r.finish i).branch (keep (r.marked i) (r.extract.branch v i)) o‖^2) + b i ≤
      ‖r.extract.branch u i-r.extract.branch v i‖^2 + 2*(Real.sqrt (a i)*Real.sqrt (b i)) := by
    apply (add_le_add ((r.finish i).dist_sq _ _) (le_refl (b i))).trans
    exact QuantumPuncture.loss_at _ _ _
  have agg := Finset.sum_le_sum (s:=Finset.univ) (fun i _ => inner i)
  simp only [Finset.sum_add_distrib,←Finset.mul_sum] at agg
  have cs := Real.sum_sqrt_mul_sqrt_le (s:=Finset.univ) (f:=a) (g:=b) an bn
  have pre := r.extract.dist_sq u v
  rw [Fintype.sum_prod_type]
  change (∑ i, ∑ o, ‖(r.finish i).branch (r.extract.branch u i) o -
    (r.finish i).branch (keep (r.marked i) (r.extract.branch v i)) o‖^2) + (∑ i,b i) ≤
      ‖u-v‖^2 + 2*(Real.sqrt (∑ i,a i)*Real.sqrt (∑ i,b i))
  linarith only [agg,cs,pre]

/-- Sufficient local hypothesis for arbitrary, possibly differing, actual
instruments: on the same input their squared discrepancy from the common
miss output is at most the reference Born mass removed at this node. -/
def Compatible (r : Reference I H O) (w : Bool → Instrument I (H × O)) : Prop :=
  ∀ b v, (∑ e, ‖(w b).branch v e-r.miss v e‖^2) ≤ r.mass v

theorem gap (r : Reference I H O) (w : Bool → Instrument I (H × O)) (ok : r.Compatible w)
    (b : Bool) (u v : State I) :
    l2 (fun e => ‖(w b).branch u e-r.miss v e‖) ≤ ‖u-v‖ + Real.sqrt (r.mass v) := by
  let f (e : H × O) := ‖(w b).branch u e-(w b).branch v e‖
  let g (e : H × O) := ‖(w b).branch v e-r.miss v e‖
  have tri (e : H × O) : ‖(w b).branch u e-r.miss v e‖ ≤ f e+g e :=
    norm_sub_le_norm_sub_add_norm_sub _ _ _
  apply (l2_mono (fun _ => norm_nonneg _) tri).trans
  apply (l2_add f g (fun _ => norm_nonneg _) (fun _ => norm_nonneg _)).trans
  exact add_le_add ((w b).dist u v) (Real.sqrt_le_sqrt (ok b v))

/-- One way to discharge compatibility: the worlds share the opening
extraction but can use any contractive post-instrument agreeing on the kept
state. This premise is only local, and is not needed by `toLocal` itself. -/
theorem compatible_of_agree (r : Reference I H O) (w : Bool → H → Instrument I O)
    (same : ∀ b i v o, (w b i).branch (keep (r.marked i) v) o =
      (r.finish i).branch (keep (r.marked i) v) o) :
    r.Compatible (fun b => r.extract.comp (w b)) := by
  intro b v
  rw [Fintype.sum_prod_type]
  change (∑ i, ∑ o, ‖(w b i).branch (r.extract.branch v i) o -
    (r.finish i).branch (keep (r.marked i) (r.extract.branch v i)) o‖^2) ≤ _
  simp only [←same b]
  apply (Finset.sum_le_sum fun i _ => (w b i).dist_sq _ _).trans
  simp only [removed_sq,mass]
  exact le_rfl

/-- Different opening instruments are also allowed. Exhibit a kept output
of each world's opening whose post-instrument agrees with the reference miss;
only the squared discarded norm needs to be paid by the reference mark. The
kept vectors may already include outcome-dependent conjugations. -/
theorem compatible_of_cut (r : Reference I H O) (pre : Bool → Instrument I H)
    (post : Bool → H → Instrument I O) (kept : Bool → State I → H → State I)
    (same : ∀ b v i o, (post b i).branch (kept b v i) o = r.miss v (i,o))
    (cost : ∀ b v, (∑ i, ‖(pre b).branch v i-kept b v i‖^2) ≤ r.mass v) :
    r.Compatible (fun b => (pre b).comp (post b)) := by
  intro b v
  rw [Fintype.sum_prod_type]
  change (∑ i, ∑ o, ‖(post b i).branch ((pre b).branch v i) o-r.miss v (i,o)‖^2) ≤ _
  simp only [←same b]
  exact (Finset.sum_le_sum fun i _ => (post b i).dist_sq _ _).trans (cost b v)

/-- Build the local proof record; only the ordinary reference is explicitly
factored by `extract`, a projection, and `finish`. -/
def toLocal (r : Reference I H O) (kind : Kind) (w : Bool → Instrument I (H × O))
    (worldTotal : ∀ b, (w b).Total) (ok : r.Compatible w)
    (zeroControl : kind = .control → ∀ v, r.mass v = 0) : Local I where
  Out := H × O
  fintype := inferInstance
  kind := kind
  world b := (w b).branch
  ordinary := r.ordinary.branch
  miss := r.miss
  mass := r.mass
  mass_nonneg := r.mass_nonneg
  control_zero := zeroControl
  world_norm := worldTotal
  miss_le := r.miss_le
  gap := r.gap w ok
  telescope := r.telescope

theorem toLocal_conserves (r : Reference I H O) (kind : Kind) (w : Bool → Instrument I (H × O))
    (wTotal : ∀ b, (w b).Total) (ok : r.Compatible w) (zero : kind = .control → ∀ v, r.mass v = 0)
    (k : H × O → Tree I) (total : r.Total) (next : ∀ e, Conserves (k e)) :
    Conserves (.node (r.toLocal kind w wTotal ok zero) k) :=
  ⟨r.miss_conserves total,next⟩

def toDecap (r : Reference I H O) (w : Bool → Instrument I (H × O))
    (worldTotal : ∀ b, (w b).Total) (ok : r.Compatible w) : Local I :=
  r.toLocal .decapQuery w worldTotal ok (by intro e; cases e)

/-- Model a measured decapsulation with only the public key/output supplied
to the adaptive control. The private extraction record is still orthogonal
in all three computations, which is necessary for the branch-norm bound. -/
def decapNode (r : Reference I H O) (w : Bool → Instrument I (H × O))
    (worldTotal : ∀ b, (w b).Total) (ok : r.Compatible w) (k : O → Tree I) : Tree I :=
  .node (r.toDecap w worldTotal ok) (fun e => k e.2)

theorem decapNode_score (r : Reference I H O) (w : Bool → Instrument I (H × O))
    (worldTotal : ∀ b, (w b).Total) (ok : r.Compatible w) (k : O → Tree I) (b : Bool) (v : State I) :
    score b (r.decapNode w worldTotal ok k) v =
      ∑ i, ∑ o, score b (k o) ((w b).branch v (i,o)) := by
  rw [decapNode,score]
  exact Fintype.sum_prod_type _

theorem decapNode_fits (r : Reference I H O) (w : Bool → Instrument I (H × O))
    (worldTotal : ∀ b, (w b).Total) (ok : r.Compatible w) (k : O → Tree I)
    (D d : ℕ) (pos : 0 < d) (next : ∀ o, Fits (k o) D (d-1)) :
    Fits (r.decapNode w worldTotal ok k) D d :=
  ⟨Nat.zero_le _,pos,fun e => next e.2⟩

theorem decapNode_conserves (r : Reference I H O) (w : Bool → Instrument I (H × O))
    (worldTotal : ∀ b, (w b).Total) (ok : r.Compatible w) (k : O → Tree I)
    (total : r.Total) (next : ∀ o, Conserves (k o)) : Conserves (r.decapNode w worldTotal ok k) :=
  ⟨r.miss_conserves total,fun e => next e.2⟩

end Reference

/-- An exact, uncharged common control in aligned coordinates. Raw world
controls can have different frames, as long as their conjugates agree here. -/
def common (a : Instrument I O) (total : a.Total) : Local I where
  Out := O
  fintype := inferInstance
  kind := .control
  world _ := a.branch
  ordinary := a.branch
  miss := a.branch
  mass _ := 0
  mass_nonneg _ := le_rfl
  control_zero _ _ := rfl
  world_norm _ := total
  miss_le v := by simpa only [zero_add] using a.bound v
  gap _ u v := by simpa only [Real.sqrt_zero,add_zero] using a.dist u v
  telescope u v := by simpa only [Real.sqrt_zero,mul_zero,add_zero] using a.dist_sq u v

theorem common_conserves (a : Instrument I O) (total : a.Total) (k : O → Tree I) (next : ∀ o, Conserves (k o)) :
    Conserves (.node (common a total) k) := by
  refine ⟨fun v => ?_,next⟩
  change 0 + (∑ o, ‖a.branch v o‖^2) = _
  rw [zero_add,total]

end
end Frodo.Security.QuantumParallel.Shared.Transport
