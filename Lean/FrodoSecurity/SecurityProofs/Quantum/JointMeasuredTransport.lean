import SecurityProofs.Quantum.JointMeasuredMonitor

/-! Adaptive transport through a common all-miss reference. All maps at a
node take inputs in that node's coordinates and return outputs in the
coordinates of their respective edges. In particular, nodes do not require a
single global conjugation or equality of the two unmonitored instruments. -/
namespace Frodo.Security.QuantumParallel.Shared.Transport
open QROM QuantumPuncture
open scoped Classical
noncomputable section
set_option maxRecDepth 6500
set_option maxHeartbeats 1400000
set_option linter.unusedSectionVars false

open private QuantumParallel.Controlled.sum_sqrt_add_sq QuantumParallel.Controlled.sqrt_pair
  from SecurityProofs.Quantum.JointMeasuredMonitor
open private QuantumPuncture.loss_at from SecurityProofs.Quantum.Union

variable {I O : Type} [Fintype I] [Fintype O]

def l2 (a : O → ℝ) : ℝ := Real.sqrt (∑ o, a o ^ 2)

theorem l2_nonneg (a : O → ℝ) : 0 ≤ l2 a := Real.sqrt_nonneg _

theorem l2_sq (a : O → ℝ) : (l2 a)^2 = ∑ o, a o^2 :=
  Real.sq_sqrt (Finset.sum_nonneg fun _ _ => sq_nonneg _)

theorem l2_mono {a b : O → ℝ} (ha : ∀ o, 0 ≤ a o) (h : ∀ o, a o ≤ b o) : l2 a ≤ l2 b :=
  Real.sqrt_le_sqrt (Finset.sum_le_sum fun o _ => (sq_le_sq₀ (ha o) ((ha o).trans (h o))).mpr (h o))

theorem l2_add (a b : O → ℝ) (ha : ∀ o, 0 ≤ a o) (hb : ∀ o, 0 ≤ b o) :
    l2 (fun o => a o+b o) ≤ l2 a + l2 b := by
  apply le_of_sq_le_sq _ (add_nonneg (l2_nonneg _) (l2_nonneg _))
  rw [l2_sq]
  simpa only [l2,Real.sqrt_sq (ha _),Real.sqrt_sq (hb _)] using
    QuantumParallel.Controlled.sum_sqrt_add_sq (fun o => a o^2) (fun o => b o^2)
      (fun _ => sq_nonneg _) (fun _ => sq_nonneg _)

theorem l2_sqrt_mul (c : ℝ) (hc : 0 ≤ c) (a : O → ℝ) (ha : ∀ o, 0 ≤ a o) :
    l2 (fun o => Real.sqrt (c*a o)) = Real.sqrt (c*∑ o, a o) := by
  unfold l2
  simp_rw [Real.sq_sqrt (mul_nonneg hc (ha _)), ← Finset.mul_sum]

inductive Kind where | control | publicQuery | decapQuery
  deriving DecidableEq

def publicCost (k : Kind) : ℕ := if k = .publicQuery then 1 else 0
def decapCost (k : Kind) : ℕ := if k = .decapQuery then 1 else 0

/-- The public outcome index may include an internal record for the analysis;
continuations must not treat a private outcome as a public reply. `world b`
is already conjugated into the coordinates of this node and its outgoing
edges. `gap` and `telescope` are local, not premises about execution scores.
Contractive reference maps are allowed. Exact miss conservation is certified
separately when there is no unlabelled reference loss. -/
structure Local (I : Type) [Fintype I] where
  Out : Type
  fintype : Fintype Out
  kind : Kind
  world : Bool → State I → Out → State I
  ordinary : State I → Out → State I
  miss : State I → Out → State I
  mass : State I → ℝ
  mass_nonneg : ∀ v, 0 ≤ mass v
  control_zero : kind = .control → ∀ v, mass v = 0
  world_norm : ∀ b v, letI := fintype; (∑ o, ‖world b v o‖^2) = ‖v‖^2
  miss_le : ∀ v, letI := fintype; mass v + (∑ o, ‖miss v o‖^2) ≤ ‖v‖^2
  gap : ∀ b u v, letI := fintype;
    l2 (fun o => ‖world b u o - miss v o‖) ≤ ‖u-v‖ + Real.sqrt (mass v)
  telescope : ∀ u v, letI := fintype;
    (∑ o, ‖ordinary u o - miss v o‖^2) + mass v ≤
      ‖u-v‖^2 + 2 * (Real.sqrt (mass u) * Real.sqrt (mass v))

instance (a : Local I) : Fintype a.Out := a.fintype

inductive Tree (I : Type) [Fintype I] where
  | done (E : Finset I)
  | node (a : Local I) (k : a.Out → Tree I)

def Fits : Tree I → ℕ → ℕ → Prop
  | .done _, _, _ => True
  | .node a k, D, d => publicCost a.kind ≤ D ∧ decapCost a.kind ≤ d ∧
      ∀ o, Fits (k o) (D-publicCost a.kind) (d-decapCost a.kind)

/-- A local assertion, checked even on zero-mass classical branches. -/
def Conserves : Tree I → Prop
  | .done _ => True
  | .node a k => (∀ v, a.mass v + (∑ o, ‖a.miss v o‖^2) = ‖v‖^2) ∧ ∀ o, Conserves (k o)

inductive Mode where | world (b : Bool) | ordinary | miss

def advance (m : Mode) (a : Local I) : State I → a.Out → State I :=
  match m with | .world b => a.world b | .ordinary => a.ordinary | .miss => a.miss

def hit : Tree I → State I → ℝ
  | .done _, _ => 0
  | .node a k, v => a.mass v + ∑ o, hit (k o) (a.miss v o)

def hitOf (c : Kind) : Tree I → State I → ℝ
  | .done _, _ => 0
  | .node a k, v => (if a.kind = c then a.mass v else 0) + ∑ o, hitOf c (k o) (a.miss v o)

def exposure : Tree I → State I → ℝ
  | .done _, _ => 0
  | .node a k, v => a.mass v + ∑ o, exposure (k o) (a.ordinary v o)

theorem hit_nonneg (t : Tree I) (v : State I) : 0 ≤ hit t v := by
  induction t generalizing v with
  | done => exact le_rfl
  | node a k ih => exact add_nonneg (a.mass_nonneg _) (Finset.sum_nonneg fun o _ => ih o _)

theorem hitOf_nonneg (c : Kind) (t : Tree I) (v : State I) : 0 ≤ hitOf c t v := by
  induction t generalizing v with
  | done => exact le_rfl
  | node a k ih => exact add_nonneg (ite_nonneg (a.mass_nonneg _) le_rfl) (Finset.sum_nonneg fun o _ => ih o _)

theorem exposure_nonneg (t : Tree I) (v : State I) : 0 ≤ exposure t v := by
  induction t generalizing v with
  | done => exact le_rfl
  | node a k ih => exact add_nonneg (a.mass_nonneg _) (Finset.sum_nonneg fun o _ => ih o _)

private theorem local_split (a : Local I) (v : State I) :
    (if a.kind = .publicQuery then a.mass v else 0) + (if a.kind = .decapQuery then a.mass v else 0) = a.mass v := by
  cases e : a.kind with
  | control => simp [a.control_zero e]
  | publicQuery | decapQuery => simp

theorem hit_split (t : Tree I) (v : State I) :
    hit t v = hitOf .publicQuery t v + hitOf .decapQuery t v := by
  induction t generalizing v with
  | done => simp [hit,hitOf]
  | node a k ih =>
    simp only [hit,hitOf,ih,Finset.sum_add_distrib]
    have hl := local_split a v
    linarith only [hl]

/-- Classical branches (including optional analysis-only records) are retained
orthogonally, rather than renormalized or identified across outcomes. -/
def Leaves : Tree I → Type
  | .done _ => I
  | .node a k => Σ o : a.Out, Leaves (k o)

instance leavesFinite (t : Tree I) : Fintype (Leaves t) := by
  induction t with
  | done => exact inferInstanceAs (Fintype I)
  | node a k ih => exact @Sigma.instFintype a.Out _ ih inferInstance

private def amp (m : Mode) : (t : Tree I) → State I → Leaves t → ℂ
  | .done _, v, i => v i
  | .node a k, v, i => amp m (k i.1) (advance m a v i.1) i.2

def leaves (m : Mode) (t : Tree I) (v : State I) : State (Leaves t) :=
  (WithLp.equiv 2 _).symm (amp m t v)

private def accepting : (t : Tree I) → Leaves t → Prop
  | .done E, i => i ∈ E
  | .node _ k, i => accepting (k i.1) i.2

def event (t : Tree I) : Finset (Leaves t) := Finset.univ.filter (accepting t)

def score (b : Bool) : Tree I → State I → ℝ
  | .done E, v => acceptMass E v
  | .node a k, v => ∑ o, score b (k o) (a.world b v o)

theorem score_eq (b : Bool) (t : Tree I) (v : State I) :
    score b t v = acceptMass (event t) (leaves (.world b) t v) := by
  induction t generalizing v with
  | done E =>
    have ev : event (.done E) = E := by
      ext i
      unfold event
      exact ⟨fun h => (Finset.mem_filter.mp h).2,
        fun h => Finset.mem_filter.mpr ⟨Finset.mem_univ _,h⟩⟩
    rw [ev]; rfl
  | node a k ih =>
    simp only [score,ih,acceptMass,event,Finset.sum_filter]
    change _ = ∑ i : Sigma (fun o : a.Out => Leaves (k o)),
      if accepting (.node a k) i then ‖leaves (.world b) (.node a k) v i‖^2 else 0
    rw [Fintype.sum_sigma]
    rfl

theorem node_norm (m : Mode) (a : Local I) (k : a.Out → Tree I) (v : State I) :
    ‖leaves m (.node a k) v‖^2 = ∑ o, ‖leaves m (k o) (advance m a v o)‖^2 := by
  simp only [PiLp.norm_sq_eq_of_L2]
  change (∑ i : Sigma (fun o : a.Out => Leaves (k o)), ‖leaves m (.node a k) v i‖^2) = _
  rw [Fintype.sum_sigma]; rfl

theorem node_dist (m n : Mode) (a : Local I) (k : a.Out → Tree I) (u v : State I) :
    ‖leaves m (.node a k) u - leaves n (.node a k) v‖^2 =
      ∑ o, ‖leaves m (k o) (advance m a u o) - leaves n (k o) (advance n a v o)‖^2 := by
  simp only [PiLp.norm_sq_eq_of_L2]
  change (∑ i : Sigma (fun o : a.Out => Leaves (k o)),
    ‖(leaves m (.node a k) u - leaves n (.node a k) v) i‖^2) = _
  rw [Fintype.sum_sigma]; rfl

theorem node_dist_l2 (m n : Mode) (a : Local I) (k : a.Out → Tree I) (u v : State I) :
    ‖leaves m (.node a k) u - leaves n (.node a k) v‖ =
      l2 (fun o => ‖leaves m (k o) (advance m a u o) - leaves n (k o) (advance n a v o)‖) := by
  apply (sq_eq_sq₀ (norm_nonneg _) (l2_nonneg _)).mp
  rw [node_dist,l2_sq]

theorem world_norm (b : Bool) (t : Tree I) (v : State I) : ‖leaves (.world b) t v‖ = ‖v‖ := by
  induction t generalizing v with
  | done => rfl
  | node a k ih =>
    apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
    rw [node_norm]
    simp only [ih,advance]
    exact a.world_norm b v

theorem mass_le (t : Tree I) (v : State I) : hit t v + ‖leaves .miss t v‖^2 ≤ ‖v‖^2 := by
  induction t generalizing v with
  | done => change (0:ℝ) + ‖v‖^2 ≤ ‖v‖^2; simp
  | node a k ih =>
    simp only [hit,node_norm,advance,add_assoc,←Finset.sum_add_distrib]
    exact (add_le_add (le_refl (a.mass v)) (Finset.sum_le_sum fun o _ => ih o _)).trans (a.miss_le v)

theorem mass_conservation (t : Tree I) (ok : Conserves t) (v : State I) :
    hit t v + ‖leaves .miss t v‖^2 = ‖v‖^2 := by
  induction t generalizing v with
  | done => change (0:ℝ) + ‖v‖^2 = ‖v‖^2; simp
  | node a k ih =>
    obtain ⟨atNode,tail⟩ := ok
    simp only [hit,node_norm,advance,add_assoc,←Finset.sum_add_distrib,fun o => ih o (tail o)]
    exact atNode v

theorem hit_le_one (t : Tree I) (v : State I) (unit : ‖v‖ = 1) : hit t v ≤ 1 := by
  have h := mass_le t v
  rw [unit,one_pow] at h
  linarith [sq_nonneg ‖leaves .miss t v‖]

private theorem joinBudget (n : ℕ) (a b : ℝ) (ha : 0 ≤ a) (hb : 0 ≤ b)
    (mark : Prop) [Decidable mark] (fit : (if mark then 1 else 0) ≤ n) :
    Real.sqrt (if mark then a else 0) + Real.sqrt (((n-(if mark then 1 else 0):ℕ):ℝ)*b) ≤
      Real.sqrt ((n:ℝ)*((if mark then a else 0)+b)) := by
  by_cases h : mark
  · simp only [h,ite_true] at fit ⊢
    have ds : ((n-1:ℕ):ℝ) + 1 = n := by exact_mod_cast Nat.sub_add_cancel fit
    have cs := QuantumParallel.Controlled.sqrt_pair 1 ((n-1:ℕ):ℝ) a b zero_le_one (Nat.cast_nonneg _) ha hb
    rw [one_mul,add_comm (1:ℝ),ds] at cs
    exact cs
  · simp [h]

/-- Transport a world to the common all-miss leaves. Local alignment error,
public depth, and the measured decapsulation count are tracked separately. -/
theorem distance (b : Bool) (t : Tree I) (D d : ℕ) (fit : Fits t D d) (u v : State I) :
    ‖leaves (.world b) t u - leaves .miss t v‖ ≤ ‖u-v‖ +
      Real.sqrt ((D:ℝ)*hitOf .publicQuery t v) + Real.sqrt ((d:ℝ)*hitOf .decapQuery t v) := by
  induction t generalizing D d u v with
  | done E => change ‖u-v‖ ≤ ‖u-v‖ + Real.sqrt ((D:ℝ)*0) + Real.sqrt ((d:ℝ)*0); simp
  | node a k ih =>
    obtain ⟨hp,hd,tail⟩ := fit
    let P := D - publicCost a.kind
    let K := d - decapCost a.kind
    let p : a.Out → ℝ := fun o => hitOf .publicQuery (k o) (a.miss v o)
    let q : a.Out → ℝ := fun o => hitOf .decapQuery (k o) (a.miss v o)
    let x : a.Out → ℝ := fun o => ‖a.world b u o - a.miss v o‖
    let y : a.Out → ℝ := fun o => Real.sqrt ((P:ℝ)*p o)
    let z : a.Out → ℝ := fun o => Real.sqrt ((K:ℝ)*q o)
    have hx (o : a.Out) : 0 ≤ x o := norm_nonneg _
    have hy (o : a.Out) : 0 ≤ y o := Real.sqrt_nonneg _
    have hz (o : a.Out) : 0 ≤ z o := Real.sqrt_nonneg _
    have each (o : a.Out) :
        ‖leaves (.world b) (k o) (a.world b u o) - leaves .miss (k o) (a.miss v o)‖ ≤ x o+y o+z o :=
      ih o P K (tail o) _ _
    rw [node_dist_l2]
    change l2 (fun o => ‖leaves (.world b) (k o) (a.world b u o) - leaves .miss (k o) (a.miss v o)‖) ≤ _
    apply (l2_mono (fun _ => norm_nonneg _) each).trans
    apply (l2_add (fun o => x o+y o) z (fun o => add_nonneg (hx o) (hy o)) hz).trans
    apply (add_le_add (l2_add x y hx hy) (le_refl (l2 z))).trans
    have gb : l2 x ≤ ‖u-v‖ + Real.sqrt (a.mass v) := a.gap b u v
    have py : l2 y = Real.sqrt ((P:ℝ)*∑ o,p o) :=
      l2_sqrt_mul _ (Nat.cast_nonneg _) _ (fun _ => hitOf_nonneg ..)
    have qz : l2 z = Real.sqrt ((K:ℝ)*∑ o,q o) :=
      l2_sqrt_mul _ (Nat.cast_nonneg _) _ (fun _ => hitOf_nonneg ..)
    have aeq : Real.sqrt (a.mass v) = Real.sqrt (if a.kind = .publicQuery then a.mass v else 0) +
        Real.sqrt (if a.kind = .decapQuery then a.mass v else 0) := by
      cases e : a.kind with
      | control => simp [a.control_zero e]
      | publicQuery | decapQuery => simp
    have jb := joinBudget D (a.mass v) (∑ o,p o) (a.mass_nonneg _)
      (Finset.sum_nonneg fun _ _ => hitOf_nonneg ..) (a.kind = .publicQuery) hp
    have jc := joinBudget d (a.mass v) (∑ o,q o) (a.mass_nonneg _)
      (Finset.sum_nonneg fun _ _ => hitOf_nonneg ..) (a.kind = .decapQuery) hd
    change _ ≤ ‖u-v‖ + Real.sqrt ((D:ℝ)*((if a.kind = .publicQuery then a.mass v else 0)+∑ o,p o)) +
      Real.sqrt ((d:ℝ)*((if a.kind = .decapQuery then a.mass v else 0)+∑ o,q o))
    change _ + Real.sqrt ((P:ℝ)*∑ o,p o) ≤ _ at jb
    change _ + Real.sqrt ((K:ℝ)*∑ o,q o) ≤ _ at jc
    rw [py,qz]
    rw [aeq] at gb
    linarith only [gb,jb,jc]

/-- Multi-frame comparison, with explicit root alignment costs if needed. -/
theorem compare_from (t : Tree I) (u v r : State I) (hu : ‖u‖=1) (hv : ‖v‖=1)
    (D d : ℕ) (fit : Fits t D d) :
    |score true t u - score false t v| ≤ ‖u-r‖ + ‖v-r‖ +
      2 * (Real.sqrt ((D:ℝ)*hitOf .publicQuery t r) + Real.sqrt ((d:ℝ)*hitOf .decapQuery t r)) := by
  have one := distance true t D d fit u r
  have two := distance false t D d fit v r
  rw [score_eq,score_eq]
  apply (QuantumHybrid.acceptMass_diff_le _ _ _ ((world_norm ..).trans hu) ((world_norm ..).trans hv)).trans
  have tr := norm_sub_le_norm_sub_add_norm_sub (leaves (.world true) t u) (leaves .miss t r) (leaves (.world false) t v)
  rw [norm_sub_rev (leaves .miss t r)] at tr
  linarith

theorem compare (t : Tree I) (v : State I) (unit : ‖v‖=1) (D d : ℕ) (fit : Fits t D d) :
    |score true t v - score false t v| ≤
      2 * (Real.sqrt ((D:ℝ)*hitOf .publicQuery t v) + Real.sqrt ((d:ℝ)*hitOf .decapQuery t v)) := by
  simpa only [sub_self,norm_zero,zero_add] using compare_from t v v v unit unit D d fit

theorem compare_combined (t : Tree I) (v : State I) (unit : ‖v‖=1) (D d : ℕ) (fit : Fits t D d) :
    |score true t v - score false t v| ≤ 2 * Real.sqrt (((D:ℝ)+d)*hit t v) := by
  apply (compare t v unit D d fit).trans
  apply mul_le_mul_of_nonneg_left _ (by norm_num)
  rw [hit_split]
  exact QuantumParallel.Controlled.sqrt_pair _ _ _ _ (Nat.cast_nonneg _) (Nat.cast_nonneg _)
    (hitOf_nonneg ..) (hitOf_nonneg ..)

/-- Relative to the unmonitored ordinary reference, not to a world whose
outer controls or transcript have been changed. -/
theorem telescope (t : Tree I) (u v : State I) :
    ‖leaves .ordinary t u - leaves .miss t v‖^2 + hit t v ≤
      ‖u-v‖^2 + 2*(Real.sqrt (exposure t u)*Real.sqrt (hit t v)) := by
  induction t generalizing u v with
  | done => change ‖u-v‖^2 + 0 ≤ ‖u-v‖^2 + 2*(Real.sqrt 0*Real.sqrt 0); simp
  | node a k ih =>
    let e : a.Out → ℝ := fun o => exposure (k o) (a.ordinary u o)
    let h : a.Out → ℝ := fun o => hit (k o) (a.miss v o)
    have en (o : a.Out) : 0 ≤ e o := exposure_nonneg ..
    have hn (o : a.Out) : 0 ≤ h o := hit_nonneg ..
    have children := Finset.sum_le_sum (s:=Finset.univ) (fun o _ => ih o (a.ordinary u o) (a.miss v o))
    change (∑ o, (‖leaves .ordinary (k o) (a.ordinary u o) - leaves .miss (k o) (a.miss v o)‖^2 + h o)) ≤
      ∑ o, (‖a.ordinary u o-a.miss v o‖^2 + 2*(Real.sqrt (e o)*Real.sqrt (h o))) at children
    simp only [Finset.sum_add_distrib,←Finset.mul_sum] at children
    have cs := Real.sum_sqrt_mul_sqrt_le (s:=Finset.univ) (f:=e) (g:=h) en hn
    have atNode := a.telescope u v
    have es : 0 ≤ ∑ o,e o := Finset.sum_nonneg fun o _ => en o
    have hs : 0 ≤ ∑ o,h o := Finset.sum_nonneg fun o _ => hn o
    have merge := QuantumParallel.Controlled.sqrt_pair (a.mass u) (∑ o,e o) (a.mass v) (∑ o,h o)
      (a.mass_nonneg u) es (a.mass_nonneg v) hs
    rw [Real.sqrt_mul (a.mass_nonneg u), Real.sqrt_mul es,
      Real.sqrt_mul (add_nonneg (a.mass_nonneg u) es)] at merge
    simp only [node_dist,advance,hit,exposure]
    change (∑ o, ‖leaves .ordinary (k o) (a.ordinary u o) - leaves .miss (k o) (a.miss v o)‖^2) +
        (a.mass v+∑ o,h o) ≤ ‖u-v‖^2 + 2*(Real.sqrt (a.mass u+∑ o,e o)*Real.sqrt (a.mass v+∑ o,h o))
    linarith only [children,cs,atNode,merge]

theorem union_bound (t : Tree I) (v : State I) : hit t v ≤ 4 * exposure t v := by
  have cmp := telescope t v v
  rw [sub_self,norm_zero,zero_pow two_ne_zero,zero_add] at cmp
  let F := hit t v
  let R := exposure t v
  have hf : 0 ≤ F := hit_nonneg ..
  have hr : 0 ≤ R := exposure_nonneg ..
  have bound : F ≤ 2*(Real.sqrt R * Real.sqrt F) :=
    (le_add_of_nonneg_left (sq_nonneg _)).trans cmp
  change F ≤ 4*R
  by_cases h : F=0
  · rw [h]; positivity
  · have pos := Real.sqrt_pos.mpr (lt_of_le_of_ne hf (Ne.symm h))
    have b : Real.sqrt F ≤ 2*Real.sqrt R := by
      apply (le_of_mul_le_mul_right · pos)
      rw [Real.mul_self_sqrt hf]
      linarith
    have sq := mul_self_le_mul_self (Real.sqrt_nonneg F) b
    nlinarith [Real.mul_self_sqrt hf,Real.mul_self_sqrt hr]

theorem compare_exposure (t : Tree I) (v : State I) (unit : ‖v‖=1) (D d : ℕ) (fit : Fits t D d) :
    |score true t v - score false t v| ≤ 4 * Real.sqrt (((D:ℝ)+d)*exposure t v) := by
  apply (compare_combined t v unit D d fit).trans
  have h := Real.sqrt_le_sqrt (mul_le_mul_of_nonneg_left (union_bound t v)
    (by positivity : 0 ≤ (D:ℝ)+d))
  have prod : ((D:ℝ)+d)*(4*exposure t v) = 4*(((D:ℝ)+d)*exposure t v) := by ring
  have h4 : Real.sqrt (4:ℝ) = 2 := by
    rw [show (4:ℝ) = (2:ℝ)^2 by norm_num, Real.sqrt_sq (by norm_num : 0 ≤ (2:ℝ))]
  rw [prod,Real.sqrt_mul (by norm_num : 0 ≤ (4:ℝ)),h4] at h
  linarith only [h]

end
end Frodo.Security.QuantumParallel.Shared.Transport
