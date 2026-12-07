import SecurityProofs.Quantum.Figure5.MultiParallelCPA
import SecurityProofs.Quantum.MeasuredParallel

/-! # Joint first-hit monitor for classically controlled parallel QROM

Only `.layer` queries the table. Observations feed actual Born-weighted
outcomes into continuations (which can, for example, hardwire the replies
of a common, mark-independent classical simulator). No equality with a
real decapsulation game is used or asserted. -/
namespace Frodo.Security.QuantumParallel.Controlled
open QROM QuantumPuncture
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 6000
set_option maxHeartbeats 1200000

variable {X W : Type} [Fintype X] [Fintype W] {lanes w : ℕ}
local notation "B" => QuantumParallel.Basis X W lanes w
local notation "V" => State B

inductive Tree (X W : Type) [Fintype X] [Fintype W] (lanes w : ℕ) where
  | done (E : Finset (QuantumParallel.Basis X W lanes w))
  | gate (U : Unitary (QuantumParallel.Basis X W lanes w)) (t : Tree X W lanes w)
  | layer (s : Step X W lanes w) (t : Tree X W lanes w)
  | observe (L : QuantumParallel.Basis X W lanes w → QuantumParallel.Basis X W lanes w)
      (t : QuantumParallel.Basis X W lanes w → Tree X W lanes w)

/-- Worst-case depth and physical active-lane cost, on the same path. Even
an empty explicit layer consumes one round. Controls have zero query cost. -/
def Fits : Tree X W lanes w → ℕ → ℕ → Prop
  | .done _, _, _ => True
  | .gate _ t, D, Q => Fits t D Q
  | .layer s t, D, Q => 0 < D ∧ s.active.card ≤ Q ∧ Fits t (D-1) (Q-s.active.card)
  | .observe _ t, D, Q => ∀ o, Fits (t o) D Q

/-- Unnormalised branch at a classical observation. -/
def branch (L : B → B) (v : V) (o : B) : V :=
  (WithLp.equiv 2 _).symm fun i => if L i = o then v i else 0

private theorem branch_sub (L : B → B) (u v : V) (o : B) :
    branch L (u-v) o = branch L u o - branch L v o := by
  ext i
  by_cases e : L i = o <;> simp [branch,e]

private theorem branch_total (L : B → B) (v : V) :
    ∑ o, ‖branch L v o‖^2 = ‖v‖^2 := by
  simp only [PiLp.norm_sq_eq_of_L2 (fun _ : B => ℂ)]
  rw [Finset.sum_comm]
  simp [branch,apply_ite,Finset.sum_ite_eq]

def step (H : X → Word w) (S : Option (Finset X)) (s : Step X W lanes w) (v : V) : V :=
  query s.active H (match S with
    | none => s.prepare v
    | some M => keep (marked M s.active) (s.prepare v))

/-- Actual first-hit mass: a hit stops the run; only the unnormalised miss
branch continues. Each layer checks the union over its currently active lanes. -/
def hit (S : Finset X) (H : X → Word w) : Tree X W lanes w → V → ℝ
  | .done _, _ => 0
  | .gate U t, v => hit S H t (U v)
  | .layer s t, v => acceptMass (marked S s.active) (s.prepare v) + hit S H t (step H (some S) s v)
  | .observe L t, v => ∑ o, hit S H (t o) (branch L v o)

theorem hit_nonneg (S : Finset X) (H : X → Word w) (t : Tree X W lanes w) (v : V) :
    0 ≤ hit S H t v := by
  induction t generalizing v with
  | done => exact le_rfl
  | gate _ _ ih => exact ih _
  | layer _ _ ih => exact add_nonneg (acceptMass_nonneg ..) (ih _)
  | observe _ _ ih => exact Finset.sum_nonneg fun o _ => ih o _

def score (H : X → Word w) : Tree X W lanes w → V → ℝ
  | .done E, v => acceptMass E v
  | .gate U t, v => score H t (U v)
  | .layer s t, v => score H t (step H none s v)
  | .observe L t, v => ∑ o, score H (t o) (branch L v o)

/-- Leaves record the complete observation history, not a postselected branch. -/
def Leaves : Tree X W lanes w → Type
  | .done _ => B
  | .gate _ t | .layer _ t => Leaves t
  | .observe _ t => Σ o, Leaves (t o)

instance leavesFinite (t : Tree X W lanes w) : Fintype (Leaves t) := by
  induction t with
  | done => exact inferInstanceAs (Fintype B)
  | gate _ _ ih | layer _ _ ih => exact ih
  | observe L k ih => exact @Sigma.instFintype B (fun o => Leaves (k o)) ih inferInstance

private def leafAmp (H : X → Word w) (S : Option (Finset X)) :
    (t : Tree X W lanes w) → V → Leaves t → ℂ
  | .done _, v, i => v i
  | .gate U t, v, i => leafAmp H S t (U v) i
  | .layer s t, v, i => leafAmp H S t (step H S s v) i
  | .observe L t, v, i => leafAmp H S (t i.1) (branch L v i.1) i.2

def leaves (H : X → Word w) (S : Option (Finset X)) (t : Tree X W lanes w) (v : V) :
    State (Leaves t) := (WithLp.equiv 2 _).symm (leafAmp H S t v)

private def accepting : (t : Tree X W lanes w) → Leaves t → Prop
  | .done E, i => i ∈ E
  | .gate _ t, i | .layer _ t, i => accepting t i
  | .observe _ t, i => accepting (t i.1) i.2

private def event (t : Tree X W lanes w) : Finset (Leaves t) := Finset.univ.filter (accepting t)

private theorem score_eq (H : X → Word w) (t : Tree X W lanes w) (v : V) :
    score H t v = acceptMass (event t) (leaves H none t v) := by
  induction t generalizing v with
  | done E =>
    change (∑ i ∈ E, ‖v i‖^2) = ∑ i ∈ Finset.univ.filter (fun i : B => i ∈ E), ‖v i‖^2
    rw [show (Finset.univ.filter fun i : B => i ∈ E) = E by ext i; simp]
  | gate U t ih => exact ih (U v)
  | layer s t ih => exact ih (step H none s v)
  | observe L t ih =>
    simp only [score,ih,acceptMass,event,Finset.sum_filter]
    change _ = ∑ i : Sigma (fun o => Leaves (t o)),
      if accepting (.observe L t) i then ‖leaves H none (.observe L t) v i‖^2 else 0
    rw [Fintype.sum_sigma]
    rfl

private theorem observe_norm (H J : X → Word w) (S T : Option (Finset X))
    (L : B → B) (k : B → Tree X W lanes w) (u v : V) :
    ‖leaves H S (.observe L k) u - leaves J T (.observe L k) v‖^2 =
      ∑ o, ‖leaves H S (k o) (branch L u o) - leaves J T (k o) (branch L v o)‖^2 := by
  simp only [PiLp.norm_sq_eq_of_L2]
  change (∑ i : Sigma (fun o => Leaves (k o)),
    ‖(leaves H S (.observe L k) u - leaves J T (.observe L k) v) i‖^2) = _
  rw [Fintype.sum_sigma]
  rfl

private theorem norm_observe (H : X → Word w) (S : Option (Finset X))
    (L : B → B) (k : B → Tree X W lanes w) (v : V) :
    ‖leaves H S (.observe L k) v‖^2 = ∑ o, ‖leaves H S (k o) (branch L v o)‖^2 := by
  simp only [PiLp.norm_sq_eq_of_L2]
  change (∑ i : Sigma (fun o => Leaves (k o)), ‖leaves H S (.observe L k) v i‖^2) = _
  rw [Fintype.sum_sigma]
  rfl

theorem leaves_norm (H : X → Word w) (t : Tree X W lanes w) (v : V) :
    ‖leaves H none t v‖ = ‖v‖ := by
  induction t generalizing v with
  | done => rfl
  | gate U t ih => exact (ih (U v)).trans (U.norm_map v)
  | layer s t ih =>
    exact (ih _).trans (by simp [step])
  | observe L t ih =>
    have eq := norm_observe H none L t v
    simp_rw [ih,branch_total] at eq
    exact (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp eq

theorem mass_conservation (S : Finset X) (H : X → Word w) (t : Tree X W lanes w) (v : V) :
    hit S H t v + ‖leaves H (some S) t v‖^2 = ‖v‖^2 := by
  induction t generalizing v with
  | done => change (0:ℝ) + ‖v‖^2 = ‖v‖^2; exact zero_add _
  | gate U t ih =>
    change _ + ‖leaves H (some S) t (U v)‖ ^ 2 = _
    rw [hit,ih,U.norm_map]
  | layer s t ih =>
    change (_ + _) + ‖leaves H (some S) t (step H (some S) s v)‖ ^ 2 = _
    rw [add_assoc,ih]
    simp only [step,LinearIsometryEquiv.norm_map,mass_split]
  | observe L t ih =>
    rw [hit,norm_observe,←Finset.sum_add_distrib]
    simp_rw [ih,branch_total]

theorem hit_le_one (S : Finset X) (H : X → Word w) (t : Tree X W lanes w) (v : V)
    (unit : ‖v‖ = 1) : hit S H t v ≤ 1 := by
  have M := mass_conservation S H t v
  rw [unit,one_pow] at M
  linarith [sq_nonneg ‖leaves H (some S) t v‖]

private theorem same_leaves (S : Finset X) (H J : X → Word w)
    (agree : ∀ x ∉ S, H x = J x) (t : Tree X W lanes w) (v : V) :
    leaves H (some S) t v = leaves J (some S) t v := by
  induction t generalizing v with
  | done => rfl
  | gate U t ih => exact ih (U v)
  | layer s t ih =>
    change leaves H _ t (step H (some S) s v) = leaves J _ t (step J (some S) s v)
    rw [show step H (some S) s v = step J (some S) s v from agree_on_miss S _ H J agree _]
    exact ih _
  | observe L t ih =>
    ext ⟨o,i⟩
    exact congrArg (fun q : State (Leaves (t o)) => q i) (ih o _)

private theorem sum_sqrt_add_sq {I : Type} [Fintype I] (a b : I → ℝ)
    (ha : ∀ i, 0 ≤ a i) (hb : ∀ i, 0 ≤ b i) :
    (∑ i, (Real.sqrt (a i) + Real.sqrt (b i))^2) ≤
      (Real.sqrt (∑ i, a i) + Real.sqrt (∑ i, b i))^2 := by
  have cs := Real.sum_sqrt_mul_sqrt_le (s:=Finset.univ) (f:=a) (g:=b) ha hb
  simp_rw [add_sq, Real.sq_sqrt (ha _), Real.sq_sqrt (hb _),Finset.sum_add_distrib,
    mul_assoc, ←Finset.mul_sum]
  rw [Real.sq_sqrt (Finset.sum_nonneg fun i _ => ha i),
    Real.sq_sqrt (Finset.sum_nonneg fun i _ => hb i)]
  linarith

private theorem sqrt_pair (a b x y : ℝ) (ha : 0 ≤ a) (hb : 0 ≤ b) (hx : 0 ≤ x) (hy : 0 ≤ y) :
    Real.sqrt (a*x) + Real.sqrt (b*y) ≤ Real.sqrt ((a+b)*(x+y)) := by
  let f : Bool → ℝ := fun j => if j then a else b
  let g : Bool → ℝ := fun j => if j then x else y
  have cs := Real.sum_sqrt_mul_sqrt_le (s:=Finset.univ) (f:=f) (g:=g)
    (fun j => by cases j <;> simpa [f]) (fun j => by cases j <;> simpa [g])
  simp only [Fintype.sum_bool,f,g,ite_true,ite_false,Bool.false_eq_true] at cs
  simpa only [Real.sqrt_mul ha,Real.sqrt_mul hb,Real.sqrt_mul (add_nonneg ha hb),add_comm] using cs

private theorem distance (S : Finset X) (H : X → Word w) (t : Tree X W lanes w)
    (D Q : ℕ) (fit : Fits t D Q) (u v : V) :
    ‖leaves H none t u - leaves H (some S) t v‖ ≤ ‖u-v‖ + Real.sqrt ((D:ℝ)*hit S H t v) := by
  induction t generalizing D Q u v with
  | done E => change ‖u-v‖ ≤ ‖u-v‖ + Real.sqrt ((D:ℝ)*0); simp
  | gate U t ih =>
    change ‖leaves H none t (U u) - leaves H (some S) t (U v)‖ ≤ _
    simpa only [hit,←map_sub,LinearIsometryEquiv.norm_map] using ih D Q fit (U u) (U v)
  | layer s t ih =>
    rcases fit with ⟨dpos, qcap, hfit⟩
    let a := acceptMass (marked S s.active) (s.prepare v)
    let b := hit S H t (step H (some S) s v)
    have ha : 0 ≤ a := acceptMass_nonneg ..
    have hb : 0 ≤ b := hit_nonneg ..
    have ds : ((D-1:ℕ):ℝ) + 1 = D := by exact_mod_cast (by omega : D-1+1=D)
    have localGap : ‖step H none s u - step H (some S) s v‖ ≤ ‖u-v‖ + Real.sqrt a := by
      simp only [step,←map_sub,LinearIsometryEquiv.norm_map]
      apply (norm_sub_le_norm_sub_add_norm_sub (s.prepare u) (s.prepare v) _).trans
      dsimp only [a]
      rw [←map_sub,s.prepare.norm_map,←removed_sq,Real.sqrt_sq (norm_nonneg _)]
    change ‖leaves H none t (step H none s u) - leaves H (some S) t (step H (some S) s v)‖ ≤
      ‖u-v‖ + Real.sqrt ((D:ℝ)*(a+b))
    apply (ih _ _ hfit _ _).trans
    have cs := sqrt_pair 1 ((D-1:ℕ):ℝ) a b zero_le_one (Nat.cast_nonneg _) ha hb
    rw [one_mul,add_comm (1:ℝ),ds] at cs
    linarith
  | observe L t ih =>
    let a : B → ℝ := fun o => ‖branch L (u-v) o‖^2
    let b : B → ℝ := fun o => (D:ℝ)*hit S H (t o) (branch L v o)
    have ha (o : B) : 0 ≤ a o := sq_nonneg _
    have hb (o : B) : 0 ≤ b o := mul_nonneg (Nat.cast_nonneg _) (hit_nonneg ..)
    have all (o : B) : ‖leaves H none (t o) (branch L u o) - leaves H (some S) (t o) (branch L v o)‖ ≤
        Real.sqrt (a o) + Real.sqrt (b o) := by
      simpa only [a,b,Real.sqrt_sq (norm_nonneg _),branch_sub] using ih o D Q (fit o) _ _
    apply le_of_sq_le_sq _ (by positivity)
    rw [observe_norm]
    apply (Finset.sum_le_sum fun o _ => (sq_le_sq₀ (norm_nonneg _) (by positivity)).mpr (all o)).trans
    have cs := sum_sqrt_add_sq a b ha hb
    simpa only [a,b,branch_total,Real.sqrt_sq (norm_nonneg _),←Finset.mul_sum,hit] using cs

/-- Both changed worlds have a common all-miss execution. The exact depth
penalty counts just the parallel public layers, not classical controls. -/
theorem compare (S : Finset X) (H H₁ H₂ : X → Word w)
    (off₁ : ∀ x ∉ S, H₁ x = H x) (off₂ : ∀ x ∉ S, H₂ x = H x)
    (t : Tree X W lanes w) (v : V) (unit : ‖v‖ = 1) (D Q : ℕ) (fit : Fits t D Q) :
    |score H₁ t v - score H₂ t v| ≤ 2 * Real.sqrt ((D:ℝ)*hit S H t v) := by
  have eq : ∀ J, (∀ x ∉ S, J x = H x) → hit S J t v = hit S H t v := by
    intro J off
    have a := mass_conservation S J t v
    have b := mass_conservation S H t v
    rw [same_leaves S J H off] at a
    linarith
  have one := distance S H₁ t D Q fit v v
  have two := distance S H₂ t D Q fit v v
  rw [same_leaves S H₁ H off₁,eq H₁ off₁,sub_self,norm_zero,zero_add] at one
  rw [same_leaves S H₂ H off₂,eq H₂ off₂,sub_self,norm_zero,zero_add] at two
  rw [score_eq,score_eq]
  apply (QuantumHybrid.acceptMass_diff_le _ _ _ ((leaves_norm ..).trans unit) ((leaves_norm ..).trans unit)).trans
  have triangle := norm_sub_le_norm_sub_add_norm_sub (leaves H₁ none t v) (leaves H (some S) t v) (leaves H₂ none t v)
  rw [norm_sub_rev (leaves H (some S) t v)] at triangle
  linarith

open private QuantumPuncture.loss_at from SecurityProofs.Quantum.Union

/-- Sum of joint marked masses in the *ordinary* reference execution,
without the stopping measurement. Classical observations are still run. -/
def exposure (S : Finset X) (H : X → Word w) : Tree X W lanes w → V → ℝ
  | .done _, _ => 0
  | .gate U t, v => exposure S H t (U v)
  | .layer s t, v => acceptMass (marked S s.active) (s.prepare v) + exposure S H t (step H none s v)
  | .observe L t, v => ∑ o, exposure S H (t o) (branch L v o)

theorem exposure_nonneg (S : Finset X) (H : X → Word w) (t : Tree X W lanes w) (v : V) :
    0 ≤ exposure S H t v := by
  induction t generalizing v with
  | done => exact le_rfl
  | gate _ _ ih => exact ih _
  | layer _ _ ih => exact add_nonneg (acceptMass_nonneg ..) (ih _)
  | observe _ _ ih => exact Finset.sum_nonneg fun o _ => ih o _

private theorem telescope (S : Finset X) (H : X → Word w) (t : Tree X W lanes w) (u v : V) :
    ‖leaves H none t u - leaves H (some S) t v‖^2 + hit S H t v ≤
      ‖u-v‖^2 + 2*(Real.sqrt (exposure S H t u)*Real.sqrt (hit S H t v)) := by
  induction t generalizing u v with
  | done => change ‖u-v‖^2 + 0 ≤ ‖u-v‖^2 + 2*(Real.sqrt 0 * Real.sqrt 0); simp
  | gate U t ih =>
    change ‖leaves H none t (U u) - leaves H (some S) t (U v)‖^2 + hit S H t (U v) ≤ _
    simpa only [hit,exposure,←map_sub,LinearIsometryEquiv.norm_map] using ih (U u) (U v)
  | layer s t ih =>
    let a := acceptMass (marked S s.active) (s.prepare u)
    let b := acceptMass (marked S s.active) (s.prepare v)
    let x := exposure S H t (step H none s u)
    let y := hit S H t (step H (some S) s v)
    have ha : 0 ≤ a := acceptMass_nonneg ..
    have hb : 0 ≤ b := acceptMass_nonneg ..
    have hx : 0 ≤ x := exposure_nonneg ..
    have hy : 0 ≤ y := hit_nonneg ..
    have localGap : ‖step H none s u - step H (some S) s v‖^2 + b ≤
        ‖u-v‖^2 + 2*(Real.sqrt a*Real.sqrt b) := by
      simpa only [step,←map_sub,LinearIsometryEquiv.norm_map] using
        QuantumPuncture.loss_at (marked S s.active) (s.prepare u) (s.prepare v)
    have tail := ih (step H none s u) (step H (some S) s v)
    change _ ≤ ‖step H none s u - step H (some S) s v‖^2 + 2*(Real.sqrt x*Real.sqrt y) at tail
    have cs := sqrt_pair a x b y ha hx hb hy
    rw [Real.sqrt_mul ha,Real.sqrt_mul hx,Real.sqrt_mul (add_nonneg ha hx)] at cs
    change ‖leaves H none t (step H none s u) - leaves H (some S) t (step H (some S) s v)‖^2 + (b+y) ≤
      ‖u-v‖^2 + 2*(Real.sqrt (a+x)*Real.sqrt (b+y))
    linarith
  | observe L t ih =>
    rw [observe_norm]
    simp only [hit,exposure,←Finset.sum_add_distrib]
    apply (Finset.sum_le_sum fun o _ => ih o (branch L u o) (branch L v o)).trans
    simp only [Finset.sum_add_distrib,←branch_sub,branch_total,←Finset.mul_sum]
    exact add_le_add_right (mul_le_mul_of_nonneg_left
      (Real.sum_sqrt_mul_sqrt_le (s:=Finset.univ)
        (f:=fun o : B => exposure S H (t o) (branch L u o))
        (g:=fun o : B => hit S H (t o) (branch L v o))
        (fun _ => exposure_nonneg ..) (fun _ => hit_nonneg ..)) (by norm_num : (0:ℝ) ≤ 2)) _

/-- Measured-tree quantum union bound, with uncharged controls. -/
theorem union_bound (S : Finset X) (H : X → Word w) (t : Tree X W lanes w) (v : V) :
    hit S H t v ≤ 4 * exposure S H t v := by
  have cmp := telescope S H t v v
  rw [sub_self,norm_zero,zero_pow two_ne_zero,zero_add] at cmp
  let F := hit S H t v
  let R := exposure S H t v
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

/-- Total address mass over all physical calls of the unmonitored execution.
The success predicate is applied to a *printed classical address*, not used
as a measurement in the executing tree. -/
def addressMass (H : X → Word w) (E : Finset X) : Tree X W lanes w → V → ℝ
  | .done _, _ => 0
  | .gate U t, v => addressMass H E t (U v)
  | .layer s t, v =>
    (∑ j ∈ s.active, acceptMass (Finset.univ.filter fun b : B => b.1 j ∈ E) (s.prepare v)) +
      addressMass H E t (step H none s v)
  | .observe L t, v => ∑ o, addressMass H E (t o) (branch L v o)

theorem addressMass_nonneg (H : X → Word w) (E : Finset X) (t : Tree X W lanes w) (v : V) :
    0 ≤ addressMass H E t v := by
  induction t generalizing v with
  | done => exact le_rfl
  | gate _ _ ih => exact ih _
  | layer _ _ ih => exact add_nonneg (Finset.sum_nonneg fun _ _ => acceptMass_nonneg ..) (ih _)
  | observe _ _ ih => exact Finset.sum_nonneg fun o _ => ih o _

private theorem layer_address (S : Finset X) (m : Finset (Fin lanes)) (v : V) :
    acceptMass (marked S m) v ≤
      ∑ j ∈ m, acceptMass (Finset.univ.filter fun b : B => b.1 j ∈ S) v := by
  simp only [acceptMass, marked, Finset.sum_filter]
  rw [Finset.sum_comm]
  apply Finset.sum_le_sum
  intro b _
  split
  · rename_i h
    obtain ⟨j,hj,hm⟩ := h
    simpa only [ite_eq_left hm] using
      (Finset.single_le_sum (s:=m) (f:=fun i => if b.1 i ∈ S then ‖v b‖^2 else 0)
        (fun _ _ => ite_nonneg (sq_nonneg _) le_rfl) hj)
  · exact Finset.sum_nonneg fun _ _ => ite_nonneg (sq_nonneg _) le_rfl

theorem exposure_le_addressMass (S : Finset X) (H : X → Word w) (t : Tree X W lanes w) (v : V) :
    exposure S H t v ≤ addressMass H S t v := by
  induction t generalizing v with
  | done => exact le_rfl
  | gate U t ih => exact ih _
  | layer s t ih => exact add_le_add (layer_address ..) (ih _)
  | observe L t ih => exact Finset.sum_le_sum fun o _ => ih o _

theorem hit_le_addressMass (S : Finset X) (H : X → Word w) (t : Tree X W lanes w) (v : V) :
    hit S H t v ≤ 4 * addressMass H S t v :=
  (union_bound S H t v).trans (mul_le_mul_of_nonneg_left (exposure_le_addressMass ..) (by norm_num))

private theorem lane_address_sum (j : Fin lanes) (E : Finset X) (v : V) :
    acceptMass (Finset.univ.filter fun b : B => b.1 j ∈ E) v =
      ∑ a ∈ E, acceptMass (Finset.univ.filter fun b : B => b.1 j ∈ ({a} : Finset X)) v := by
  simp only [acceptMass,Finset.sum_filter,Finset.mem_singleton]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl
  intro b _
  simp

theorem addressMass_eq_sum (H : X → Word w) (E : Finset X) (t : Tree X W lanes w) (v : V) :
    addressMass H E t v = ∑ a ∈ E, addressMass H {a} t v := by
  induction t generalizing v with
  | done => simp [addressMass]
  | gate U t ih => exact ih _
  | layer s t ih =>
    simp only [addressMass,ih,Finset.sum_add_distrib]
    congr 1
    rw [Finset.sum_comm]
    exact Finset.sum_congr rfl fun j _ => lane_address_sum j E _
  | observe L t ih =>
    simp only [addressMass,ih]
    exact Finset.sum_comm

theorem addressMass_total_le (H : X → Word w) (t : Tree X W lanes w) (v : V)
    (D Q : ℕ) (fit : Fits t D Q) : addressMass H Finset.univ t v ≤ (Q:ℝ)*‖v‖^2 := by
  induction t generalizing v D Q with
  | done => simp [addressMass]; positivity
  | gate U t ih => simpa only [addressMass,U.norm_map] using ih (U v) D Q fit
  | layer s t ih =>
    obtain ⟨hd,hq,ht⟩ := fit
    have add : ((Q-s.active.card:ℕ):ℝ) + s.active.card = Q := by
      exact_mod_cast Nat.sub_add_cancel hq
    have tail := ih (step H none s v) (D-1) (Q-s.active.card) ht
    have stepNorm : ‖step H none s v‖ = ‖v‖ := by simp [step]
    rw [stepNorm] at tail
    have full (j : Fin lanes) :
        acceptMass (Finset.univ.filter fun b : B => b.1 j ∈ (Finset.univ : Finset X)) (s.prepare v) = ‖v‖^2 := by
      rw [show (Finset.univ.filter fun b : B => b.1 j ∈ (Finset.univ : Finset X)) = Finset.univ by ext b; simp,
        acceptMass, ←PiLp.norm_sq_eq_of_L2, s.prepare.norm_map]
    simp only [addressMass,full,Finset.sum_const,nsmul_eq_mul]
    linarith only [tail, (congrArg (fun q : ℝ => q*‖v‖^2) add)]
  | observe L t ih =>
    simp only [addressMass]
    refine (Finset.sum_le_sum fun o _ => ih o (branch L v o) D Q (fit o)).trans_eq ?_
    rw [←Finset.mul_sum,branch_total]

/-- Ordinary recovery output law. Each active lane contributes its Born
address marginal with weight `1/Q`; unused clock choices give `none`.
Neither challenge marks nor a monitored execution are inputs to this law. -/
def recover (H : X → Word w) (t : Tree X W lanes w) (v : V)
    (unit : ‖v‖ = 1) (D Q : ℕ) (fit : Fits t D Q) : PMF (Option X) := by
  by_cases pos : 0 < Q
  · let f := fun a : X => addressMass H {a} t v / (Q:ℝ)
    have mass : ∑ a, f a = addressMass H Finset.univ t v / (Q:ℝ) := by
      simp only [f,←Finset.sum_div,←addressMass_eq_sum]
    have deficit : 0 ≤ 1 - addressMass H Finset.univ t v / (Q:ℝ) := by
      apply sub_nonneg.mpr
      apply (div_le_iff₀ (Nat.cast_pos.mpr pos)).mpr
      simpa only [unit,one_pow,mul_one,one_mul] using addressMass_total_le H t v D Q fit
    refine PMF.ofFintype (fun o : Option X => match o with
      | none => ENNReal.ofReal (1-addressMass H Finset.univ t v/(Q:ℝ))
      | some a => ENNReal.ofReal (f a)) ?_
    rw [Fintype.sum_option,←ENNReal.ofReal_sum_of_nonneg fun a _ => div_nonneg (addressMass_nonneg ..) (Nat.cast_nonneg _),
      mass,←ENNReal.ofReal_add deficit (div_nonneg (addressMass_nonneg ..) (Nat.cast_nonneg _)),sub_add_cancel]
    simp
  · exact pure none

theorem recover_event (H : X → Word w) (t : Tree X W lanes w) (v : V)
    (unit : ‖v‖ = 1) (D Q : ℕ) (fit : Fits t D Q) (pos : 0 < Q) (S : Finset X) :
    (∑ a ∈ S, (recover H t v unit D Q fit (some a)).toReal) = addressMass H S t v/(Q:ℝ) := by
  simp only [recover,dite_eq_left pos,PMF.ofFintype_apply,
    ENNReal.toReal_ofReal (div_nonneg (addressMass_nonneg ..) (Nat.cast_nonneg _)),
    ←Finset.sum_div,←addressMass_eq_sum]

/-- One mark-blind ordinary recovery run: its emitted address belongs to the
entire marked set with probability at least `hit/(4Q)`. No slot is guessed. -/
theorem recovery_lower (H : X → Word w) (t : Tree X W lanes w) (v : V)
    (unit : ‖v‖ = 1) (D Q : ℕ) (fit : Fits t D Q) (pos : 0 < Q) (S : Finset X) :
    hit S H t v/(4*(Q:ℝ)) ≤ ∑ a ∈ S, (recover H t v unit D Q fit (some a)).toReal := by
  rw [recover_event H t v unit D Q fit pos S]
  rw [div_mul_eq_div_div]
  exact div_le_div_of_nonneg_right ((div_le_iff₀ (by norm_num : (0:ℝ)<4)).mpr
    (by simpa only [mul_comm] using hit_le_addressMass S H t v)) (Nat.cast_nonneg _)

/-- Execute up to a classical physical-call clock. Before the indexed query,
measure just its active lane's address. A shorter branch emits `none`, which
never counts towards `E`. No hidden marks select the stopping time. -/
def clockEvent (H : X → Word w) (E : Finset X) : Tree X W lanes w → V → ℕ → ℝ
  | .done _, _, _ => 0
  | .gate U t, v, i => clockEvent H E t (U v) i
  | .layer s t, v, i =>
    if h : i < s.active.card then
      let j : Fin lanes := ((s.active.equivFin).symm ⟨i,h⟩).val
      acceptMass (Finset.univ.filter fun b : B => b.1 j ∈ E) (s.prepare v)
    else clockEvent H E t (step H none s v) (i-s.active.card)
  | .observe L t, v, i => ∑ o, clockEvent H E (t o) (branch L v o) i

private theorem clock_layer_sum (H : X → Word w) (E : Finset X) (s : Step X W lanes w)
    (t : Tree X W lanes w) (v : V) (Q : ℕ) :
    (∑ i : Fin (s.active.card+Q), clockEvent H E (.layer s t) v i.val) =
      (∑ j ∈ s.active, acceptMass (Finset.univ.filter fun b : B => b.1 j ∈ E) (s.prepare v)) +
      ∑ i : Fin Q, clockEvent H E t (step H none s v) i.val := by
  rw [Fin.sum_univ_add]
  congr 1
  · let laneMass := fun j : Fin lanes => acceptMass (Finset.univ.filter fun b : B => b.1 j ∈ E) (s.prepare v)
    calc
      _ = ∑ i : Fin s.active.card, laneMass ((s.active.equivFin).symm i).val := by
        apply Finset.sum_congr rfl
        intro i _
        simp only [Fin.val_castAdd,clockEvent,dite_eq_left i.isLt,laneMass]
      _ = ∑ j : s.active, laneMass j.val := Equiv.sum_comp (s.active.equivFin).symm (fun j : s.active => laneMass j.val)
      _ = _ := Finset.sum_attach _ _
  · apply Finset.sum_congr rfl
    intro i _
    have no : ¬ s.active.card + i.val < s.active.card := by omega
    simp only [Fin.val_natAdd,clockEvent,dite_eq_right no,Nat.add_sub_cancel_left]

theorem clock_sum (H : X → Word w) (E : Finset X) (t : Tree X W lanes w) (v : V)
    (D Q : ℕ) (fit : Fits t D Q) : (∑ i : Fin Q, clockEvent H E t v i.val) = addressMass H E t v := by
  induction t generalizing v D Q with
  | done => simp [clockEvent,addressMass]
  | gate U t ih => exact ih (U v) D Q fit
  | layer s t ih =>
    obtain ⟨_,hq,ht⟩ := fit
    have qeq : Q = s.active.card+(Q-s.active.card) := by omega
    calc
      _ = ∑ i : Fin (s.active.card+(Q-s.active.card)), clockEvent H E (.layer s t) v i.val := by
        rw [← qeq]
      _ = _ := by
        rw [clock_layer_sum,ih _ (D-1) (Q-s.active.card) ht,addressMass]
  | observe L t ih =>
    simp only [clockEvent,addressMass,Finset.sum_comm (f := fun i : Fin Q => fun o : B => clockEvent H E (t o) (branch L v o) i.val)]
    exact Finset.sum_congr rfl fun o _ => ih o (branch L v o) D Q (fit o)

/-- `recover` is exactly the event law of uniform physical-call clock
selection, including early termination. It never adds a public query. -/
theorem clock_recovery (H : X → Word w) (t : Tree X W lanes w) (v : V)
    (unit : ‖v‖=1) (D Q : ℕ) (fit : Fits t D Q) (pos : 0<Q) (E : Finset X) :
    (∑ a ∈ E, (recover H t v unit D Q fit (some a)).toReal) =
      (∑ i : Fin Q, clockEvent H E t v i.val)/(Q:ℝ) := by
  rw [clock_sum H E t v D Q fit,recover_event H t v unit D Q fit pos E]

/-- Blinding for a fixed reference controller and tape: branch-dependent
queries and schedules are allowed, but the hidden family is not an input to
this controller, initial state, or reference oracle. -/
theorem family_blind {T : Type} [Fintype T] [Nonempty T] (S : T → Finset X) (k den : ℕ)
    (den_pos : 0 < den)
    (count : ∀ a, (Finset.univ.filter fun b : T => a ∈ S b).card * den ≤ k * Fintype.card T)
    (H : X → Word w) (t : Tree X W lanes w) (v : V) (unit : ‖v‖ = 1)
    (D Q : ℕ) (fit : Fits t D Q) :
    (∑ b, hit (S b) H t v)/(Fintype.card T:ℝ) ≤ 4*((Q*k:ℕ):ℝ)/(den:ℝ) := by
  let weight := fun a : X => addressMass H {a} t v
  have rearrange : (∑ b, addressMass H (S b) t v) =
      ∑ a : X, ((Finset.univ.filter fun b => a ∈ S b).card:ℝ)*weight a := calc
    _ = ∑ b, ∑ a : X, if a ∈ S b then weight a else 0 := by
      apply Finset.sum_congr rfl
      intro b _
      rw [addressMass_eq_sum,←Finset.sum_filter,Finset.filter_mem_eq_inter,Finset.univ_inter]
    _ = ∑ a : X, ∑ b, if a ∈ S b then weight a else 0 := Finset.sum_comm
    _ = _ := by
      apply Finset.sum_congr rfl
      intro a _
      rw [←Finset.sum_filter,Finset.sum_const,nsmul_eq_mul]
  have posT : (0:ℝ) < Fintype.card T := by exact_mod_cast Fintype.card_pos
  have posD : (0:ℝ) < den := by exact_mod_cast den_pos
  have bounds := addressMass_total_le H t v D Q fit
  rw [addressMass_eq_sum,unit,one_pow,mul_one] at bounds
  change (∑ a, weight a) ≤ (Q:ℝ) at bounds
  apply (div_le_div_iff₀ posT posD).mpr
  calc
    _ ≤ (∑ b, 4 * addressMass H (S b) t v) * (den:ℝ) :=
      mul_le_mul_of_nonneg_right (Finset.sum_le_sum fun b _ => hit_le_addressMass ..) posD.le
    _ = 4 * ∑ a : X, (((Finset.univ.filter fun b => a ∈ S b).card:ℝ)*den)*weight a := by
      rw [←Finset.mul_sum,rearrange,mul_assoc,Finset.sum_mul]
      congr 1
      exact Finset.sum_congr rfl fun a _ => mul_right_comm ..
    _ ≤ 4 * ∑ a : X, (((k:ℝ)*Fintype.card T)*weight a) := by
      apply mul_le_mul_of_nonneg_left _ (by norm_num)
      apply Finset.sum_le_sum; intro a _
      exact mul_le_mul_of_nonneg_right (by exact_mod_cast count a) (addressMass_nonneg ..)
    _ ≤ _ := by
      rw [←Finset.mul_sum,Nat.cast_mul]
      have le := mul_le_mul_of_nonneg_left bounds (by positivity : 0 ≤ (k:ℝ)*Fintype.card T)
      linarith only [mul_le_mul_of_nonneg_left le (by norm_num : (0:ℝ) ≤ 4)]

/-- Frontload an ordinary straight-line schedule into a controller. -/
def fromSchedule : List (Step X W lanes w) → Tree X W lanes w → Tree X W lanes w
  | [], t => t
  | s::ss, t => .layer s (fromSchedule ss t)

theorem schedule_score (H : X → Word w) (ss : List (Step X W lanes w))
    (t : Tree X W lanes w) (v : V) :
    score H (fromSchedule ss t) v = score H t (execute H ss v) := by
  induction ss generalizing v with
  | nil => rfl
  | cons s ss ih => exact ih _

theorem schedule_hit (H : X → Word w) (S : Finset X) (ss : List (Step X W lanes w))
    (U : Unitary B) (E : Finset B) (v : V) :
    hit S H (fromSchedule ss (.gate U (.done E))) v = find (referenceLayers S H ss) v := by
  induction ss generalizing v with
  | nil =>
    change (0:ℝ) = ∑ j : Fin 0, firstHit (I:=B) [] v j
    simp
  | cons s ss ih =>
    simp only [fromSchedule,hit,ih,referenceLayers,List.map_cons,find_cons,instrument,next,step]

theorem schedule_fits (ss : List (Step X W lanes w)) (t : Tree X W lanes w)
    (D Q : ℕ) (fit : Fits t D Q) : Fits (fromSchedule ss t) (ss.length+D) (calls ss+Q) := by
  induction ss with
  | nil => simpa [fromSchedule,calls] using fit
  | cons s ss ih =>
    change 0 < (s::ss).length+D ∧ s.active.card ≤ calls (s::ss)+Q ∧
      Fits (fromSchedule ss t) ((s::ss).length+D-1) (calls (s::ss)+Q-s.active.card)
    simp only [List.length_cons,calls]
    exact ⟨by omega,by omega,by convert ih using 1 <;> omega⟩

end
end Frodo.Security.QuantumParallel.Controlled

namespace Frodo.Security.Figure5MultiParallelCPA.Controlled
open Frodo Figure5Profile Figure5QuantumCPA Figure5MixtureSecurity QROM QuantumPuncture SHAKEMatrix
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 1000000
open private Figure5MultiParallelCPA.single_addr_count from SecurityProofs.Quantum.Figure5.MultiParallelCPA

variable {p : Profile} {W : Type} [Fintype W] {lanes u c : ℕ}
abbrev Tree (p : Profile) (W : Type) [Fintype W] (lanes : ℕ) :=
  QuantumParallel.Controlled.Tree (Addr p) W lanes (width p)

open QuantumParallel.Controlled (Fits score hit)
local notation "V" => QuantumParallel.Space (Addr p) W lanes (width p)

/-- Same all-slots mark predicate as the pinned CPA theorem. -/
def multiHit (t : Tree p W lanes) (v : V) (H : Addr p → Word (width p))
    (s : Slot u c → Salt p) (m k : Slot u c → Field p) : ℝ :=
  hit (multiMarked p s (m,k)) H t v

/-- Uses the archive's actual programmed G₂ and F tables, not new CPA games. -/
theorem multi_point (t : Tree p W lanes) (v : V) (unit : ‖v‖=1) (D Q : ℕ) (fit : Fits t D Q)
    (g : G₁ p) (h : G₂ p) (f : F p) (pk : Fin u → Pub p) (ct : Slot u c → Body p)
    (s : Slot u c → Salt p) (m : Slot u c → Field p) (r : Slot u c → Seed p)
    (k z : Slot u c → Field p) :
    let H := fun b : Bool => oracle p g (progG₂ g h pk m s r k) (if b then progF f ct s k z else f)
    |score (H true) t v - score (H false) t v| ≤ 2 * Real.sqrt ((D:ℝ)*multiHit t v (oracle p g h f) s m k) := by
  intro H
  exact QuantumParallel.Controlled.compare (multiMarked p s (m,k)) (oracle p g h f) (H true) (H false)
    (multi_oracles_agree_off g h f pk ct s m r k z true)
    (multi_oracles_agree_off g h f pk ct s m r k z false) t v unit D Q fit

/-- Joint dilution over independently uniform all-slots message/prekey tapes,
for a fixed salt tape and a controller that does not receive either hidden tape. -/
theorem multi_blind (t : Tree p W lanes) (v : V) (unit : ‖v‖=1) (D Q η : ℕ) (fit : Fits t D Q)
    (s : Slot u c → Salt p) (ok : saltBounded η s) (H : Addr p → Word (width p)) :
    mean (flat (Slot u c → Field p)) (fun m => mean (flat (Slot u c → Field p)) (fun k => multiHit t v H s m k)) ≤
      4*((Q*η:ℕ):ℝ)/(Fintype.card (Field p):ℝ) := by
  have pair : mean (flat (Slot u c → Field p)) (fun m => mean (flat (Slot u c → Field p)) (fun k => multiHit t v H s m k)) =
      (∑ mk : MultiSecrets p u c, hit (multiMarked p s mk) H t v)/(Fintype.card (MultiSecrets p u c):ℝ) := by
    simp only [mean,flat,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,ENNReal.toReal_natCast,
      Fintype.sum_prod_type,Fintype.card_prod,Nat.cast_mul,←Finset.mul_sum,div_eq_mul_inv,mul_inv_rev,multiHit]
    ring
  rw [pair]
  apply QuantumParallel.Controlled.family_blind (multiMarked p s) η (Fintype.card (Field p)) Fintype.card_pos _ H t v unit D Q fit
  intro a
  have same : (Finset.univ.filter fun mk : MultiSecrets p u c => a ∈ multiMarked p s mk) =
      Finset.univ.filter (fun mk : MultiSecrets p u c => multiMarks s a mk) := by
    ext mk
    simp [multiMarked]
  rw [same]
  exact Figure5MultiParallelCPA.single_addr_count η s ok a

/-- Averaging over fresh salts costs only the birthday-type multiplicity
failure already verified in `MultiParallelCPA`, even when controls know the
salt tape. The reference oracle and input may also depend on the salt tape. -/
theorem multi_blind_uniform_salt
    (t : (Slot u c → Salt p) → Tree p W lanes) (v : (Slot u c → Salt p) → V)
    (H : (Slot u c → Salt p) → Addr p → Word (width p))
    (unit : ∀ s, ‖v s‖=1) (D Q η : ℕ) (fit : ∀ s, Fits (t s) D Q) :
    mean (flat (Slot u c → Salt p)) (fun s =>
      mean (flat (Slot u c → Field p)) (fun m =>
        mean (flat (Slot u c → Field p)) (fun k => multiHit (t s) (v s) (H s) s m k))) ≤
      4*((Q*η:ℕ):ℝ)/(Fintype.card (Field p):ℝ) +
        (((u*c).choose (η+1) : ℕ):ℝ)/(Fintype.card (Salt p):ℝ)^η := by
  let C := 4*((Q*η:ℕ):ℝ)/(Fintype.card (Field p):ℝ)
  have bound (s : Slot u c → Salt p) :
      mean (flat (Slot u c → Field p)) (fun m =>
        mean (flat (Slot u c → Field p)) (fun k => multiHit (t s) (v s) (H s) s m k)) ≤
      C + (if saltBounded η s then (0:ℝ) else 1) := by
    by_cases ok : saltBounded η s
    · simpa only [ite_eq_left ok,add_zero,C] using multi_blind (t s) (v s) (unit s) D Q η (fit s) s ok (H s)
    · rw [ite_eq_right ok]
      have le : mean (flat (Slot u c → Field p)) (fun m =>
           mean (flat (Slot u c → Field p)) (fun k => multiHit (t s) (v s) (H s) s m k)) ≤ 1 := by
        refine (mean_mono _ fun m _ => ?_).trans_eq (const_mean _ _)
        refine (mean_mono _ fun k _ => ?_).trans_eq (const_mean _ _)
        exact QuantumParallel.Controlled.hit_le_one _ _ _ _ (unit s)
      have nonneg : 0 ≤ C := by dsimp [C]; positivity
      linarith
  have avg := mean_mono (flat (Slot u c → Salt p)) fun s _ => bound s
  rw [mean_add,const_mean] at avg
  exact avg.trans (add_le_add_right (overloaded_salt_prob (p:=p) (u:=u) (c:=c) η) C)

/-- Emits an ordinary tagged address via a single physical-call clock,
scored against the union of all slots only after it has been emitted. -/
theorem multi_recovery_lower (t : Tree p W lanes) (v : V) (unit : ‖v‖=1) (D Q : ℕ)
    (fit : Fits t D Q) (pos : 0<Q) (H : Addr p → Word (width p))
    (s : Slot u c → Salt p) (m k : Slot u c → Field p) :
    multiHit t v H s m k/(4*(Q:ℝ)) ≤
      ∑ a ∈ multiMarked p s (m,k), (QuantumParallel.Controlled.recover H t v unit D Q fit (some a)).toReal :=
  QuantumParallel.Controlled.recovery_lower H t v unit D Q fit pos _

/-- The old controller and old monitor embed exactly, not just up to a bound. -/
theorem of_circuit (C : ParCircuit p W lanes) (H : Addr p → Word (width p))
    (s : Slot u c → Salt p) (m k : Slot u c → Field p) :
    let t := QuantumParallel.Controlled.fromSchedule C.steps (.gate C.finalGate (.done C.accept))
    score H t C.input = Figure5QuantumParallelMonitor.score C H ∧
      multiHit t C.input H s m k = Figure5MultiParallelCPA.multiHit C H s m k := by
  intro t
  constructor
  · exact QuantumParallel.Controlled.schedule_score H C.steps _ C.input
  · exact QuantumParallel.Controlled.schedule_hit H (multiMarked p s (m,k)) C.steps C.finalGate C.accept C.input

/-- Compile into the measured-program subset without challenge or decap nodes. Any common
classical simulated reply has already been chosen by a continuation. -/
def lower : Tree p W lanes → Figure5MeasuredCCA.Program p (QuantumMeasuredParallel.Workspace p W lanes) false
  | .done E => .done E
  | .gate U t => .gate U (lower t)
  | .layer s t => QuantumMeasuredParallel.layer s (lower t)
  | .observe L t => .observe L (fun o => lower (t o))

theorem lower_direct [LinearOrder (Derive p)] (pr : Ietf.Primitives) (u₀ : Figure5MeasuredCCA.Setup p)
    (real : Bool) (h : G₂ p) (t : Tree p W lanes) (hist : Option (Figure5MeasuredCCA.Cipher p)) (v : V) :
    Figure5MeasuredCCA.direct pr u₀ real h (lower t) hist v = score (oracle p u₀.g h u₀.f) t v := by
  induction t generalizing v with
  | done => rfl
  | gate U t ih => exact ih (U v)
  | layer s t ih =>
    rw [lower,QuantumMeasuredParallel.layer_direct]
    exact ih _
  | observe L t ih =>
    apply Finset.sum_congr rfl
    intro o _
    have eq : QuantumDecapInstrument.MeasNoRecord.project L v o = QuantumParallel.Controlled.branch L v o := by
      ext i
      by_cases h : L i = o <;> simp [QuantumDecapInstrument.MeasNoRecord.project,QuantumParallel.Controlled.branch,h]
    rw [eq]
    exact ih o _

/-- Each tagged physical lane serializes to two G ports and one F port. The
logical public depth remains `D`; this is only the typed serial call cost. -/
theorem lower_fits (t : Tree p W lanes) (D Q : ℕ) (fit : Fits t D Q) (g f d : ℕ) :
    Figure5MeasuredCCA.fits (lower t) (g+2*Q) (f+Q) d := by
  induction t generalizing D Q with
  | done => trivial
  | gate U t ih => exact ih D Q fit
  | layer s t ih =>
    obtain ⟨_,hq,ht⟩ := fit
    rw [lower]
    have yes := QuantumMeasuredParallel.layer_fits s (lower t) _ _ d (ih (D-1) (Q-s.active.card) ht)
    convert yes using 1 <;> omega
  | observe L t ih => exact fun o => ih o D Q (fit o)

end
end Frodo.Security.Figure5MultiParallelCPA.Controlled

/-! ## Shared-environment extension

This companion view separates local equality on a miss from any assertion
about a concrete oracle representation. A split may update the same quantum
environment that subsequent public layers use; it need not be diagonal in
the visible workspace. -/
namespace Frodo.Security.QuantumParallel.Shared
open QROM QuantumPuncture
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 900000

variable {I : Type} [Fintype I]

/-- A finite, common instrument on the full state. Unrecorded loss can be
represented as a rejecting outcome; the complete instrument preserves Born mass. -/
structure Control (I : Type) [Fintype I] where
  Outcome : Type
  finite : Fintype Outcome
  branch : State I → Outcome → State I
  sub : ∀ u v o, branch (u-v) o = branch u o - branch v o
  total : ∀ v, letI := finite; (∑ o, ‖branch v o‖^2) = ‖v‖^2

instance (c : Control I) : Fintype c.Outcome := c.finite

/-- The same local monitor at one layer in both worlds. `same` is a local
operator premise on the actual full state, not an equality of whole games. -/
structure PublicLayer (I : Type) [Fintype I] where
  prepare : Unitary I
  reference : Unitary I
  world : Bool → Unitary I
  marked : Finset I
  same : ∀ b v, world b (keep marked v) = reference (keep marked v)
  calls : ℕ

inductive Tree (I : Type) [Fintype I] where
  | done (E : Finset I)
  | gate (U : Unitary I) (t : Tree I)
  | layer (l : PublicLayer I) (t : Tree I)
  | control (c : Control I) (t : c.Outcome → Tree I)

def Fits : Tree I → ℕ → ℕ → Prop
  | .done _, _, _ => True
  | .gate _ t, D, Q => Fits t D Q
  | .layer l t, D, Q => 0 < D ∧ l.calls ≤ Q ∧ Fits t (D-1) (Q-l.calls)
  | .control _ t, D, Q => ∀ o, Fits (t o) D Q

private def advance (b : Option Bool) (l : PublicLayer I) (v : State I) : State I :=
  match b with
  | none => l.reference (keep l.marked (l.prepare v))
  | some b => l.world b (l.prepare v)

def hit : Tree I → State I → ℝ
  | .done _, _ => 0
  | .gate U t, v => hit t (U v)
  | .layer l t, v => acceptMass l.marked (l.prepare v) + hit t (advance none l v)
  | .control c t, v => ∑ o, hit (t o) (c.branch v o)

theorem hit_nonneg (t : Tree I) (v : State I) : 0 ≤ hit t v := by
  induction t generalizing v with
  | done => exact le_rfl
  | gate _ _ ih => exact ih _
  | layer _ _ ih => exact add_nonneg (acceptMass_nonneg ..) (ih _)
  | control _ _ ih => exact Finset.sum_nonneg fun o _ => ih o _

def score (b : Bool) : Tree I → State I → ℝ
  | .done E, v => acceptMass E v
  | .gate U t, v => score b t (U v)
  | .layer l t, v => score b t (advance (some b) l v)
  | .control c t, v => ∑ o, score b (t o) (c.branch v o)

@[simp] theorem layer_score (b : Bool) (l : PublicLayer I) (t : Tree I) (v : State I) :
    score b (.layer l t) v = score b t (l.world b (l.prepare v)) := rfl

@[simp] theorem control_score (b : Bool) (c : Control I) (t : c.Outcome → Tree I) (v : State I) :
    score b (.control c t) v = ∑ o, score b (t o) (c.branch v o) := rfl

@[simp] theorem layer_hit (l : PublicLayer I) (t : Tree I) (v : State I) :
    hit (.layer l t) v = acceptMass l.marked (l.prepare v) +
      hit t (l.reference (keep l.marked (l.prepare v))) := rfl

@[simp] theorem control_hit (c : Control I) (t : c.Outcome → Tree I) (v : State I) :
    hit (.control c t) v = ∑ o, hit (t o) (c.branch v o) := rfl

private def Leaves : Tree I → Type
  | .done _ => I
  | .gate _ t | .layer _ t => Leaves t
  | .control c t => Σ o : c.Outcome, Leaves (t o)

private instance leafFinite (t : Tree I) : Fintype (Leaves t) := by
  induction t with
  | done => exact inferInstanceAs (Fintype I)
  | gate _ _ ih | layer _ _ ih => exact ih
  | control c _ ih => exact @Sigma.instFintype c.Outcome _ ih inferInstance

private def amp (b : Option Bool) : (t : Tree I) → State I → Leaves t → ℂ
  | .done _, v, i => v i
  | .gate U t, v, i => amp b t (U v) i
  | .layer l t, v, i => amp b t (advance b l v) i
  | .control c t, v, i => amp b (t i.1) (c.branch v i.1) i.2

private def leaves (b : Option Bool) (t : Tree I) (v : State I) : State (Leaves t) :=
  (WithLp.equiv 2 _).symm (amp b t v)

private def accepting : (t : Tree I) → Leaves t → Prop
  | .done E, i => i ∈ E
  | .gate _ t, i | .layer _ t, i => accepting t i
  | .control _ t, i => accepting (t i.1) i.2

private def event (t : Tree I) : Finset (Leaves t) := Finset.univ.filter (accepting t)

private theorem score_eq (b : Bool) (t : Tree I) (v : State I) :
    score b t v = acceptMass (event t) (leaves (some b) t v) := by
  induction t generalizing v with
  | done E =>
    have ev : event (.done E) = E := by
      ext i
      unfold event
      exact ⟨fun h => (Finset.mem_filter.mp h).2,
        fun h => Finset.mem_filter.mpr ⟨Finset.mem_univ _, h⟩⟩
    rw [ev]
    rfl
  | gate U t ih => exact ih (U v)
  | layer l t ih => exact ih (advance (some b) l v)
  | control c t ih =>
    simp only [score,ih,acceptMass,event,Finset.sum_filter]
    change _ = ∑ i : Sigma (fun o : c.Outcome => Leaves (t o)),
      if accepting (.control c t) i then ‖leaves (some b) (.control c t) v i‖^2 else 0
    rw [Fintype.sum_sigma]
    rfl

private theorem split_norm (b : Option Bool) (c : Control I) (k : c.Outcome → Tree I) (v : State I) :
    ‖leaves b (.control c k) v‖^2 = ∑ o, ‖leaves b (k o) (c.branch v o)‖^2 := by
  simp only [PiLp.norm_sq_eq_of_L2]
  change (∑ i : Sigma (fun o : c.Outcome => Leaves (k o)), ‖leaves b (.control c k) v i‖^2) = _
  rw [Fintype.sum_sigma]
  rfl

private theorem split_distance (b : Bool) (c : Control I) (k : c.Outcome → Tree I) (u v : State I) :
    ‖leaves (some b) (.control c k) u - leaves none (.control c k) v‖^2 =
      ∑ o, ‖leaves (some b) (k o) (c.branch u o) - leaves none (k o) (c.branch v o)‖^2 := by
  simp only [PiLp.norm_sq_eq_of_L2]
  change (∑ i : Sigma (fun o : c.Outcome => Leaves (k o)),
    ‖(leaves (some b) (.control c k) u - leaves none (.control c k) v) i‖^2) = _
  rw [Fintype.sum_sigma]
  rfl

private theorem ordinary_norm (b : Bool) (t : Tree I) (v : State I) : ‖leaves (some b) t v‖ = ‖v‖ := by
  induction t generalizing v with
  | done => rfl
  | gate U _ ih => exact (ih (U v)).trans (U.norm_map v)
  | layer l _ ih => exact (ih _).trans (by simp [advance])
  | control c k ih =>
    have eq := split_norm (some b) c k v
    simp_rw [ih,c.total] at eq
    exact (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp eq

private theorem mass_conservation (t : Tree I) (v : State I) :
    hit t v + ‖leaves none t v‖^2 = ‖v‖^2 := by
  induction t generalizing v with
  | done => change (0:ℝ) + ‖v‖^2 = ‖v‖^2; exact zero_add _
  | gate U t ih =>
    change hit t (U v) + ‖leaves none t (U v)‖^2 = _
    rw [ih,U.norm_map]
  | layer l t ih =>
    change (_ + _) + ‖leaves none t (advance none l v)‖^2 = _
    rw [add_assoc,ih]
    simp only [advance,LinearIsometryEquiv.norm_map,mass_split]
  | control c k ih =>
    rw [hit,split_norm,←Finset.sum_add_distrib]
    simp_rw [ih,c.total]

theorem hit_le_one (t : Tree I) (v : State I) (unit : ‖v‖=1) : hit t v ≤ 1 := by
  have m := mass_conservation t v
  rw [unit,one_pow] at m
  linarith [sq_nonneg ‖leaves none t v‖]

private theorem distance (b : Bool) (t : Tree I) (D Q : ℕ) (fit : Fits t D Q) (u v : State I) :
    ‖leaves (some b) t u - leaves none t v‖ ≤ ‖u-v‖ + Real.sqrt ((D:ℝ)*hit t v) := by
  induction t generalizing D Q u v with
  | done E => change ‖u-v‖ ≤ ‖u-v‖ + Real.sqrt ((D:ℝ)*0); simp
  | gate U t ih =>
    change ‖leaves (some b) t (U u) - leaves none t (U v)‖ ≤ _
    simpa only [hit,←map_sub,LinearIsometryEquiv.norm_map] using ih D Q fit (U u) (U v)
  | layer l t ih =>
    rcases fit with ⟨dpos, qcap, hfit⟩
    let a := acceptMass l.marked (l.prepare v)
    let z := hit t (advance none l v)
    have ha : 0 ≤ a := acceptMass_nonneg ..
    have hz : 0 ≤ z := hit_nonneg ..
    have ds : ((D-1:ℕ):ℝ) + 1 = D := by exact_mod_cast (by omega : D-1+1=D)
    have localGap : ‖advance (some b) l u - advance none l v‖ ≤ ‖u-v‖ + Real.sqrt a := by
      simp only [advance,←l.same b,←map_sub,LinearIsometryEquiv.norm_map]
      apply (norm_sub_le_norm_sub_add_norm_sub (l.prepare u) (l.prepare v) _).trans
      dsimp only [a]
      rw [←map_sub,l.prepare.norm_map,←removed_sq,Real.sqrt_sq (norm_nonneg _)]
    change ‖leaves (some b) t (advance (some b) l u) - leaves none t (advance none l v)‖ ≤
      ‖u-v‖ + Real.sqrt ((D:ℝ)*(a+z))
    apply (ih _ _ hfit _ _).trans
    have cs := Controlled.sqrt_pair 1 ((D-1:ℕ):ℝ) a z zero_le_one (Nat.cast_nonneg _) ha hz
    rw [one_mul,add_comm (1:ℝ),ds] at cs
    linarith
  | control c t ih =>
    let a : c.Outcome → ℝ := fun o => ‖c.branch (u-v) o‖^2
    let z : c.Outcome → ℝ := fun o => (D:ℝ)*hit (t o) (c.branch v o)
    have ha (o : c.Outcome) : 0 ≤ a o := sq_nonneg _
    have hz (o : c.Outcome) : 0 ≤ z o := mul_nonneg (Nat.cast_nonneg _) (hit_nonneg ..)
    have all (o : c.Outcome) : ‖leaves (some b) (t o) (c.branch u o) - leaves none (t o) (c.branch v o)‖ ≤
        Real.sqrt (a o) + Real.sqrt (z o) := by
      simpa only [a,z,Real.sqrt_sq (norm_nonneg _),c.sub] using ih o D Q (fit o) _ _
    apply le_of_sq_le_sq _ (by positivity)
    rw [split_distance]
    apply (Finset.sum_le_sum fun o _ => (sq_le_sq₀ (norm_nonneg _) (by positivity)).mpr (all o)).trans
    have cs := Controlled.sum_sqrt_add_sq a z ha hz
    simpa only [a,z,c.total,Real.sqrt_sq (norm_nonneg _),←Finset.mul_sum,hit] using cs

/-- The two worlds can start in different states; the two explicit alignment
costs compare them to the same reference input. Public marks may depend on
prior classical transcript through the tree's continuation. -/
theorem compare_from (t : Tree I) (u v r : State I) (hu : ‖u‖=1) (hv : ‖v‖=1)
    (D Q : ℕ) (fit : Fits t D Q) :
    |score true t u - score false t v| ≤
      ‖u-r‖ + ‖v-r‖ + 2 * Real.sqrt ((D:ℝ)*hit t r) := by
  have one := distance true t D Q fit u r
  have two := distance false t D Q fit v r
  rw [score_eq,score_eq]
  apply (QuantumHybrid.acceptMass_diff_le _ _ _ ((ordinary_norm ..).trans hu) ((ordinary_norm ..).trans hv)).trans
  have triangle := norm_sub_le_norm_sub_add_norm_sub (leaves (some true) t u) (leaves none t r) (leaves (some false) t v)
  rw [norm_sub_rev (leaves none t r)] at triangle
  linarith

theorem compare (t : Tree I) (v : State I) (unit : ‖v‖=1) (D Q : ℕ) (fit : Fits t D Q) :
    |score true t v - score false t v| ≤ 2 * Real.sqrt ((D:ℝ)*hit t v) := by
  simpa only [sub_self,norm_zero,zero_add] using compare_from t v v v unit unit D Q fit

open private QuantumPuncture.loss_at from SecurityProofs.Quantum.Union

/-- Unmonitored exposure uses the ordinary reference query and all the
same shared-environment controls, including simulated decapsulations. -/
def exposure : Tree I → State I → ℝ
  | .done _, _ => 0
  | .gate U t, v => exposure t (U v)
  | .layer l t, v => acceptMass l.marked (l.prepare v) + exposure t (l.reference (l.prepare v))
  | .control c t, v => ∑ o, exposure (t o) (c.branch v o)

theorem exposure_nonneg (t : Tree I) (v : State I) : 0 ≤ exposure t v := by
  induction t generalizing v with
  | done => exact le_rfl
  | gate _ _ ih => exact ih _
  | layer _ _ ih => exact add_nonneg (acceptMass_nonneg ..) (ih _)
  | control _ _ ih => exact Finset.sum_nonneg fun o _ => ih o _

private def referenceAmp : (t : Tree I) → State I → Leaves t → ℂ
  | .done _, v, i => v i
  | .gate U t, v, i => referenceAmp t (U v) i
  | .layer l t, v, i => referenceAmp t (l.reference (l.prepare v)) i
  | .control c t, v, i => referenceAmp (t i.1) (c.branch v i.1) i.2

private def referenceLeaves (t : Tree I) (v : State I) : State (Leaves t) :=
  (WithLp.equiv 2 _).symm (referenceAmp t v)

private theorem split_refDistance (c : Control I) (k : c.Outcome → Tree I) (u v : State I) :
    ‖referenceLeaves (.control c k) u - leaves none (.control c k) v‖^2 =
      ∑ o, ‖referenceLeaves (k o) (c.branch u o) - leaves none (k o) (c.branch v o)‖^2 := by
  simp only [PiLp.norm_sq_eq_of_L2]
  change (∑ i : Sigma (fun o : c.Outcome => Leaves (k o)),
    ‖(referenceLeaves (.control c k) u - leaves none (.control c k) v) i‖^2) = _
  rw [Fintype.sum_sigma]
  rfl

private theorem telescope (t : Tree I) (u v : State I) :
    ‖referenceLeaves t u - leaves none t v‖^2 + hit t v ≤
      ‖u-v‖^2 + 2*(Real.sqrt (exposure t u)*Real.sqrt (hit t v)) := by
  induction t generalizing u v with
  | done => change ‖u-v‖^2 + 0 ≤ ‖u-v‖^2 + 2*(Real.sqrt 0 * Real.sqrt 0); simp
  | gate U t ih =>
    change ‖referenceLeaves t (U u) - leaves none t (U v)‖^2 + hit t (U v) ≤ _
    simpa only [hit,exposure,←map_sub,LinearIsometryEquiv.norm_map] using ih (U u) (U v)
  | layer l t ih =>
    let a := acceptMass l.marked (l.prepare u)
    let b := acceptMass l.marked (l.prepare v)
    let x := exposure t (l.reference (l.prepare u))
    let y := hit t (advance none l v)
    have ha : 0 ≤ a := acceptMass_nonneg ..
    have hb : 0 ≤ b := acceptMass_nonneg ..
    have hx : 0 ≤ x := exposure_nonneg ..
    have hy : 0 ≤ y := hit_nonneg ..
    have localGap : ‖l.reference (l.prepare u) - advance none l v‖^2 + b ≤
        ‖u-v‖^2 + 2*(Real.sqrt a*Real.sqrt b) := by
      simpa only [advance,←map_sub,LinearIsometryEquiv.norm_map] using
        QuantumPuncture.loss_at l.marked (l.prepare u) (l.prepare v)
    have tail := ih (l.reference (l.prepare u)) (advance none l v)
    change _ ≤ ‖l.reference (l.prepare u) - advance none l v‖^2 + 2*(Real.sqrt x*Real.sqrt y) at tail
    have cs := Controlled.sqrt_pair a x b y ha hx hb hy
    rw [Real.sqrt_mul ha,Real.sqrt_mul hx,Real.sqrt_mul (add_nonneg ha hx)] at cs
    change ‖referenceLeaves t (l.reference (l.prepare u)) - leaves none t (advance none l v)‖^2 + (b+y) ≤
      ‖u-v‖^2 + 2*(Real.sqrt (a+x)*Real.sqrt (b+y))
    linarith
  | control c t ih =>
    rw [split_refDistance]
    simp only [hit,exposure,←Finset.sum_add_distrib]
    apply (Finset.sum_le_sum fun o _ => ih o (c.branch u o) (c.branch v o)).trans
    simp only [Finset.sum_add_distrib,←c.sub,c.total,←Finset.mul_sum]
    exact add_le_add_right (mul_le_mul_of_nonneg_left
      (Real.sum_sqrt_mul_sqrt_le (s:=Finset.univ)
        (f:=fun o : c.Outcome => exposure (t o) (c.branch u o))
        (g:=fun o : c.Outcome => hit (t o) (c.branch v o))
        (fun _ => exposure_nonneg ..) (fun _ => hit_nonneg ..)) (by norm_num : (0:ℝ) ≤ 2)) _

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

section Environment
variable {X W Env : Type} [Fintype X] [Fintype W] [Fintype Env] {lanes w : ℕ}
local notation "B" => QuantumParallel.Basis X W lanes w

private def envPerm (mask : Finset (Fin lanes)) (H : Env → X → Word w) : Equiv.Perm (B × Env) where
  toFun := fun (b,e) => (QuantumParallel.permutation mask (H e) b,e)
  invFun := fun (b,e) => ((QuantumParallel.permutation mask (H e)).symm b,e)
  left_inv := by rintro ⟨b,e⟩; simp
  right_inv := by rintro ⟨b,e⟩; simp

/-- A coherent parallel oracle controlled by the database register, leaving
that register unchanged. This is not the classical conditioning of a state:
the database may be in superposition and strongly entangled with the lanes. -/
def envQuery (mask : Finset (Fin lanes)) (H : Env → X → Word w) : Unitary (B × Env) :=
  LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ (envPerm mask H)

def envMarked (S : Finset X) (mask : Finset (Fin lanes)) : Finset (B × Env) :=
  Finset.univ.filter fun b => b.1 ∈ (QuantumParallel.marked S mask : Finset B)

private def slice (v : State (B × Env)) (e : Env) : State B :=
  (WithLp.equiv 2 _).symm fun b => v (b,e)

private theorem slice_keep (S : Finset X) (mask : Finset (Fin lanes)) (v : State (B × Env)) (e : Env) :
    slice (keep (envMarked S mask) v) e = keep (QuantumParallel.marked S mask) (slice v e) := by
  ext b
  simp [slice,keep,envMarked]

private theorem envQuery_slice (mask : Finset (Fin lanes)) (H : Env → X → Word w)
    (v : State (B × Env)) (b : B) (e : Env) :
    envQuery mask H v (b,e) = QuantumParallel.query mask (H e) (slice v e) b := rfl

/-- Pointwise agreement away from the marked addresses in each environment
basis state implies agreement on the *entangled* all-miss subspace. -/
theorem envQuery_agree (S : Finset X) (mask : Finset (Fin lanes)) (H J : Env → X → Word w)
    (agree : ∀ e x, x ∉ S → H e x = J e x) (v : State (B × Env)) :
    envQuery mask H (keep (envMarked S mask) v) = envQuery mask J (keep (envMarked S mask) v) := by
  ext ⟨b,e⟩
  simp only [envQuery_slice,slice_keep]
  exact congrArg (fun q : State B => q b) (QuantumParallel.agree_on_miss S mask (H e) (J e) (agree e) (slice v e))

/-- One entangled public layer costs one round and exactly the active lanes. -/
def envLayer (S : Finset X) (mask : Finset (Fin lanes)) (prepare : Unitary (B × Env))
    (H : Env → X → Word w) (J : Bool → Env → X → Word w)
    (agree : ∀ b e x, x ∉ S → J b e x = H e x) : PublicLayer (B × Env) where
  prepare := prepare
  reference := envQuery mask H
  world b := envQuery mask (J b)
  marked := envMarked S mask
  same b v := envQuery_agree S mask (J b) H (agree b) v
  calls := mask.card

end Environment

section TypedPort
open QuantumDecapInstrument.Sequence (Port)
open private QuantumDecapInstrument.Sequence.update QuantumDecapInstrument.Sequence.fixed
  QuantumDecapInstrument.Sequence.fixed_inv from SecurityProofs.Quantum.DecapCircuit
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]
local notation "DB" => QuantumDecapInstrument.DB X Y

/-- Public reads can override an addressed cell without changing the shared
register handed to later common controls. `none` means use the shared cell. -/
private def portPerm (P : Port X Y Z) (patch : X → Option Y) : Equiv.Perm (Z × DB) where
  toFun := fun (z,db) => (QuantumDecapInstrument.Sequence.update P ((patch (P.address z)).or (db (P.address z))) z,db)
  invFun := fun (z,db) => ((QuantumDecapInstrument.Sequence.update P ((patch (P.address z)).or (db (P.address z)))).symm z,db)
  left_inv := by rintro ⟨z,db⟩; simp only [QuantumDecapInstrument.Sequence.fixed,Equiv.symm_apply_apply]
  right_inv := by rintro ⟨z,db⟩; simp only [QuantumDecapInstrument.Sequence.fixed_inv,Equiv.apply_symm_apply]

def patchedPort (P : Port X Y Z) (patch : X → Option Y) : Unitary (Z × DB) :=
  LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ (portPerm P patch)

private def portMarked (P : Port X Y Z) (S : Finset X) : Finset (Z × DB) :=
  Finset.univ.filter fun a => P.address a.1 ∈ S

theorem patchedPort_off (P : Port X Y Z) (S : Finset X) (patch : X → Option Y)
    (off : ∀ x ∉ S, patch x = none) (v : State (Z × DB)) :
    patchedPort P patch (keep (portMarked P S) v) =
      QuantumDecapInstrument.Sequence.query P (keep (portMarked P S) v) := by
  ext ⟨z,db⟩
  let x := P.address z
  let a := QuantumDecapInstrument.Sequence.update P ((patch x).or (db x))
  let b := QuantumDecapInstrument.Sequence.update P (db x)
  change keep (portMarked P S) v (a.symm z,db) = keep (portMarked P S) v (b.symm z,db)
  by_cases h : x ∈ S
  · have ea : P.address (a.symm z) = x := QuantumDecapInstrument.Sequence.fixed_inv P _ z
    have eb : P.address (b.symm z) = x := QuantumDecapInstrument.Sequence.fixed_inv P _ z
    change (keep (portMarked P S) v) (a.symm z,db) = _
    simp [keep,portMarked,ea,eb,h]
  · have eq : a=b := by simp only [a,b,off x h,Option.none_or]
    rw [eq]

/-- A typed public port of the archive on the same database as `.sim`.
The two worlds may override its returned cells only inside `S`. The reference
op is exactly `Sequence.query`; no fixed-function semantics is imposed. -/
def portLayer (P : Port X Y Z) (S : Finset X) (patch : Bool → X → Option Y)
    (off : ∀ b x, x ∉ S → patch b x = none) : PublicLayer (Z × DB) where
  prepare := LinearIsometryEquiv.refl ℂ _
  reference := QuantumDecapInstrument.Sequence.query P
  world b := patchedPort P (patch b)
  marked := portMarked P S
  same b v := patchedPort_off P S (patch b) (off b) v
  calls := 1

@[simp] theorem portLayer_score (P : Port X Y Z) (S : Finset X) (patch : Bool → X → Option Y)
    (off : ∀ b x, x ∉ S → patch b x = none) (v : State (Z × DB)) (b : Bool) (k : Tree (Z × DB)) :
    score b (.layer (portLayer P S patch off) k) v = score b k (patchedPort P (patch b) v) := rfl

end TypedPort

end
end Frodo.Security.QuantumParallel.Shared
