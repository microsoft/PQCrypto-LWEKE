import SecurityProofs.Quantum.Figure5.SingleUserDecouple
import SecurityProofs.Quantum.MeasuredSimReply

/-! An adaptive simulator reading an ambient ideal noise-expansion table.
The challenge publications and public-oracle reference controls are held fixed;
the only table-dependent operations are genuine measured `.sim` branches. -/
namespace Frodo.Security.Figure5SharedExpansion
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence
open QuantumExtract hiding flat
open Figure5Expansion Figure5MixtureSecurity SHAKEMatrix
open Figure5QuantumSingleUser (seedBad markedSq branch_patch_sq)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 1000000
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
attribute [local instance 2200] Figure5MeasuredCCA.deriveEq
open private Measured.transfer from SecurityProofs.Quantum.ClassicalDecapCoupling
open private Measured.diff_sum from SecurityProofs.Quantum.ClassicalDecapTree
open private Measured.terminal from SecurityProofs.Quantum.ClassicalDecapCoupling

variable {p : Profile} [LinearOrder (Derive p)] {Z : Type} [Fintype Z]

abbrev K (p : Profile) (Z : Type) [Fintype Z] := Ket (Derive p) (Pair p) Z
abbrev Idx (p : Profile) (Z : Type) := Z × DB (Derive p) (Pair p)

private theorem seedMass_card (p : Profile) : (Fintype.card (Seed p) : ℝ)⁻¹ = seedMass p := by
  unfold seedMass
  rw [Figure5ExpansionAtom.byte_card p.seedSEBytes, Nat.cast_pow, Nat.cast_ofNat, one_div]

private def seeds (db : DB (Derive p) (Pair p)) : Finset (Seed p) :=
  (Sparse.live db).image fun x => (db x).elim (Vector.replicate _ 0) Prod.fst

private theorem seen (db : DB (Derive p) (Pair p)) (s : Seed p) :
    MarkedDB.marked (seedBad p s) db ↔ s ∈ seeds db := by
  unfold MarkedDB.marked seeds
  simp only [Finset.mem_image, Sparse.live, Finset.mem_filter, Finset.mem_univ, true_and]
  apply exists_congr; intro x
  cases e : db x with
  | none => simp [e, QuantumExtract.inFiber]
  | some y => simp [e, QuantumExtract.inFiber, seedBad]

/-- Averaging a uniformly random hidden noise seed over a *fixed* reference
state is legitimate even with a coherent superposition of table layouts. -/
theorem mean_marked (q : ℕ) (v : K p Z) (h : Sparse.limited q v) :
    mean (flat (Seed p)) (fun s => markedSq s v) ≤ (q : ℝ) * seedMass p * ‖v‖^2 := by
  have coord (z : Z) (db : DB (Derive p) (Pair p)) :
      mean (flat (Seed p)) (fun s => if MarkedDB.marked (seedBad p s) db then ‖compress v db z‖^2 else 0) =
        seedMass p * (seeds db).card * ‖compress v db z‖^2 := by
    simp only [mean,flat,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,ENNReal.toReal_natCast,seedMass_card,seen]
    rw [←Finset.mul_sum, ←Finset.sum_filter,Finset.filter_mem_eq_inter,Finset.univ_inter,Finset.sum_const,nsmul_eq_mul]
    ring
  have cap (z : Z) (db : DB (Derive p) (Pair p)) :
      seedMass p * (seeds db).card * ‖compress v db z‖^2 ≤ ((q : ℝ) * seedMass p) * ‖compress v db z‖^2 := by
    by_cases hb : (Sparse.live db).card ≤ q
    · have hc : ((seeds db).card : ℝ) ≤ (q : ℝ) := by
        exact_mod_cast (Finset.card_image_le.trans hb : (seeds db).card ≤ q)
      rw [mul_comm (q : ℝ)]
      exact mul_le_mul_of_nonneg_right (mul_le_mul_of_nonneg_left hc (by unfold seedMass; positivity)) (sq_nonneg _)
    · simp [h db z (by omega)]
  simp only [markedSq, mean_sum, coord]
  apply (Finset.sum_le_sum fun z _ => Finset.sum_le_sum fun db _ => cap z db).trans_eq
  simp_rw [←Finset.mul_sum]
  exact congrArg (((q : ℝ) * seedMass p) * ·) (Sequence.compress_weight v)

/-- A common measured instrument; the explicit certificate bounds its increase
in occupied compressed G₂ cells. This includes coherent public lanes, visible
measurements, and first-hit projectors (the hit outcome terminates). -/
structure Control (p : Profile) [LinearOrder (Derive p)] (Z : Type) [Fintype Z] where
  Outcome : Type
  finite : Fintype Outcome
  branch : K p Z → Outcome → K p Z
  sub : ∀ u v o, branch (u-v) o = branch u o - branch v o
  total : ∀ v, letI := finite; (∑ o, ‖branch v o‖^2) = ‖v‖^2
  growth : ℕ
  supports : ∀ q v, Sparse.limited q v → ∀ o, Sparse.limited (q + growth) (branch v o)

instance (c : Control p Z) : Fintype c.Outcome := c.finite

/-- All nonterminal adaptive continuations may use the reply key but not the
extractor's private address. `inspect` is an analysis-only terminal score:
it has no continuation and cannot make the private label visible to a caller. -/
inductive RefTree (p : Profile) [LinearOrder (Derive p)] (Z : Type) [Fintype Z] where
  | done (e : Finset (Idx p Z))
  | control (c : Control p Z) (t : c.Outcome → RefTree p Z)
  | decap (r : Request p (Derive p)) (t : Field p → RefTree p Z)
  | inspect (r : Request p (Derive p)) (mark : Option (Derive p) → Field p → Bool)

/-- Scoring only a terminal outcome means accepting its entire residual state. -/
def inspectEvent (p : Profile) (Z : Type) [Fintype Z] (mark : Bool) : Finset (Idx p Z) :=
  if mark then Finset.univ else ∅

def run (pr : Ietf.Primitives) : RefTree p Z → K p Z → ℝ
  | .done e, v => QROM.acceptMass e v
  | .control c t, v => ∑ o, run pr (t o) (c.branch v o)
  | .decap r t, v => ∑ o : Option (Derive p) × Field p,
      run pr (t o.2) (Measured.branch .sim pr (Measured.eraseSecret r) v o.1 o.2)
  | .inspect r mark, v => ∑ o : Option (Derive p) × Field p,
      QROM.acceptMass (inspectEvent p Z (mark o.1 o.2))
        (Measured.branch .sim pr (Measured.eraseSecret r) v o.1 o.2)

/-- Identical to the run with the untouched `.sim` requests. -/
theorem run_decap_exact (pr : Ietf.Primitives) (r : Request p (Derive p)) (t : Field p → RefTree p Z) (v : K p Z) :
    run pr (.decap r t) v = ∑ o : Option (Derive p) × Field p,
      run pr (t o.2) (Measured.branch .sim pr r v o.1 o.2) := by
  simp only [run, Measured.sim_branch_erase]

/-- The terminal score is computed with genuine `.sim` branches and the
untouched request. The private index is used only after execution stops. -/
theorem run_inspect_exact (pr : Ietf.Primitives) (r : Request p (Derive p))
    (mark : Option (Derive p) → Field p → Bool) (v : K p Z) :
    run pr (.inspect r mark) v = ∑ o : Option (Derive p) × Field p,
      QROM.acceptMass (inspectEvent p Z (mark o.1 o.2))
        (Measured.branch .sim pr r v o.1 o.2) := by
  simp only [run, Measured.sim_branch_erase]

/-- Static budgets: number of further compressed-cell touches and decaps.
Each applied simulator uses one of each, even on cross-user requests and when
its result is scored by a terminal inspection rather than sent to the caller. -/
def Fits : RefTree p Z → ℕ → ℕ → Prop
  | .done _, _, _ => True
  | .control c t, a, d => c.growth ≤ a ∧ ∀ o, Fits (t o) (a-c.growth) d
  | .decap _ t, a, d => 0 < a ∧ 0 < d ∧ ∀ k, Fits (t k) (a-1) (d-1)
  | .inspect _ _, a, d => 0 < a ∧ 0 < d

theorem run_bounds (pr : Ietf.Primitives) (t : RefTree p Z) (v : K p Z) :
    0 ≤ run pr t v ∧ run pr t v ≤ ‖v‖^2 := by
  induction t generalizing v with
  | done E => exact Measured.run_bounds .sim pr (.done E) v
  | control c t ih =>
    exact ⟨Finset.sum_nonneg (fun o _ => (ih o _).1),
      (Finset.sum_le_sum fun o _ => (ih o _).2).trans_eq (c.total v)⟩
  | decap r t ih =>
    exact ⟨Finset.sum_nonneg (fun o _ => (ih o.2 _).1),
      (Finset.sum_le_sum fun o _ => (ih o.2 _).2).trans_eq (Measured.branch_total ..)⟩
  | inspect r mark =>
    let w (o : Option (Derive p) × Field p) :=
      Measured.branch .sim pr (Measured.eraseSecret r) v o.1 o.2
    have h (o : Option (Derive p) × Field p) :=
      Measured.run_bounds .sim pr (.done (inspectEvent p Z (mark o.1 o.2))) (w o)
    exact ⟨Finset.sum_nonneg (fun o _ => (h o).1),
      (Finset.sum_le_sum fun o _ => (h o).2).trans_eq (Measured.branch_total ..)⟩

theorem run_diff (pr : Ietf.Primitives) (t : RefTree p Z) (u v : K p Z) :
    |run pr t u - run pr t v| ≤ (‖u‖ + ‖v‖)*‖u-v‖ := by
  induction t generalizing u v with
  | done E => exact Measured.run_diff .sim pr (.done E) u v
  | control c t ih =>
    apply Measured.transfer (c.branch u) (c.branch v) _ _ _ _ _
      (norm_nonneg _) (norm_nonneg _) (norm_nonneg _) (c.total u) (c.total v) _ (fun o => ih o ..)
    simp_rw [←c.sub, c.total]; exact le_rfl
  | decap r t ih =>
    let w := fun (w : K p Z) (o : Option (Derive p) × Field p) =>
      Measured.branch .sim pr (Measured.eraseSecret r) w o.1 o.2
    apply Measured.transfer (w u) (w v) _ _ _ _ _
      (norm_nonneg _) (norm_nonneg _) (norm_nonneg _) (Measured.branch_total ..) (Measured.branch_total ..)
      _ (fun o => ih o.2 ..)
    simp only [w, ←Measured.branch_sub, Measured.branch_total, le_refl]
  | inspect r mark =>
    let w := fun (w : K p Z) (o : Option (Derive p) × Field p) =>
      Measured.branch .sim pr (Measured.eraseSecret r) w o.1 o.2
    let E := fun (o : Option (Derive p) × Field p) => inspectEvent p Z (mark o.1 o.2)
    change |(∑ o, QROM.acceptMass (E o) (w u o)) - ∑ o, QROM.acceptMass (E o) (w v o)| ≤ _
    have hterm (o : Option (Derive p) × Field p) :
        |QROM.acceptMass (E o) (w u o) - QROM.acceptMass (E o) (w v o)| ≤
          (‖w u o‖ + ‖w v o‖) * ‖w u o - w v o‖ :=
      @Measured.terminal (Idx p Z) inferInstance (E o) (w u o) (w v o)
    apply Measured.transfer (w u) (w v) _ _ _ _ _
      (norm_nonneg _) (norm_nonneg _) (norm_nonneg _) (Measured.branch_total ..) (Measured.branch_total ..)
      _ hterm
    simp only [w, ←Measured.branch_sub, Measured.branch_total, le_refl]

/-- Compare the exact joint instrument, retaining the private extraction label
only as an internal outcome. A terminal scorer can use it. The current state
is seed-blind, and even later seed-dependent score functions are permitted. -/
theorem localMean_outcome (base : Ietf.Primitives) (T : Table p) (T' : Seed p → Table p)
    (off : ∀ s x, x ≠ s → T' s .enc x = T .enc x)
    (r : Request p (Derive p)) (v : K p Z) (q : ℕ) (hq : Sparse.limited q v)
    (k : Seed p → (Option (Derive p) × Field p) → RefTree p Z) :
    let a := fun s (o : Option (Derive p) × Field p) =>
      Measured.branch .sim (primitives p base (T' s)) r v o.1 o.2
    let b := fun (o : Option (Derive p) × Field p) => Measured.branch .sim (primitives p base T) r v o.1 o.2
    mean (flat (Seed p)) (fun s =>
      |(∑ o, run (primitives p base (T' s)) (k s o) (a s o)) -
       (∑ o, run (primitives p base (T' s)) (k s o) (b o))|) ≤
      2 * Real.sqrt ((12*(q : ℝ)+16)*seedMass p) * ‖v‖^2 := by
  intro a b
  let μ := flat (Seed p)
  let energy := fun s : Seed p => ∑ o, ‖a s o - b o‖^2
  have nn (s : Seed p) : 0 ≤ energy s := Finset.sum_nonneg fun _ _ => sq_nonneg _
  have point (s : Seed p) := Measured.transfer (a s) b
    (fun o => run (primitives p base (T' s)) (k s o) (a s o))
    (fun o => run (primitives p base (T' s)) (k s o) (b o))
    ‖v‖ ‖v‖ (Real.sqrt (energy s)) (norm_nonneg _) (norm_nonneg _) (Real.sqrt_nonneg _)
    (Measured.branch_total ..) (Measured.branch_total ..)
    (le_of_eq (Real.sq_sqrt (nn s)).symm) (fun o => run_diff ..)
  have avg : mean μ energy ≤ (((12*(q : ℝ)+16)*seedMass p) * ‖v‖^2) := by
    have H := mean_mono μ (fun s _ => branch_patch_sq base (T' s) T s (off s) r v)
    change mean μ energy ≤ _ at H
    rw [mean_add,mean_scale,const_mean] at H
    have h12 : 12 * mean μ (fun s => markedSq s v) ≤ 12 * ((q : ℝ)*seedMass p*‖v‖^2) :=
      mul_le_mul_of_nonneg_left (mean_marked (p:=p) (Z:=Z) q v hq) (by norm_num)
    linarith only [H,h12]
  apply (mean_mono μ (fun s _ => point s)).trans
  rw [mean_scale]
  have hs := (mean_sqrt μ energy nn).trans (Real.sqrt_le_sqrt avg)
  rw [Real.sqrt_mul (by unfold seedMass; positivity), Real.sqrt_sq (norm_nonneg _)] at hs
  exact (mul_le_mul_of_nonneg_left hs (by positivity)).trans_eq (by ring)

/-- Backward-compatible key-only continuation form. -/
theorem localMean (base : Ietf.Primitives) (T : Table p) (T' : Seed p → Table p)
    (off : ∀ s x, x ≠ s → T' s .enc x = T .enc x)
    (r : Request p (Derive p)) (v : K p Z) (q : ℕ) (hq : Sparse.limited q v)
    (k : Seed p → Field p → RefTree p Z) :
    let a := fun s (o : Option (Derive p) × Field p) =>
      Measured.branch .sim (primitives p base (T' s)) r v o.1 o.2
    let b := fun (o : Option (Derive p) × Field p) => Measured.branch .sim (primitives p base T) r v o.1 o.2
    mean (flat (Seed p)) (fun s =>
      |(∑ o, run (primitives p base (T' s)) (k s o.2) (a s o)) -
       (∑ o, run (primitives p base (T' s)) (k s o.2) (b o))|) ≤
      2 * Real.sqrt ((12*(q : ℝ)+16)*seedMass p) * ‖v‖^2 :=
  localMean_outcome base T T' off r v q hq (fun s o => k s o.2)

/-- Table patch at any single hidden uniform encryption seed. No conditioning
on execution histories: the induction uses the (unpatched) reference branch,
including both the publicly observed keys and the unobserved extraction result. -/
theorem adaptive_one (base : Ietf.Primitives) (T : Table p) (T' : Seed p → Table p)
    (off : ∀ s x, x ≠ s → T' s .enc x = T .enc x)
    (t : RefTree p Z) (v : K p Z) (q a d M : ℕ) (fit : Fits t a d)
    (small : Sparse.limited q v) (cap : q + a ≤ M) :
    mean (flat (Seed p)) (fun s => |run (primitives p base (T' s)) t v - run (primitives p base T) t v|) ≤
      (d : ℝ) * (2 * Real.sqrt ((12*(M : ℝ)+16)*seedMass p)) * ‖v‖^2 := by
  let μ := flat (Seed p)
  let C := 2 * Real.sqrt ((12*(M : ℝ)+16)*seedMass p)
  change mean μ _ ≤ (d : ℝ)*C*‖v‖^2
  induction t generalizing v q a d with
  | done E => simp only [run,sub_self,abs_zero,const_mean]; dsimp [C]; positivity
  | control c t ih =>
    simp only [run]
    apply (mean_mono μ (fun _ _ => Measured.diff_sum _ _)).trans
    rw [mean_sum]
    apply (Finset.sum_le_sum (fun o _ => ih o (c.branch v o) (q+c.growth) (a-c.growth) d (fit.2 o)
      (c.supports q v small o) (by have := fit.1; omega))).trans_eq
    rw [←Finset.mul_sum,c.total]
  | decap r t ih =>
    obtain ⟨posa,posd,tail⟩ := fit
    let ref := fun o : Option (Derive p) × Field p =>
      Measured.branch .sim (primitives p base T) (Measured.eraseSecret r) v o.1 o.2
    let f := fun s => ∑ o : Option (Derive p) × Field p,
      run (primitives p base (T' s)) (t o.2)
        (Measured.branch .sim (primitives p base (T' s)) (Measured.eraseSecret r) v o.1 o.2)
    let g := fun s => ∑ o : Option (Derive p) × Field p,
      run (primitives p base (T' s)) (t o.2) (ref o)
    let h := ∑ o : Option (Derive p) × Field p, run (primitives p base T) (t o.2) (ref o)
    change mean μ (fun s => |f s - h|) ≤ _
    apply (mean_mono μ (fun s _ => abs_sub_le (f s) (g s) h)).trans
    rw [mean_add]
    have first : mean μ (fun s => |f s-g s|) ≤ C*‖v‖^2 :=
      localMean base T T' off (Measured.eraseSecret r) v M
        (Sparse.mono v small (by omega)) (fun _ => t)
    have last : mean μ (fun s => |g s-h|) ≤ ((d-1:ℕ):ℝ)*C*‖v‖^2 := by
      apply (mean_mono μ (fun _ _ => Measured.diff_sum _ _)).trans
      rw [mean_sum]
      apply (Finset.sum_le_sum (fun o _ => ih o.2 (ref o) (q+1) (a-1) (d-1) (tail o.2)
        (Sparse.simulate _ _ _ _ _ q small) (by omega))).trans_eq
      rw [←Finset.mul_sum,show (∑ o, ‖ref o‖^2)=‖v‖^2 from Measured.branch_total ..]
    apply (add_le_add first last).trans_eq
    rw [Nat.cast_sub (Nat.succ_le_of_lt posd),Nat.cast_one]
    ring
  | inspect r mark =>
    obtain ⟨_,posd⟩ := fit
    let k := fun (_ : Seed p) (o : Option (Derive p) × Field p) =>
      RefTree.done (p:=p) (Z:=Z) (inspectEvent p Z (mark o.1 o.2))
    have one := localMean_outcome base T T' off (Measured.eraseSecret r) v M
      (Sparse.mono v small (by omega)) k
    change mean μ (fun s => |run (primitives p base (T' s)) (.inspect r mark) v -
      run (primitives p base T) (.inspect r mark) v|) ≤ _
    have oner : mean μ (fun s => |run (primitives p base (T' s)) (.inspect r mark) v -
        run (primitives p base T) (.inspect r mark) v|) ≤ C * ‖v‖^2 := one
    have hd : (1:ℝ) ≤ (d:ℝ) := by exact_mod_cast (Nat.succ_le_of_lt posd)
    calc
      _ ≤ C * ‖v‖^2 := oner
      _ = 1 * (C * ‖v‖^2) := (one_mul _).symm
      _ ≤ (d:ℝ) * (C * ‖v‖^2) := mul_le_mul_of_nonneg_right hd (by dsimp only [C]; positivity)
      _ = _ := (mul_assoc ..).symm

end
end Frodo.Security.Figure5SharedExpansion
