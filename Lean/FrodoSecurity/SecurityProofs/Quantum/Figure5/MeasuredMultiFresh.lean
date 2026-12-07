import SecurityProofs.Quantum.Figure5.MeasuredMultiSource
import SecurityProofs.Quantum.Figure5.MeasuredMultiParallel
import SecurityProofs.Quantum.Figure5.AdaptiveLooseCell
import SecurityProofs.Quantum.Figure5.MeasuredCompileLocal
import SecurityProofs.Quantum.MeasuredScale

/-! Adaptive issuance on a single shared oracle. The honest read is factored
as a private projection in the ordinary basis; the alternative samples the
answer independently and plants its compressed-cell frame. Every later
operation, including other receivers' decapsulations, uses that very ket. -/
namespace Frodo.Security.Figure5MeasuredMulti
open Frodo Games Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open Figure5MixtureSecurity Figure5Expansion QuantumDecapInstrument.Sequence QuantumChallengeCell
open Figure5MeasuredCCA (Work Setup liftGate liftPort challengePort visibleEvent fresh publication targetAddress request)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option linter.unusedSectionVars false
set_option maxRecDepth 6800
set_option maxHeartbeats 200000
set_option synthInstance.maxSize 3000
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)] {u cap : ℕ}
local instance (priority := 2100) orderedDeriveEq (p : Profile) [o : LinearOrder (Derive p)] :
    DecidableEq (Derive p) := o.toDecidableEq

abbrev IssuanceState (p : Profile) (Z : Type) [Fintype Z] := Ket (Derive p) (Pair p) (Work p Z)
abbrev Draw (p : Profile) (u cap : ℕ) := Fin u → Fin cap → PMF (SlotCoins p)

def honestRead (a : Derive p) (y : Pair p) (v : IssuanceState p Z) : IssuanceState p Z :=
  selectOutcome a y v

def framedRead (a : Derive p) (y : Pair p) (v : IssuanceState p Z) : IssuanceState p Z :=
  Sparse.asCompressed (X:=Derive p) (Y:=Pair p) (Z:=Work p Z)
    (sampleFrame a y (Sparse.asCompressed (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) v))

open private Figure5MeasuredMulti.forSlot Figure5MeasuredMulti.resetGate
  from SecurityProofs.Quantum.Figure5.MeasuredMulti

/-- The first switch chooses the honest observation or the independently
sampled frame; the second is Figure 5's real versus random return key.
All other operations and the per-receiver exclusion history are unchanged. -/
def issueRun (plant : Bool) (draw : Draw p u cap) (pr : Ietf.Primitives)
    (cfg : Config p u cap) (real : Bool) : Program p Z u → History p u cap → IssuanceState p Z → ℝ
  | .done E,_,v => QROM.acceptMass (visibleEvent E) v
  | .abort,_,_ => 0
  | .gate U t,hist,v => issueRun plant draw pr cfg real t hist (compute (liftGate U) v)
  | .g1 P t,hist,v => issueRun plant draw pr cfg real t hist (compute (liftGate (fixedQuery P cfg.g)) v)
  | .g2 P t,hist,v => issueRun plant draw pr cfg real t hist (Sequence.query (liftPort P) v)
  | .finalHash P t,hist,v => issueRun plant draw pr cfg real t hist (compute (liftGate (fixedQuery P cfg.f)) v)
  | .observe L t,hist,v => ∑ o : Work p Z, issueRun plant draw pr cfg real (t o.2) hist
      (Measured.visible (fun w => (none,L w.2)) v o)
  | .challenge j t,hist,v =>
    if room : (hist.entries j).length < cap then
      mean (draw j ⟨(hist.entries j).length,room⟩) fun coins => ∑ y : Pair p,
        let row := Figure5MeasuredMulti.forSlot (cfg.keys j) cfg.g cfg.f coins
        let e := publication pr row real y
        issueRun plant draw pr cfg real (t e) (hist.record j e.1 room)
          ((if plant then framedRead else honestRead) (targetAddress row) y v)
    else 0
  | .decap j ct t,hist,v =>
    if ct ∈ hist.entries j then issueRun plant draw pr cfg real (t none) hist v
    else ∑ o : Option (Derive p) × Field p, issueRun plant draw pr cfg real (t (some o.2)) hist
      (Measured.branch .sim pr (request (cfg.receiver j) ct) v o.1 o.2)

private def Blank (v : IssuanceState p Z) : Prop := ∀ j : Pair p, ∀ z db, v ((some j,z),db)=0

private theorem blank_init (w : State Z) : Blank (uniformTable (fresh (p:=p) w)) := by
  intro j z db
  simp [uniformTable,QuantumExtract.tensor,Figure5MeasuredCCA.fresh]

open private Sequence.atTable Sequence.update from SecurityProofs.Quantum.DecapCircuit

private theorem blank_gate (U : Unitary Z) (v : IssuanceState p Z) (b : Blank v) :
    Blank (compute (liftGate U) v) := by
  intro i z db
  change liftGate U (Sequence.atTable v db) (some i,z) = 0
  rw [liftGate,QuantumChallengeCell.act_apply]
  have zero : (WithLp.equiv 2 _).symm (fun j => Sequence.atTable v db (some i,j)) = 0 := by
    ext j; exact b i j db
  rw [zero,map_zero]; rfl

private theorem blank_read (P : Port (Derive p) (Pair p) Z) (v : IssuanceState p Z) (b : Blank v) :
    Blank (Sequence.query (liftPort P) v) := by
  intro i z db
  change v (((Sequence.update (liftPort P) (db (P.address z))).symm (some i,z)),db)=0
  cases e : db (P.address z) with
  | none => exact b i z db
  | some y => exact b i ((P.write y).symm z) db

private theorem blank_visible (L : Work p Z → Work p Z) (o : Work p Z) (v : IssuanceState p Z)
    (b : Blank v) : Blank (Measured.visible L v o) := by
  intro i z db
  simp only [Measured.visible,WithLp.equiv_symm_apply,PiLp.toLp_apply]
  split
  · exact b i z db
  · rfl

private theorem blank_decap (pr : Ietf.Primitives) (r : Request p (Derive p))
    (v : IssuanceState p Z) (b : Blank v) (o : Option (Derive p) × Field p) :
    Blank (Measured.branch .sim pr r v o.1 o.2) := by
  intro i z db
  have e := MeasNoRecord.projected_coordinate pr r v (0 : IssuanceState p Z) (some i,z) (some i,z)
    (fun d => (b i z d).trans (by rfl)) o.1 db
  change (if o.2 = Measured.key .sim pr r o.1 db then Measured.projected pr r v o.1 ((some i,z),db) else 0) = 0
  rw [e,MeasNoRecord.projected_zero]; simp

private theorem blank_honest (a : Derive p) (y : Pair p) (v : IssuanceState p Z)
    (b : Blank v) : Blank (honestRead a y v) := by
  intro i z db
  simp only [honestRead,selectOutcome,WithLp.equiv_symm_apply,PiLp.toLp_apply]
  split
  · exact b i z db
  · rfl

/-- Branch `some y` of the actual read-measure-uncompute block. The same
coordinate is projected on the existing ordinary table; no new table is
sampled and an absent cell still rejects in the surrounding controller. -/
private theorem actual_read_branch (row : Setup p) (w o : Z) (y : Pair p)
    (v : IssuanceState p Z) (b : Blank v) :
    compute (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) (Figure5MeasuredMulti.resetGate (Z:=Z) row y)
      (Measured.visible (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) (fun s : Work p Z => (s.1,w))
        (Sequence.query (X:=Derive p) (Y:=Pair p) (Z:=Work p Z)
          (challengePort (p:=p) (Z:=Z) (targetAddress row)) v) (some y,o)) =
      if w=o then honestRead (p:=p) (Z:=Z) (targetAddress row) y v else 0 := by
  ext ⟨⟨i,z⟩,db⟩
  let a := targetAddress row
  let sy := Equiv.swap (none : Option (Pair p)) (some y)
  let after := Sequence.query (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) (challengePort (p:=p) (Z:=Z) a) v
  have reset (s : IssuanceState p Z) :
      compute (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) (Figure5MeasuredMulti.resetGate (Z:=Z) row y) s ((i,z),db) = s ((sy.symm i,z),db) := rfl
  rw [reset]
  simp only [Measured.visible,WithLp.equiv_symm_apply,PiLp.toLp_apply,Prod.mk.injEq,Prod.fst,Prod.snd]
  have equiv : sy.symm i = some y ↔ i = none := by
    rw [Equiv.symm_apply_eq]; simp [sy]
  simp only [equiv]
  by_cases h : w=o
  · rw [if_pos h]
    simp only [honestRead,selectOutcome,WithLp.equiv_symm_apply,PiLp.toLp_apply]
    by_cases hi : i=none
    · subst i
      have es : sy.symm none=some y := by simp [sy]
      rw [if_pos ⟨rfl,h⟩,es]
      change v (((Sequence.update (challengePort (p:=p) (Z:=Z) a) (db a)).symm (some y,z)),db) = _
      cases e : db a with
      | none => rw [if_neg (by simp : ¬(none : Option (Pair p)) = some y)]; exact b y z db
      | some x =>
        by_cases same : x=y
        · subst x; rw [if_pos rfl]
          change v (((Equiv.swap none (some y)).symm (some y),z),db) = v ((none,z),db)
          rw [Equiv.symm_swap,Equiv.swap_apply_right]
        · rw [if_neg (fun eq => same (Option.some.inj eq))]
          change v (((Equiv.swap none (some x)).symm (some y),z),db) = 0
          rw [Equiv.symm_swap,Equiv.swap_apply_of_ne_of_ne (by simp) (by simpa using Ne.symm same)]
          exact b y z db
    · rw [if_neg (fun e => hi e.1)]
      have z0 : v ((i,z),db)=0 := by cases i with | none => contradiction | some j => exact b j z db
      rw [z0,ite_self]
  · rw [if_neg h,if_neg (fun e => h e.2)]
    rfl

/-- The distribution concentrated on each slot's existing private tape value. -/
def fixedDraw (t : Tape p u cap) : Draw p u cap := fun j i => PMF.pure (t j i)

open private Figure5QuantumCPA.mean_pure from SecurityProofs.Quantum.Figure5.QuantumRecovery

/-- Identifies the honest challenge kernel with the actual read/measure/reset
block in the simulated Figure 5 game, at every legally reached challenge. -/
theorem issueRun_fixed (pr : Ietf.Primitives) (cfg : Config p u cap) (real : Bool) (w : Z)
    (P : Program p Z u) (hist : History p u cap) (v : IssuanceState p Z) (blank : Blank v) :
    Measured.run .sim pr (lower pr cfg real w P hist) v = issueRun false (fixedDraw cfg.tape) pr cfg real P hist v := by
  induction P generalizing v hist with
  | done E => rw [lower.eq_1,Measured.run.eq_1,issueRun.eq_1]
  | abort => rw [lower.eq_2,Measured.run.eq_1,issueRun.eq_2]; exact Finset.sum_empty
  | gate U _ ih =>
    simp only [lower,issueRun,Measured.run]
    exact ih _ _ (blank_gate U v blank)
  | g1 P _ ih =>
    simp only [lower,issueRun,Measured.run]
    exact ih _ _ (blank_gate (fixedQuery P cfg.g) v blank)
  | finalHash P _ ih =>
    simp only [lower,issueRun,Measured.run]
    exact ih _ _ (blank_gate (fixedQuery P cfg.f) v blank)
  | g2 P t ih =>
    simp only [lower,issueRun,Measured.run]
    exact ih _ _ (blank_read _ _ blank)
  | observe L t ih =>
    simp only [lower,issueRun,Measured.run]
    exact Finset.sum_congr rfl fun o _ => ih o.2 _ _ (blank_visible _ _ _ blank)
  | decap j ct t ih =>
    by_cases refused : ct ∈ hist.entries j
    · simp only [lower,issueRun,ite_eq_left refused]
      exact ih none _ _ blank
    · simp only [lower,issueRun,ite_eq_right refused,Measured.run]
      exact Finset.sum_congr rfl fun o _ => ih (some o.2) _ _ (blank_decap _ _ _ blank _)
  | challenge j t ih =>
    by_cases room : (hist.entries j).length < cap
    · have zero (s : Tree p Z) : Measured.run .sim pr s 0 = 0 := by
        simpa only [zero_smul,norm_zero,zero_pow two_ne_zero,zero_mul] using
          Measured.run_smul (X:=Derive p) (Z:=Work p Z) .sim pr s 0 (0 : IssuanceState p Z)
      simp only [lower,issueRun,dite_eq_left room,fixedDraw,Figure5QuantumCPA.mean_pure,Config.slot,
        Measured.run,Fintype.sum_prod_type,Fintype.sum_option]
      simp only [Measured.run,QROM.acceptMass,Finset.sum_empty,Finset.sum_const_zero,zero_add,
        actual_read_branch _ _ _ _ _ blank,apply_ite,zero,Finset.sum_ite_eq,Finset.mem_univ,ite_true]
      apply Finset.sum_congr rfl; intro y₁ _
      apply Finset.sum_congr rfl; intro y₂ _
      exact ih _ _ _ (blank_honest _ _ _ blank)
    · simp only [lower,issueRun,dite_eq_right room,Measured.run,QROM.acceptMass,Finset.sum_empty]

/-- At each actually issued challenge draw independent uniform coins. -/
def freshDraw : Draw p u cap := fun _ _ => SHAKEMatrix.flat (SlotCoins p)

open private Figure5MeasuredMulti.record_mono Figure5MeasuredMulti.mean_read Figure5MeasuredMulti.mean_curry
  from SecurityProofs.Quantum.Figure5.MeasuredMultiSource

private theorem issueRun_agrees (plant : Bool) (pr : Ietf.Primitives) (cfg : Config p u cap) (real : Bool)
    (P : Program p Z u) (hist : History p u cap) (v : IssuanceState p Z)
    (s t : Draw p u cap) (agree : ∀ j i, (hist.entries j).length ≤ i.val → s j i = t j i) :
    issueRun plant s pr cfg real P hist v = issueRun plant t pr cfg real P hist v := by
  induction P generalizing v hist with
  | done | abort => rfl
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => exact ih _ _ agree
  | observe L k ih => exact Finset.sum_congr rfl fun o _ => ih o.2 _ _ agree
  | decap j ct k ih =>
    by_cases refused : ct ∈ hist.entries j
    · simp only [issueRun,ite_eq_left refused]; exact ih none _ _ agree
    · simp only [issueRun,ite_eq_right refused]
      exact Finset.sum_congr rfl fun o _ => ih (some o.2) _ _ agree
  | challenge j k ih =>
    by_cases room : (hist.entries j).length < cap
    · simp only [issueRun,dite_eq_left room]
      rw [agree j ⟨(hist.entries j).length,room⟩ le_rfl]
      apply congrArg (mean _); funext coins
      apply Finset.sum_congr rfl; intro y _
      apply ih
      exact fun i l later => agree i l ((Figure5MeasuredMulti.record_mono hist j i _ room).trans later)
    · simp only [issueRun,dite_eq_right room]

private abbrev SlotAddress (u cap : ℕ) := Fin u × Fin cap
private abbrev FlatCoins (p : Profile) (u cap : ℕ) := SlotAddress u cap → SlotCoins p

/-- Deferred sampling is exact for the simulation as well as for the honest
controller: issued coordinates are consumed even when users interleave. -/
theorem issueRun_defer (plant : Bool) (pr : Ietf.Primitives) (cfg : Config p u cap) (real : Bool)
    (P : Program p Z u) (hist : History p u cap) (v : IssuanceState p Z) :
    mean (SHAKEMatrix.flat (Tape p u cap)) (fun tape => issueRun plant (fixedDraw tape) pr cfg real P hist v) =
      issueRun plant freshDraw pr cfg real P hist v := by
  rw [Figure5MeasuredMulti.mean_curry]
  induction P generalizing v hist with
  | done | abort => rw [show issueRun plant freshDraw pr cfg real _ hist v = _ from rfl]; simp only [issueRun,const_mean]
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => exact ih _ _
  | observe L k ih =>
    simp only [issueRun,mean_sum]
    exact Finset.sum_congr rfl fun o _ => ih o.2 _ _
  | decap j ct k ih =>
    by_cases refused : ct ∈ hist.entries j
    · simp only [issueRun,ite_eq_left refused]; exact ih none _ _
    · simp only [issueRun,ite_eq_right refused,mean_sum]
      exact Finset.sum_congr rfl fun o _ => ih (some o.2) _ _
  | challenge j k ih =>
    by_cases room : (hist.entries j).length < cap
    · simp only [issueRun,dite_eq_left room,fixedDraw,Figure5QuantumCPA.mean_pure,freshDraw]
      let x : SlotAddress u cap := (j,⟨(hist.entries j).length,room⟩)
      let T := fun (ts : FlatCoins p u cap) coins => ∑ y : Pair p,
        let row := Figure5MeasuredMulti.forSlot (cfg.keys j) cfg.g cfg.f coins
        let e := publication pr row real y
        issueRun plant (fixedDraw (fun i l => ts (i,l))) pr cfg real (k e) (hist.record j e.1 room)
          ((if plant then framedRead else honestRead) (targetAddress row) y v)
      change mean (SHAKEMatrix.flat (FlatCoins p u cap)) (fun ts => T ts (ts x)) = _
      rw [Figure5MeasuredMulti.mean_read x T]
      apply congrArg (mean _); funext coins
      simp only [T,mean_sum]
      apply Finset.sum_congr rfl; intro y _
      refine Eq.trans (congrArg (mean _) (funext fun ts => ?_)) (ih _ _ _)
      apply issueRun_agrees
      intro i l later
      apply congrArg PMF.pure
      apply Function.update_of_ne
      intro eq
      have ju : i = j := congrArg Prod.fst eq
      have slot : l.val = (hist.entries j).length := congrArg (fun t : SlotAddress u cap => t.2.val) eq
      subst i
      rw [Hist.record_self,List.length_cons] at later
      omega
    · simp only [issueRun,dite_eq_right room,const_mean]

open private QuantumDecapInstrument.Measured.transfer QuantumDecapInstrument.Measured.terminal
  from SecurityProofs.Quantum.ClassicalDecapCoupling
open private QuantumDecapInstrument.Measured.diff_sum from SecurityProofs.Quantum.ClassicalDecapTree
open private QuantumChallengeCell.frame_total from SecurityProofs.Quantum.ChallengeFramed

private def normSqWith {I : Type} (fi : Fintype I) (v : State I) : ℝ := letI := fi; ‖v‖^2

private def tableFintype {X Y W : Type} [Fintype X] [Fintype Y] [Fintype W] :
    Fintype (W × QuantumChallengeCell.DB X Y) :=
  @instFintypeProd W (QuantumChallengeCell.DB X Y) inferInstance
    (@Pi.instFintype X (fun _ => Option Y) (fun a b => Classical.propDecidable (a=b))
      inferInstance (fun _ => inferInstance))

private theorem frame_total_with {X Y W : Type} [Fintype X] [Fintype Y] [Nonempty Y] [Fintype W]
    (a : X) (v : State (W × QuantumChallengeCell.DB X Y)) (fi : Fintype (W × QuantumChallengeCell.DB X Y)) :
    (∑ y, normSqWith fi (sampleFrame a y v)) = normSqWith fi v := by
  rw [show fi = tableFintype from Subsingleton.elim _ _]
  exact QuantumChallengeCell.frame_total (X:=X) (Y:=Y) (Z:=W) a v

private theorem read_total_le (a : Derive p) (plant : Bool) (v : IssuanceState p Z) :
    (∑ y : Pair p, ‖(if plant then framedRead else honestRead) a y v‖^2) ≤ ‖v‖^2 := by
  cases plant
  · simp only [Bool.false_eq_true,ite_false,honestRead,
      PiLp.norm_sq_eq_of_L2 (fun _ : Work p Z × (Derive p → Option (Pair p)) => ℂ)]
    rw [Finset.sum_comm]
    apply Finset.sum_le_sum; intro ⟨z,db⟩ _
    cases eq : db a with
    | none => simp [selectOutcome,eq]
    | some y => simp [selectOutcome,eq,apply_ite]
  · let C := fun v : IssuanceState p Z => Sparse.asCompressed (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) v
    have cn (u : IssuanceState p Z) : ‖C u‖ = ‖u‖ := Sparse.compressed_norm (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) u
    change (∑ y, ‖C (sampleFrame a y (C v))‖^2) ≤ ‖v‖^2
    calc
      _ = ∑ y, ‖sampleFrame a y (C v)‖^2 := Finset.sum_congr rfl (fun y _ => congrArg (·^2) (cn _))
      _ = ‖C v‖^2 := frame_total_with (X:=Derive p) (Y:=Pair p) (W:=Work p Z) a (C v) inferInstance
      _ ≤ ‖v‖^2 := (congrArg (·^2) (cn v)).le

private theorem sample_sub {X Y W : Type} [Fintype X] [Fintype Y] [Nonempty Y] [Fintype W]
    (a : X) (y : Y) (s t : State (W × QuantumChallengeCell.DB X Y)) :
    sampleFrame a y (s-t) = sampleFrame a y s - sampleFrame a y t := by
  change QuantumChallengeCell.amplitude Y • frame a y (s-t) = _
  rw [(frame (Z:=W) a y).map_sub,smul_sub]
  rfl

private theorem read_sub (a : Derive p) (y : Pair p) (plant : Bool) (v w : IssuanceState p Z) :
    (if plant then framedRead else honestRead) a y (v-w) =
      (if plant then framedRead else honestRead) a y v - (if plant then framedRead else honestRead) a y w := by
  cases plant
  · ext ⟨z,db⟩; by_cases eq : db a = some y <;> simp [honestRead,selectOutcome,eq]
  · let C := fun v : IssuanceState p Z => Sparse.asCompressed (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) v
    have sub (a b : IssuanceState p Z) : C (a-b) = C a - C b := Figure5MeasuredCompiler.change_sub_ket a b
    change C (sampleFrame a y (C (v-w))) = C (sampleFrame a y (C v)) - C (sampleFrame a y (C w))
    calc
      _ = C (sampleFrame a y (C v-C w)) := congrArg (fun t => C (sampleFrame a y t)) (sub v w)
      _ = C (sampleFrame a y (C v) - sampleFrame a y (C w)) := congrArg C (sample_sub a y (C v) (C w))
      _ = _ := sub _ _

private theorem transfer_le {B E : Type} [Fintype B] [NormedAddCommGroup E]
    (v w : E) (c : E → B → E) (f : B → E → ℝ)
    (total : ∀ v, (∑ b, ‖c v b‖^2) ≤ ‖v‖^2) (sub : ∀ b, c (v-w) b = c v b-c w b)
    (stable : ∀ b, |f b (c v b)-f b (c w b)| ≤ (‖c v b‖+‖c w b‖)*‖c v b-c w b‖) :
    |(∑ b, f b (c v b))-(∑ b, f b (c w b))| ≤ (‖v‖+‖w‖)*‖v-w‖ := by
  let x := Real.sqrt (∑ b, ‖c v b‖^2)
  let y := Real.sqrt (∑ b, ‖c w b‖^2)
  have xle : x ≤ ‖v‖ := (Real.sqrt_le_sqrt (total v)).trans_eq (Real.sqrt_sq (norm_nonneg _))
  have yle : y ≤ ‖w‖ := (Real.sqrt_le_sqrt (total w)).trans_eq (Real.sqrt_sq (norm_nonneg _))
  apply (show _ ≤ (x+y)*‖v-w‖ from ?_).trans
    (mul_le_mul_of_nonneg_right (add_le_add xle yle) (norm_nonneg (v-w)))
  apply QuantumDecapInstrument.Measured.transfer (c v) (c w) _ _ _ _ _ (Real.sqrt_nonneg _) (Real.sqrt_nonneg _)
    (norm_nonneg _) _ _ _ stable
  · exact (Real.sq_sqrt (Finset.sum_nonneg fun _ _ => sq_nonneg _)).symm
  · exact (Real.sq_sqrt (Finset.sum_nonneg fun _ _ => sq_nonneg _)).symm
  · simpa only [←sub] using total (v-w)

private theorem computeNorm (U : Unitary (Work p Z)) (v : IssuanceState p Z) :
    ‖compute U v‖ = ‖v‖ := compute_norm (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) U v

private theorem computeDist (U : Unitary (Work p Z)) (v w : IssuanceState p Z) :
    ‖compute U v-compute U w‖ = ‖v-w‖ := compute_dist (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) U v w

private theorem queryNorm (P : Port (Derive p) (Pair p) Z) (v : IssuanceState p Z) :
    ‖Sequence.query (liftPort P) v‖ = ‖v‖ :=
  (Sequence.query (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) (liftPort P)).norm_map v

private theorem queryDist (P : Port (Derive p) (Pair p) Z) (v w : IssuanceState p Z) :
    ‖Sequence.query (liftPort P) v - Sequence.query (liftPort P) w‖ = ‖v-w‖ := by
  let Q := Sequence.query (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) (liftPort P)
  exact (congrArg norm (Q.map_sub v w)).symm.trans (Q.norm_map (v-w))

/-- Stability for the same continuation when the new challenge instrument
is repeated at arbitrarily selected later nodes. -/
theorem issueRun_diff (plant : Bool) (draw : Draw p u cap) (pr : Ietf.Primitives)
    (cfg : Config p u cap) (real : Bool) (P : Program p Z u) (hist : History p u cap)
    (v w : IssuanceState p Z) :
    |issueRun plant draw pr cfg real P hist v-issueRun plant draw pr cfg real P hist w| ≤
      (‖v‖+‖w‖)*‖v-w‖ := by
  induction P generalizing hist v w with
  | done E => exact QuantumDecapInstrument.Measured.terminal (visibleEvent E) v w
  | abort => simp only [issueRun,sub_self,abs_zero]; positivity
  | gate U _ ih =>
    simpa only [issueRun,computeNorm,computeDist] using ih hist (compute (liftGate U) v) (compute (liftGate U) w)
  | g1 P _ ih =>
    simpa only [issueRun,computeNorm,computeDist] using
      ih hist (compute (liftGate (fixedQuery P cfg.g)) v) (compute (liftGate (fixedQuery P cfg.g)) w)
  | finalHash P _ ih =>
    simpa only [issueRun,computeNorm,computeDist] using
      ih hist (compute (liftGate (fixedQuery P cfg.f)) v) (compute (liftGate (fixedQuery P cfg.f)) w)
  | g2 P _ ih =>
    simpa only [issueRun,queryNorm,queryDist] using
      ih hist (Sequence.query (liftPort P) v) (Sequence.query (liftPort P) w)
  | observe L k ih =>
    simp only [issueRun]
    exact transfer_le v w (Measured.visible (fun a : Work p Z => (none,L a.2)))
      (fun o s => issueRun plant draw pr cfg real (k o.2) hist s)
      (fun s => (Measured.visible_total _ s).le) (Measured.visible_sub _ _ _) (fun o => ih o.2 hist _ _)
  | decap j ct k ih =>
    by_cases refused : ct ∈ hist.entries j
    · simp only [issueRun,ite_eq_left refused]; exact ih none hist v w
    · simp only [issueRun,ite_eq_right refused]
      let r := request (cfg.receiver j) ct
      let c := fun (s : IssuanceState p Z) (o : Option (Derive p) × Field p) =>
        Measured.branch .sim pr r s o.1 o.2
      exact transfer_le v w c (fun o s => issueRun plant draw pr cfg real (k (some o.2)) hist s)
        (fun s => (Measured.branch_total .sim pr r s).le) (fun o => Measured.branch_sub .sim pr r v w o.1 o.2)
        (fun o => ih (some o.2) hist _ _)
  | challenge j k ih =>
    by_cases room : (hist.entries j).length < cap
    · simp only [issueRun,dite_eq_left room]
      apply Figure5MeasuredCCA.average_gap
      intro coins
      let row := Figure5MeasuredMulti.forSlot (cfg.keys j) cfg.g cfg.f coins
      let r := fun y => publication pr row real y
      exact transfer_le v w (fun s y => (if plant then framedRead else honestRead) (targetAddress row) y s)
        (fun y s => issueRun plant draw pr cfg real (k (r y)) (hist.record j (r y).1 room) s)
        (read_total_le (targetAddress row) plant) (fun y => read_sub (targetAddress row) y plant v w)
        (fun y => ih (r y) _ _ _)
    · simp only [issueRun,dite_eq_right room,sub_self,abs_zero]; positivity

open private Figure5MeasuredCCA.avg_pair from SecurityProofs.Quantum.Figure5.MeasuredPublic
open private Figure5QuantumCPA.mean_bind from SecurityProofs.Quantum.Figure5.QuantumRecovery

private theorem splitCoins (k : SlotCoins p → ℝ) :
    mean (SHAKEMatrix.flat (SlotCoins p)) k = mean (SHAKEMatrix.flat (Field p))
      (fun dummy => mean (SHAKEMatrix.flat (Field p × Salt p)) (fun ms => k (ms.1,ms.2,dummy))) := by
  rw [←SHAKEMatrix.flat_equiv (Equiv.prodAssoc (Field p) (Salt p) (Field p))]
  simp only [PMF.map,Figure5QuantumCPA.mean_bind,Figure5QuantumCPA.mean_pure,Function.comp_apply]
  rw [Figure5MeasuredCCA.avg_pair,Figure5MeasuredCCA.mean_switch]
  rfl

private def normWith {I : Type} (fi : Fintype I) (v : State I) : ℝ := letI := fi; ‖v‖

private theorem weighted_gap_with {A X Y W : Type} [Fintype A] [Nonempty A] [Fintype X]
    [Fintype Y] [Nonempty Y] [Fintype W] (fi : Fintype (W × QuantumChallengeCell.DB X Y))
    (a : A ↪ X) (q : ℕ) (v : State (W × QuantumChallengeCell.DB X Y))
    (sparse : ∀ db z, q < (Finset.univ.filter (fun x => db x ≠ none)).card → v (z,db)=0)
    (score : A → Y → State (W × QuantumChallengeCell.DB X Y) → ℝ)
    (stable : ∀ i y s t, |score i y s-score i y t| ≤
      (normWith fi s+normWith fi t)*normWith fi (s-t)) :
    |mean (PMF.uniformOfFintype A) (fun i => ∑ y, score i y (readBranch (a i) y v)) -
     mean (PMF.uniformOfFintype A) (fun i => ∑ y, score i y (sampleFrame (a i) y v))| ≤
      (2*Real.sqrt (4/(Fintype.card Y:ℝ)+8*(q:ℝ)/Fintype.card A))*normWith fi v^2 := by
  rw [show fi = tableFintype from Subsingleton.elim _ _] at stable ⊢
  exact QuantumChallengeCell.weighted_gap (A:=A) (X:=X) (Y:=Y) (Z:=W) a q v sparse score stable

private def atIssue (plant : Bool) (a : SlotCoins p → Derive p)
    (score : SlotCoins p → Pair p → IssuanceState p Z → ℝ) (v : IssuanceState p Z) : ℝ :=
  mean (SHAKEMatrix.flat (SlotCoins p)) (fun c => ∑ y : Pair p,
    score c y ((if plant then framedRead else honestRead) (a c) y v))

set_option maxHeartbeats 380000 in
/-- One reached challenge, with subnormalized branches and an arbitrary
stable continuation. The dummy output key does not count as address entropy. -/
theorem local_issue_gap (ks : Key p) (g : G₁ p) (f : F p) (q : ℕ) (v : IssuanceState p Z)
    (support : Sparse.limited q v) (score : SlotCoins p → Pair p → IssuanceState p Z → ℝ)
    (stable : ∀ (c : SlotCoins p) (y : Pair p) (v w : IssuanceState p Z),
        |score c y v-score c y w| ≤ (‖v‖+‖w‖)*‖v-w‖) :
    let a := fun c : SlotCoins p => targetAddress (Figure5MeasuredMulti.forSlot ks g f c)
    |atIssue false a score v - atIssue true a score v| ≤
      (2*Real.sqrt (4/(Fintype.card (Pair p):ℝ)+8*(q:ℝ)/Fintype.card (Field p × Salt p)))*‖v‖^2 := by
  intro a
  simp only [atIssue,Bool.false_eq_true,ite_true,ite_false]
  rw [splitCoins,splitCoins]
  apply Figure5MeasuredCCA.average_gap
  intro dummy
  let i : Field p × Salt p ↪ Derive p := ⟨fun ms => (g ks.1,ms),fun _ _ e => congrArg Prod.snd e⟩
  let C := fun v : IssuanceState p Z => Sparse.asCompressed (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) v
  let ch := C v
  let S := fun (ms : Field p × Salt p) (y : Pair p) (r : IssuanceState p Z) => score (ms.1,ms.2,dummy) y (C r)
  have cn (r : IssuanceState p Z) : ‖C r‖ = ‖r‖ :=
    Sparse.compressed_norm (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) r
  have sub (r s : IssuanceState p Z) : C (r-s) = C r-C s :=
    Figure5MeasuredCompiler.change_sub_ket (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) r s
  let fi : Fintype (Work p Z × QuantumChallengeCell.DB (Derive p) (Pair p)) := inferInstance
  have cs (ms : Field p × Salt p) (y : Pair p) (s t : IssuanceState p Z) :
      |S ms y s-S ms y t| ≤ (normWith fi s+normWith fi t)*normWith fi (s-t) := by
    change |score (ms.1,ms.2,dummy) y (C s)-score (ms.1,ms.2,dummy) y (C t)| ≤ (‖s‖+‖t‖)*‖s-t‖
    exact (stable _ y (C s) (C t)).trans_eq (by rw [cn,cn,←sub,cn])
  have chain := weighted_gap_with (A:=Field p × Salt p) (X:=Derive p)
    (Y:=Pair p) (W:=Work p Z) fi i q ch (fun db z h => support db z h) S cs
  have cn' : normWith fi ch = ‖v‖ := cn v
  rw [cn'] at chain
  have arg (ms : Field p × Salt p) : a (ms.1,ms.2,dummy) = i ms := rfl
  simpa only [arg,S,ch,C,framedRead,honestRead,Sparse.honest_project,SHAKEMatrix.flat] using chain

private theorem honest_limited (row : Setup p) (w : Z) (y : Pair p) (v : IssuanceState p Z)
    (blank : Blank v) (q : ℕ) (sp : Sparse.limited q v) :
    Sparse.limited (q+1) (honestRead (targetAddress row) y v) := by
  rw [←show _ = honestRead (targetAddress row) y v from
    (actual_read_branch row w w y v blank).trans (if_pos rfl)]
  exact Sparse.gate _ _ _ (Sparse.observe _ _ _ _ (Sparse.read _ _ q sp))

/-- The cost of changing one adaptively issued genuine G₂ read into an
independent uniform answer and a compressed-cell frame. `B` counts actual
shared G₂ reads, including earlier issuances and simulator rereads. -/
def issueCost (p : Profile) (B : ℕ) : ℝ :=
  2*Real.sqrt (4/(Fintype.card (Pair p):ℝ)+8*(B:ℝ)/Fintype.card (Field p × Salt p))

/-- Change the challenge-issuance instrument at every issued slot. This
advances along one authentic prefix with one database, even when the next
receiver is chosen from a prior decapsulation or measurement. The tested
continuation uses all framed future replies; the bound charges each actual
issuance and leaves the final-hash distributions unchanged. -/
private theorem issueRun_gap (pr : Ietf.Primitives) (cfg : Config p u cap) (real : Bool) (w : Z)
    (P : Program p Z u) (hist : History p u cap) (v : IssuanceState p Z)
    (g f d c q B : ℕ) (fit : fits P hist g f d c) (sp : Sparse.limited q v)
    (blank : Blank v) (budget : q+g+d+c ≤ B) :
    |issueRun false freshDraw pr cfg real P hist v - issueRun true freshDraw pr cfg real P hist v| ≤
      (c : ℝ)*issueCost p B*‖v‖^2 := by
  have Cnn : 0 ≤ issueCost p B := by unfold issueCost; positivity
  induction P generalizing hist v g f d c q with
  | done E | abort => simp only [issueRun,sub_self,abs_zero]; positivity
  | gate U _ ih =>
    simpa only [issueRun,computeNorm] using
      ih hist (compute (liftGate U) v) g f d c q fit (Sparse.gate _ _ _ sp) (blank_gate U v blank) budget
  | g1 P _ ih =>
    obtain ⟨pos,tail⟩ := fit
    simpa only [issueRun,computeNorm] using ih hist (compute (liftGate (fixedQuery P cfg.g)) v)
      (g-1) f d c q tail (Sparse.gate _ _ _ sp) (blank_gate _ v blank) (by omega)
  | finalHash P _ ih =>
    obtain ⟨_,tail⟩ := fit
    simpa only [issueRun,computeNorm] using ih hist (compute (liftGate (fixedQuery P cfg.f)) v)
      g (f-1) d c q tail (Sparse.gate _ _ _ sp) (blank_gate _ v blank) budget
  | g2 P _ ih =>
    obtain ⟨pos,tail⟩ := fit
    simpa only [issueRun,queryNorm] using ih hist (Sequence.query (liftPort P) v)
      (g-1) f d c (q+1) tail (Sparse.read _ _ _ sp) (blank_read P v blank) (by omega)
  | observe L k ih =>
    simp only [issueRun]
    apply (QuantumDecapInstrument.Measured.diff_sum ..).trans
    apply (Finset.sum_le_sum (fun o _ => ih o.2 hist _ g f d c q (fit o.2)
      (Sparse.observe _ _ _ _ sp) (blank_visible _ _ _ blank) budget)).trans_eq
    rw [←Finset.mul_sum]
    exact congrArg ((c:ℝ)*issueCost p B*·) (Measured.visible_total (X:=Derive p) (Y:=Pair p)
      (Z:=Work p Z) (fun w => (none,L w.2)) v)
  | decap j ct k ih =>
    obtain ⟨pos,tail⟩ := fit
    by_cases refused : ct ∈ hist.entries j
    · simp only [issueRun,ite_eq_left refused]; exact ih none hist v g f (d-1) c q (tail _) sp blank (by omega)
    · simp only [issueRun,ite_eq_right refused]
      let r := request (cfg.receiver j) ct
      apply (QuantumDecapInstrument.Measured.diff_sum ..).trans
      apply (Finset.sum_le_sum (fun o _ => ih (some o.2) hist _ g f (d-1) c (q+1) (tail _)
        (Sparse.simulate pr r v o.1 o.2 q sp) (blank_decap pr r v blank o) (by omega))).trans_eq
      rw [←Finset.mul_sum]
      exact congrArg ((c:ℝ)*issueCost p B*·) (Measured.branch_total (X:=Derive p) (Z:=Work p Z) .sim pr r v)
  | challenge j k ih =>
    by_cases room : (hist.entries j).length < cap
    · simp only [fits,dite_eq_left room] at fit
      obtain ⟨pos,tail⟩ := fit
      simp only [issueRun,dite_eq_left room,freshDraw,Bool.false_eq_true,ite_false,ite_true]
      let μ := SHAKEMatrix.flat (SlotCoins p)
      let row := Figure5MeasuredMulti.forSlot (cfg.keys j) cfg.g cfg.f
      let e := fun coins y => publication pr (row coins) real y
      let T := fun coins y => k (e coins y)
      let H := fun coins y => hist.record j (e coins y).1 room
      let U := fun coins y => honestRead (targetAddress (row coins)) y v
      let V := fun coins y => framedRead (targetAddress (row coins)) y v
      let r := mean μ fun coins => ∑ y, issueRun false freshDraw pr cfg real (T coins y) (H coins y) (U coins y)
      let mid := mean μ fun coins => ∑ y, issueRun true freshDraw pr cfg real (T coins y) (H coins y) (U coins y)
      let s := mean μ fun coins => ∑ y, issueRun true freshDraw pr cfg real (T coins y) (H coins y) (V coins y)
      change |r-s| ≤ _
      have err : |r-mid| ≤ ((c-1:ℕ):ℝ)*issueCost p B*‖v‖^2 := by
        apply Figure5MeasuredCCA.average_gap
        intro coins
        apply (QuantumDecapInstrument.Measured.diff_sum ..).trans
        apply (Finset.sum_le_sum (fun y _ => ih (e coins y) (H coins y) (U coins y) g f d (c-1) (q+1)
          (tail _) (honest_limited (row coins) w y v blank q sp) (blank_honest _ _ _ blank) (by omega))).trans
        rw [←Finset.mul_sum]
        apply mul_le_mul_of_nonneg_left (read_total_le (targetAddress (row coins)) false v) (by positivity)
      have charge : |mid-s| ≤ issueCost p B*‖v‖^2 := by
        apply (local_issue_gap (cfg.keys j) cfg.g cfg.f B v (Sparse.mono v sp (by omega))
          (fun coins y v => issueRun true freshDraw pr cfg real (T coins y) (H coins y) v)
          (fun coins y a b => issueRun_diff true freshDraw pr cfg real (T coins y) (H coins y) a b))
      exact (abs_sub_le r mid s).trans ((add_le_add err charge).trans_eq (by
        rw [Nat.cast_sub (Nat.succ_le_of_lt pos),Nat.cast_one]; ring))
    · simp only [issueRun,dite_eq_right room,sub_self,abs_zero]; positivity

open private Figure5MeasuredMulti.zeroSlot from SecurityProofs.Quantum.Figure5.MeasuredMulti

/-- Apply the selected adaptive issuance instrument under the authentic
fixed-Gen Figure 5 key and oracle setup. The tape field is unused here;
`freshDraw` supplies a fresh draw at each issued coordinate. -/
def issuedGame (plant : Bool) (base : Ietf.Primitives) (A : Strategy p Z u)
    (cap : ℕ) (real : Bool) : ℝ :=
  mean (SHAKEMatrix.flat (Fin u → KeyCoins p)) fun coins =>
    mean (tableLaw p) fun T => mean (SHAKEMatrix.flat (G₁ p)) fun g =>
      mean (SHAKEMatrix.flat (F p)) fun f =>
        let pr := primitives p base T
        let cfg := generate (cap:=cap) pr coins (fun _ _ => Figure5MeasuredMulti.zeroSlot p) g f
        issueRun plant freshDraw pr cfg real (A.play cfg.pubs) Hist.empty (uniformTable (stateFor cfg A))

private theorem issueRun_ignore_tape (plant : Bool) (draw : Draw p u cap) (pr : Ietf.Primitives)
    (cfg : Config p u cap) (real : Bool) (P : Program p Z u) (hist : History p u cap)
    (v : IssuanceState p Z) (tape : Tape p u cap) :
    issueRun plant draw pr {cfg with tape} real P hist v = issueRun plant draw pr cfg real P hist v := by
  induction P generalizing hist v with
  | done | abort => rfl
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => exact ih _ _
  | observe L k ih => exact Finset.sum_congr rfl fun o _ => ih o.2 _ _
  | decap j ct k ih =>
    by_cases refused : ct ∈ hist.entries j
    · simp only [issueRun,ite_eq_left refused]; exact ih none _ _
    · simp only [issueRun,ite_eq_right refused]
      exact Finset.sum_congr rfl fun o _ => ih (some o.2) _ _
  | challenge j k ih =>
    by_cases room : (hist.entries j).length < cap
    · simp only [issueRun,dite_eq_left room]
      apply congrArg (mean _); funext coins
      exact Finset.sum_congr rfl fun y _ => ih _ _ _
    · simp only [issueRun,dite_eq_right room]

/-- Deferring the tape and removing the private answer scratch operations
introduce no change to acceptance, even with actual simulated decapsulation. -/
theorem issuedGame_eq_simulated (base : Ietf.Primitives) (A : Strategy p Z u)
    (cap : ℕ) (real : Bool) (w : Z) :
    issuedGame false base A cap real = simulatedGame base A cap real w := by
  symm
  unfold simulatedGame issuedGame
  apply congrArg (mean (SHAKEMatrix.flat (Fin u → KeyCoins p))); funext coins
  rw [Figure5MeasuredCCA.mean_switch (SHAKEMatrix.flat (Tape p u cap)) (tableLaw p)]
  apply congrArg (mean (tableLaw p)); funext T
  rw [Figure5MeasuredCCA.mean_switch (SHAKEMatrix.flat (Tape p u cap)) (SHAKEMatrix.flat (G₁ p))]
  apply congrArg (mean (SHAKEMatrix.flat (G₁ p))); funext g
  rw [Figure5MeasuredCCA.mean_switch (SHAKEMatrix.flat (Tape p u cap)) (SHAKEMatrix.flat (F p))]
  apply congrArg (mean (SHAKEMatrix.flat (F p))); funext f
  let pr := primitives p base T
  let cfg := generate (cap:=cap) pr coins (fun _ _ => Figure5MeasuredMulti.zeroSlot p) g f
  let P := A.play cfg.pubs
  let hist : History p u cap := Hist.empty
  let v : IssuanceState p Z := uniformTable (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) (stateFor cfg A)
  have blank : Blank v := blank_init _
  change mean (SHAKEMatrix.flat (Tape p u cap)) (fun tape =>
    Measured.run .sim pr (lower pr {cfg with tape} real w P hist) v) = issueRun false freshDraw pr cfg real P hist v
  simp_rw [issueRun_fixed pr _ real w P hist v blank,issueRun_ignore_tape]
  exact issueRun_defer false pr cfg real P hist v

/-- A checked simultaneous adaptive game hop over every issued slot, with
one shared compressed table preserved into the continuation. The next step
would remove the planted frames and relate this game to the CPA monitor. -/
theorem simulated_issued_gap (base : Ietf.Primitives) (A : Strategy p Z u)
    (cap c : ℕ) (b : QROM.Budget)
    (fit : ∀ pk, fits (A.play pk) (Hist.empty : History p u cap) b.q b.qF b.qD c)
    (real : Bool) (w : Z) :
    |simulatedGame base A cap real w - issuedGame true base A cap real| ≤
      (c:ℝ)*issueCost p (b.q+b.qD+c) := by
  rw [←issuedGame_eq_simulated base A cap real w]
  unfold issuedGame
  apply Figure5MeasuredCCA.average_gap (SHAKEMatrix.flat (Fin u → KeyCoins p)); intro coins
  apply Figure5MeasuredCCA.average_gap (tableLaw p); intro T
  apply Figure5MeasuredCCA.average_gap (SHAKEMatrix.flat (G₁ p)); intro g
  apply Figure5MeasuredCCA.average_gap (SHAKEMatrix.flat (F p)); intro f
  let pr := primitives p base T
  let cfg := generate (cap:=cap) pr coins (fun _ _ => Figure5MeasuredMulti.zeroSlot p) g f
  let v : IssuanceState p Z := uniformTable (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) (stateFor cfg A)
  have unit : ‖v‖=1 := (uniform_norm _).trans (stateFor_norm cfg A)
  simpa only [unit,one_pow,mul_one] using issueRun_gap pr cfg real w (A.play cfg.pubs) Hist.empty v
    b.q b.qF b.qD c 0 (b.q+b.qD+c) (fit cfg.pubs) (Sparse.uniform _) (blank_init _) (by omega)

/-- The authentic adaptive source compared to the independently sampled
issuance-frame experiment. There is no slot multiplier on the remaining
framed-game branch gap. The simulator and issuance losses are explicit. -/
theorem source_cca_bound_by_issued (base : Ietf.Primitives) (A : Strategy p Z u)
    (cap c : ℕ) (b : QROM.Budget)
    (fit : ∀ pk, fits (A.play pk) (Hist.empty : History p u cap) b.q b.qF b.qD c)
    (w : Z) :
    |sourceGame base A cap true - sourceGame base A cap false| ≤
      |issuedGame true base A cap true - issuedGame true base A cap false| +
      2 * QuantumDecapInstrument.MeasuredComparison.jointBranchLoss p u (b.totalQueries+c) b.qD +
      2 * (c:ℝ) * issueCost p (b.q+b.qD+c) := by
  let R := sourceGame base A cap
  let S := fun bit => simulatedGame base A cap bit w
  let F := issuedGame true base A cap
  have branch (bit : Bool) := (abs_sub_le (R bit) (S bit) (F bit)).trans
    (add_le_add (source_sim_gap_of_issuance base A cap c b fit bit w)
      (simulated_issued_gap base A cap c b fit bit w))
  have h₁ := branch true
  have h₀ := branch false
  rw [abs_sub_comm] at h₀
  have tri₁ := abs_sub_le (R true) (F true) (R false)
  have tri₂ := abs_sub_le (F true) (F false) (R false)
  change |R true-R false| ≤ |F true-F false| + _ + _
  linarith only [h₁,h₀,tri₁,tri₂]

namespace Parallel

/-- Authentic batched Figure 5 queries and adaptive challenge/decapsulation
requests, with one joint hop to framed issuance. `D` is a path certificate;
this theorem does not yet give a depth bound on the remaining gap. -/
theorem source_cca_bound_by_issued {W : Type} [Fintype W] {n : ℕ}
    (base : Ietf.Primitives) (A : Parallel.Strategy p W n u) (cap D Q d : ℕ)
    (ok : ∀ pk, Fits (A.play pk) D Q d) (w : Parallel.Work p W n) :
    |source base A cap true - source base A cap false| ≤
      |issuedGame true base (compileStrategy A) cap true - issuedGame true base (compileStrategy A) cap false| +
      2 * QuantumDecapInstrument.MeasuredComparison.jointBranchLoss p u (2*Q+Q+u*cap) d +
      2 * ((u*cap:ℕ):ℝ) * issueCost p (2*Q+d+u*cap) := by
  let b : QROM.Budget := ⟨u,cap,2*Q,Q,d,D,0,0,0,⟨1,by decide⟩,0⟩
  have fit : ∀ pk, Figure5MeasuredMulti.fits ((compileStrategy A).play pk)
      (Hist.empty : History p u cap) b.q b.qF b.qD (u*cap) := by
    intro pk
    simpa only [remaining_empty] using fits_of_public ((compileStrategy A).play pk)
      (Hist.empty : History p u cap) b.q b.qF b.qD (compile_fits (A.play pk) D Q d (ok pk))
  rw [source_eq,source_eq]
  exact Figure5MeasuredMulti.source_cca_bound_by_issued base (compileStrategy A) cap (u*cap) b fit w

end Parallel

end
end Frodo.Security.Figure5MeasuredMulti
