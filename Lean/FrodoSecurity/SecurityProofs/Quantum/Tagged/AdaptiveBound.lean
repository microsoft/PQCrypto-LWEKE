import SecurityProofs.Quantum.Tagged.AdaptiveGame
import SecurityProofs.Quantum.Tagged.AdaptiveMonitor

/-! Bring the genuine adaptive tagged source to its joint transfer monitor,
without guessing a user or a slot. The score still uses the genuine secret
key in the private decapsulation opening; this is not an IND-CPA tester. -/
namespace Frodo.Security.Tagged.Adaptive
open Games QROM QuantumPuncture Figure5MixtureSecurity
open SHAKEMatrix (flat)
open QuantumParallel.Shared.Transport (hit hit_nonneg)
open QuantumJointProgramming (program_off)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 7000
set_option maxHeartbeats 800000
open private Figure5MultiParallelCPA.mean_sqrt_le Figure5MultiParallelCPA.mean_mul_const
  from SecurityProofs.Quantum.Figure5.MultiParallelCPA

variable {PK SK C M Salt R K W : Type} {u cap lanes w : ℕ}
variable [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype Salt] [Fintype R] [Fintype K] [Fintype W]
variable [DecidableEq C] [DecidableEq Salt] [Nonempty M] [Nonempty Salt] [Nonempty R] [Nonempty K]
local notation "ST" => Strategy PK M C Salt K W u lanes w
local notation "GT" => GTable M Salt R
local notation "FT" => FTable PK M C Salt K
local notation "MT" => MsgTape M Salt u cap
local notation "RR" => DeriveTape R u cap
local notation "ZZ" => ReplyTape K u cap
local notation "AT" => Addr PK M C Salt

/-- The exact programmed coordinates, neither the underlying whole basis nor
all addresses having the same salt. -/
def programmedMarks (P : STU.Base PK SK C M R) (keys : Fin u → Key PK SK M) (x : MT) (r : RR) : Finset AT :=
  (Finset.univ.image (fun i => Sum.inl (x i))) ∪
    (Finset.univ.image (fun i => Sum.inr (finalRows P keys x r i)))

private theorem prog_offG (P : STU.Base PK SK C M R) (keys : Fin u → Key PK SK M)
    (x : MT) (g : GT) (r : RR) (f : FT) (z : ZZ) (b : Bool) (a : GAddr M Salt)
    (no : Sum.inl a ∉ programmedMarks P keys x r) : (programmedTables P keys x g r f z b).1 a = g a := by
  by_cases inj : Function.Injective x
  · simp only [programmedTables,dite_eq_left inj]
    apply program_off
    intro i eq
    exact no (Finset.mem_union_left _ (Finset.mem_image.mpr ⟨i,Finset.mem_univ _,congrArg Sum.inl eq⟩))
  · simp [programmedTables,inj]

private theorem prog_offF (P : STU.Base PK SK C M R) (keys : Fin u → Key PK SK M)
    (x : MT) (g : GT) (r : RR) (f : FT) (z : ZZ) (b : Bool) (a : FAddr PK M C Salt)
    (no : Sum.inr a ∉ programmedMarks P keys x r) : (programmedTables P keys x g r f z b).2 a = f a := by
  by_cases inj : Function.Injective x
  · cases b
    · simp [programmedTables,inj]
    · simp only [programmedTables,dite_eq_left inj,ite_true]
      apply program_off
      intro i eq
      exact no (Finset.mem_union_right _ (Finset.mem_image.mpr ⟨i,Finset.mem_univ _,congrArg Sum.inr eq⟩))
  · simp [programmedTables,inj]

private def pointHit (P : STU.Base PK SK C M R) (e : Encoding R K w) (keys : Fin u → Key PK SK M)
    (A : ST) (x : MT) (g : GT) (r : RR) (f : FT) (z : ZZ) : ℝ :=
  let pub := fun i => (keys i).pk
  let tables := programmedTables P keys x g r f z
  hit (jointMonitor P e keys g f (fun b => (tables b).1) (fun b => (tables b).2) (programmedMarks P keys x r)
    (prog_offG P keys x g r f z) (prog_offF P keys x g r f z) (answerTape P keys x r z)
    (A.play pub) (Hist.empty : History C Salt u cap)) (A.init pub)

private theorem pointHit_nonneg (P : STU.Base PK SK C M R) (e : Encoding R K w) (keys : Fin u → Key PK SK M)
    (A : ST) (x : MT) (g : GT) (r : RR) (f : FT) (z : ZZ) : 0 ≤ pointHit P e keys A x g r f z :=
  hit_nonneg _ _

private theorem mean_nonneg {I : Type} [Fintype I] (μ : PMF I) (h : I → ℝ) (nn : ∀ i, 0≤h i) : 0≤mean μ h :=
  (const_mean μ 0).symm.le.trans (mean_mono μ (fun i _ => nn i))

private theorem average {I : Type} [Fintype I] (μ : PMF I) (depth : ℝ) (nonneg : 0 ≤ depth)
    (x y h ℓ : I → ℝ) (hn : ∀ i, 0≤h i) (ok : ∀ i, |x i-y i|≤2*Real.sqrt (depth*h i)+ℓ i) :
    |mean μ x-mean μ y| ≤ 2*Real.sqrt (depth*mean μ h)+mean μ ℓ := by
  apply (QuantumPuncture.mean_abs_diff μ x y).trans
  refine (mean_mono μ (fun i _ => ok i)).trans ?_
  rw [mean_add,Figure5MultiParallelCPA.mean_mul_const]
  have j := Figure5MultiParallelCPA.mean_sqrt_le μ (fun i => depth*h i) (fun i => mul_nonneg nonneg (hn i))
  rw [Figure5MultiParallelCPA.mean_mul_const] at j
  linarith

private theorem point_table_gap (P : STU.Base PK SK C M R) (e : Encoding R K w) (keys : Fin u → Key PK SK M)
    (A : ST) (x : MT) (D Q d : ℕ) (fit : ∀ pk, Frodo.Security.Tagged.Adaptive.Fits (A.play pk) D Q d) :
    |programmedAt P e keys A x true-programmedAt P e keys A x false| ≤
      2 * Real.sqrt (((D:ℝ)+d) * mean (flat GT) (fun g => mean (flat RR) (fun r =>
        mean (flat FT) (fun f => mean (flat ZZ) (pointHit P e keys A x g r f))))) := by
  let a := fun b (g : GT) (r : RR) (f : FT) (z : ZZ) =>
    let tab := programmedTables P keys x g r f z b
    start P e keys tab.1 tab.2 (answerTape P keys x r z) A
  let h := pointHit P e keys A x
  let dep : ℝ := D+d
  have dn : 0 ≤ dep := by dsimp [dep]; positivity
  have localBound (g : GT) (r : RR) (f : FT) (z : ZZ) : |a true g r f z-a false g r f z| ≤
      2*Real.sqrt (dep*h g r f z) := by
    let pub := fun i => (keys i).pk
    let tab := programmedTables P keys x g r f z
    exact adaptive_cca_gap_by_joint_hit P e keys g f (fun b => (tab b).1) (fun b => (tab b).2)
      (programmedMarks P keys x r) (prog_offG P keys x g r f z) (prog_offF P keys x g r f z)
      (answerTape P keys x r z) (A.play pub) (Hist.empty : History C Salt u cap) (A.init pub) (A.unit pub) D Q d (fit pub)
  have n := pointHit_nonneg P e keys A x
  have az (g r f) := average (flat ZZ) dep dn (a true g r f) (a false g r f) (h g r f) (fun _ => 0)
    (n g r f) (fun z => by simpa only [add_zero] using localBound g r f z)
  have af (g r) := average (flat FT) dep dn _ _ (fun f => mean (flat ZZ) (h g r f)) (fun _ => 0)
    (fun f => mean_nonneg _ _ (n g r f)) (fun f => by simpa only [const_mean] using az g r f)
  have ar (g) := average (flat RR) dep dn _ _ (fun r => mean (flat FT) (fun f => mean (flat ZZ) (h g r f))) (fun _ => 0)
    (fun r => mean_nonneg _ _ (fun f => mean_nonneg _ _ (n g r f))) (fun r => by simpa only [const_mean] using af g r)
  have ag := average (flat GT) dep dn _ _ _ (fun _ => 0)
    (fun g => mean_nonneg (flat RR) (fun r => mean (flat FT) (fun f => mean (flat ZZ) (h g r f)))
      (fun r => mean_nonneg _ _ (fun f => mean_nonneg _ _ (n g r f))))
    (fun g => by simpa only [const_mean] using ar g)
  simpa only [const_mean,add_zero,programmedAt,a,h,dep] using ag

private def hitForKeys (P : STU.Base PK SK C M R) (e : Encoding R K w)
    (keys : Fin u → Key PK SK M) (A : ST) (x : MT) : ℝ :=
  mean (flat GT) (fun g => mean (flat RR) (fun r => mean (flat FT) (fun f =>
    mean (flat ZZ) (pointHit P e keys A x g r f))))

private theorem hitForKeys_nonneg (P : STU.Base PK SK C M R) (e : Encoding R K w)
    (keys : Fin u → Key PK SK M) (A : ST) (x : MT) : 0 ≤ hitForKeys P e keys A x :=
  mean_nonneg _ _ fun g => mean_nonneg _ _ fun r => mean_nonneg _ _ fun f => mean_nonneg _ _ fun z =>
    pointHit_nonneg P e keys A x g r f z

private theorem raw_gap (P : STU.Base PK SK C M R) (e : Encoding R K w) (keys : Fin u → Key PK SK M)
    (A : ST) (x : MT) (D Q d : ℕ) (fit : ∀ pk, Frodo.Security.Tagged.Adaptive.Fits (A.play pk) D Q d) :
    |rawAt P e keys A x true-rawAt P e keys A x false| ≤ 2*Real.sqrt (((D:ℝ)+d)*hitForKeys P e keys A x) +
      Figure5ProspectiveCollision.bad x := by
  by_cases dist : Function.Injective x
  · rw [rawAt_eq_programmedAt P e keys A x true dist,rawAt_eq_programmedAt P e keys A x false dist]
    rw [Figure5ProspectiveCollision.bad,ite_eq_left dist,add_zero]
    unfold hitForKeys
    exact point_table_gap P e keys A x D Q d fit
  · have mem (b : Bool) : rawAt P e keys A x b ∈ Set.Icc (0:ℝ) 1 := by
      have avg {I : Type} [Fintype I] (μ : PMF I) (f : I→ℝ) (ok : ∀ i, f i ∈ Set.Icc (0:ℝ) 1) : mean μ f ∈ Set.Icc (0:ℝ) 1 :=
        ⟨mean_nonneg μ f (fun i => (ok i).1), (mean_mono μ (fun i _ => (ok i).2)).trans_eq (const_mean μ 1)⟩
      exact avg _ _ fun _ => avg _ _ fun _ => avg _ _ fun _ => start_bounds ..
    rw [Figure5ProspectiveCollision.bad,ite_eq_right dist]
    exact (abs_le.mpr ⟨by linarith [(mem true).1,(mem false).2],by linarith [(mem true).2,(mem false).1]⟩).trans
      (le_add_of_nonneg_left (by positivity))

/-- The unframed first-hit score of the actual adaptive control, averaged
with the honest key-generation law, its true secret keys, and its fixed tapes. -/
def honestHit (P : STU.Base PK SK C M R) (e : Encoding R K w) (A : ST) (cap : ℕ) : ℝ :=
  keyMean P u (fun keys => mean (flat (MsgTape M Salt u cap)) (hitForKeys P e keys A))

/-- Depth-sensitive adaptive IND-CCA-to-joint-hit bound for the actual tagged
source. The error for repeated prospective `(m,salt)` is counted once for the
branch gap. No claim is made that this honest hit is already a PKE tester. -/
theorem game_gap_by_honestHit (P : STU.Base PK SK C M R) (e : Encoding R K w) (A : ST)
    (cap D Q d : ℕ) (fit : ∀ pk, Frodo.Security.Tagged.Adaptive.Fits (A.play pk) D Q d) :
    |game P e A cap true-game P e A cap false| ≤
      2*Real.sqrt (((D:ℝ)+d)*honestHit P e A cap)+birthday M Salt u cap := by
  let μ := flat (MsgTape M Salt u cap)
  let dep : ℝ := D+d
  have dn : 0 ≤ dep := by dsimp [dep]; positivity
  have point (keys : Fin u → Key PK SK M) : |source P e keys A cap true-source P e keys A cap false| ≤
      2*Real.sqrt (dep*mean μ (hitForKeys P e keys A)) + birthday M Salt u cap := by
    rw [source_eq_raw,source_eq_raw]
    have a := average μ dep dn _ _ (hitForKeys P e keys A) Figure5ProspectiveCollision.bad
      (hitForKeys_nonneg P e keys A) (fun x => raw_gap P e keys A x D Q d fit)
    have c : mean μ Figure5ProspectiveCollision.bad ≤ birthday M Salt u cap := by
      simpa only [Figure5ProspectiveCollision.collisionMass,birthday,Slot,Fintype.card_prod,Fintype.card_fin,Nat.cast_mul]
        using (Figure5ProspectiveCollision.uniform_collision (I:=Slot u cap) (X:=GAddr M Salt))
    exact a.trans (add_le_add le_rfl c)
  unfold game honestHit keyMean
  let law := Hybrid.inds u (fun _ => (OracleComp.evalDist P.keygen).run)
  let bd := birthday M Salt u cap
  have bd0 : 0≤bd := by dsimp [bd,birthday]; positivity
  have pointRaw (raw : Fin u → Option (PK × SK)) :
    |(if ok : ∀ j, (raw j).isSome then mean (flat (Fin u→M)) (fun s => source P e
      (fun j => let p := (raw j).get (ok j); ⟨p.1,p.2,s j⟩) A cap true) else 0) -
     (if ok : ∀ j, (raw j).isSome then mean (flat (Fin u→M)) (fun s => source P e
      (fun j => let p := (raw j).get (ok j); ⟨p.1,p.2,s j⟩) A cap false) else 0)| ≤
    2*Real.sqrt (dep*(if ok : ∀ j, (raw j).isSome then mean (flat (Fin u→M)) (fun s => mean μ
      (hitForKeys P e (fun j => let p := (raw j).get (ok j); ⟨p.1,p.2,s j⟩) A)) else 0))+bd := by
    by_cases good : ∀ j, (raw j).isSome
    · simp only [dite_eq_left good]
      let keys := fun (s : Fin u→M) j => let p := (raw j).get (good j); Key.mk p.1 p.2 (s j)
      have h := average (flat (Fin u→M)) dep dn (fun s => source P e (keys s) A cap true)
        (fun s => source P e (keys s) A cap false) (fun s => mean μ (hitForKeys P e (keys s) A)) (fun _ => bd)
        (fun s => mean_nonneg μ _ (hitForKeys_nonneg P e (keys s) A)) (fun s => point (keys s))
      simpa only [const_mean] using h
    · simpa only [dite_eq_right good,sub_self,abs_zero,mul_zero,Real.sqrt_zero,zero_add] using bd0
  have rawNN (raw : Fin u→Option (PK×SK)) : 0 ≤ (if ok : ∀ j, (raw j).isSome then mean (flat (Fin u→M))
      (fun s => mean μ (hitForKeys P e (fun j => let p := (raw j).get (ok j); ⟨p.1,p.2,s j⟩) A)) else 0) := by
    split
    · exact mean_nonneg _ _ fun s => mean_nonneg μ _ (hitForKeys_nonneg P e _ A)
    · exact le_rfl
  have r := average law dep dn _ _ _ (fun _ => bd) rawNN pointRaw
  simpa only [const_mean] using r

end
end Frodo.Security.Tagged.Adaptive
