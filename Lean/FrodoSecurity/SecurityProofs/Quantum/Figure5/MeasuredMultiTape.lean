import SecurityProofs.Quantum.Figure5.MeasuredMultiFresh
import SecurityProofs.Quantum.Figure5.MeasuredCompileOps
import SecurityProofs.Quantum.Figure5.MeasuredSplit

/-! Exact normalization and deferred sampling of both the challenge coins
and the independently planted G₂ answers. The deterministic tape can label
every prospective slot, but the controller sees a slot only on legal issuance.
The shared quantum database, all private extractor branches and receiver-local
refusal are unchanged. -/
namespace Frodo.Security.Figure5MeasuredMulti
open Frodo Games Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open Figure5MixtureSecurity Figure5Expansion QuantumDecapInstrument.Sequence QuantumChallengeCell
open Figure5MeasuredCCA (Cipher Work Setup liftGate liftPort visibleEvent publication targetAddress request)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option linter.unusedSectionVars false
set_option maxRecDepth 7000
set_option synthInstance.maxSize 3000
set_option maxHeartbeats 400000
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)] {u cap : ℕ}
local instance (priority := 2100) decDerive (p : Profile) [o : LinearOrder (Derive p)] : DecidableEq (Derive p) := o.toDecidableEq

abbrev Slot (u cap : ℕ) := Fin u × Fin cap
abbrev Entry (p : Profile) := SlotCoins p × Pair p
abbrev FullTape (p : Profile) (u cap : ℕ) := Slot u cap → Entry p
abbrev Issuer (p : Profile) (u cap : ℕ) := Slot u cap → Entry p → Cipher p × Field p
abbrev FullDraw (p : Profile) (u cap : ℕ) := Slot u cap → PMF (Entry p)

open private Figure5MeasuredMulti.forSlot Figure5MeasuredMulti.zeroSlot from SecurityProofs.Quantum.Figure5.MeasuredMulti
open private Sequence.atTable from SecurityProofs.Quantum.DecapCircuit
open private QuantumDecapInstrument.Measured.change_smul from SecurityProofs.Quantum.MeasuredScale
open private Figure5MeasuredCCA.amplitude_sq from SecurityProofs.Quantum.Figure5.MeasuredSplit
open private Figure5MeasuredMulti.computeNorm Figure5MeasuredMulti.queryNorm from SecurityProofs.Quantum.Figure5.MeasuredMultiFresh
open private Figure5QuantumCPA.mean_pure from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private Figure5MeasuredMulti.mean_read Figure5MeasuredMulti.record_mono
  from SecurityProofs.Quantum.Figure5.MeasuredMultiSource
open private Figure5MeasuredCCA.avg_pair from SecurityProofs.Quantum.Figure5.MeasuredPublic

/-- Full-strength, normalized frame in the ordinary basis. No independent
answer amplitude remains here; the outer PMF carries its probability. -/
def frameOrd (a : Derive p) (y : Pair p) (v : IssuanceState p Z) : IssuanceState p Z :=
  Sparse.asCompressed (X:=Derive p) (Y:=Pair p) (Z:=Work p Z)
    (frame (Z:=Work p Z) a y (Sparse.asCompressed (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) v))

private theorem compress_smulK (c : ℂ) (v : IssuanceState p Z) :
    Sparse.asCompressed (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) (c • v) =
    c • Sparse.asCompressed (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) v := by
  ext ⟨z,d⟩
  exact congrFun (congrFun (QuantumDecapInstrument.Measured.change_smul (X:=Derive p) (Y:=Pair p) (Z:=Work p Z)
    Finset.univ.toList c (Sequence.amplitude v)) d) z

private theorem frame_smulK {X Y W : Type} [Fintype X] [Fintype Y] [Nonempty Y] [Fintype W]
    (a : X) (y : Y) (c : ℂ) (v : State (W × QuantumChallengeCell.DB X Y)) :
    frame (Z:=W) a y (c • v) = c • frame (Z:=W) a y v := (frame (Z:=W) a y).map_smul c v

private theorem frameOrd_smul (a : Derive p) (y : Pair p) (c : ℂ) (v : IssuanceState p Z) :
    frameOrd a y (c • v) = c • frameOrd a y v := by
  let C := fun v : IssuanceState p Z => Sparse.asCompressed (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) v
  let F := frame (Z:=Work p Z) a y
  have eq (v : IssuanceState p Z) : C (c • v) = c • C v := compress_smulK c v
  change C (F (C (c • v))) = c • C (F (C v))
  exact (congrArg (fun s => C (F s)) (eq v)).trans
    ((congrArg C (frame_smulK (X:=Derive p) (Y:=Pair p) (W:=Work p Z) a y c (C v))).trans (eq (F (C v))))

private theorem framedRead_eq (a : Derive p) (y : Pair p) (v : IssuanceState p Z) :
    framedRead a y v = QuantumChallengeCell.amplitude (Pair p) • frameOrd a y v := by
  unfold framedRead frameOrd sampleFrame
  exact compress_smulK _ _

private theorem frameOrd_norm (a : Derive p) (y : Pair p) (v : IssuanceState p Z) :
    ‖frameOrd a y v‖ = ‖v‖ := by
  let C := fun v : IssuanceState p Z => Sparse.asCompressed (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) v
  have eq (v : IssuanceState p Z) : ‖C v‖=‖v‖ := Sparse.compressed_norm (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) v
  change ‖C (frame (Z:=Work p Z) a y (C v))‖ = _
  rw [eq]
  exact (Figure5MeasuredCompiler.frame_norm_any (D:=Derive p) (A:=Pair p) (W:=Work p Z)
    a y (C v) inferInstance).trans (eq v)

def slotAddress (cfg : Config p u cap) (i : Slot u cap) (entry : Entry p) : Derive p :=
  (cfg.g (cfg.keys i.1).1,entry.1.1,entry.1.2.1)

/-- Kept separate from the quantum state; arbitrary testers can replace the
published PKE bodies and keys without rewriting the controller or extractor. -/
def actualIssuer (pr : Ietf.Primitives) (cfg : Config p u cap) (real : Bool) : Issuer p u cap :=
  fun i entry => publication pr (Figure5MeasuredMulti.forSlot (cfg.keys i.1) cfg.g cfg.f entry.1) real entry.2

/-- `plant=false` uses exactly the same challenge transcript but skips the
G₂ frame. In both modes the sampling weight is an ordinary PMF weight. -/
def tapeRun (plant : Bool) (pr : Ietf.Primitives) (cfg : Config p u cap)
    (draw : FullDraw p u cap) (pub : Issuer p u cap) : Program p Z u → History p u cap → IssuanceState p Z → ℝ
  | .done E,_,v => QROM.acceptMass (visibleEvent E) v
  | .abort,_,_ => 0
  | .gate U t,hist,v => tapeRun plant pr cfg draw pub t hist (compute (liftGate U) v)
  | .g1 P t,hist,v => tapeRun plant pr cfg draw pub t hist (compute (liftGate (fixedQuery P cfg.g)) v)
  | .g2 P t,hist,v => tapeRun plant pr cfg draw pub t hist (Sequence.query (liftPort P) v)
  | .finalHash P t,hist,v => tapeRun plant pr cfg draw pub t hist (compute (liftGate (fixedQuery P cfg.f)) v)
  | .observe L t,hist,v => ∑ o : Work p Z, tapeRun plant pr cfg draw pub (t o.2) hist
      (Measured.visible (fun w => (none,L w.2)) v o)
  | .challenge j t,hist,v =>
    if room : (hist.entries j).length < cap then
      let i : Slot u cap := (j,⟨(hist.entries j).length,room⟩)
      mean (draw i) (fun entry => let e := pub i entry
        tapeRun plant pr cfg draw pub (t e) (hist.record j e.1 room)
          (if plant then frameOrd (slotAddress cfg i entry) entry.2 v else v))
    else 0
  | .decap j ct t,hist,v =>
    if ct ∈ hist.entries j then tapeRun plant pr cfg draw pub (t none) hist v
    else ∑ o : Option (Derive p) × Field p, tapeRun plant pr cfg draw pub (t (some o.2)) hist
      (Measured.branch .sim pr (request (cfg.receiver j) ct) v o.1 o.2)

private theorem compute_smulK (U : Unitary (Work p Z)) (c : ℂ) (v : IssuanceState p Z) :
    compute U (c • v) = c • compute U v := by
  ext ⟨z,d⟩
  exact congrArg (fun v : State (Work p Z) => v z) (U.map_smul c (Sequence.atTable v d))

private theorem visible_smulK (L : Work p Z → Work p Z) (c : ℂ) (v : IssuanceState p Z) (o : Work p Z) :
    Measured.visible L (c • v) o = c • Measured.visible L v o := by
  ext ⟨z,d⟩; by_cases eq : L z=o <;> simp [Measured.visible,eq]

/-- Measure weights on the full state can be moved into the outer PMF. -/
theorem tapeRun_smul (plant : Bool) (pr : Ietf.Primitives) (cfg : Config p u cap) (draw) (pub)
    (t : Program p Z u) (h : History p u cap) (c : ℂ) (v : IssuanceState p Z) :
    tapeRun plant pr cfg draw pub t h (c • v) = ‖c‖^2 * tapeRun plant pr cfg draw pub t h v := by
  induction t generalizing h v with
  | done E => simp only [tapeRun,QROM.acceptMass,PiLp.smul_apply,smul_eq_mul,norm_mul,mul_pow,Finset.mul_sum]
  | abort => simp only [tapeRun,mul_zero]
  | gate U _ ih | g1 U _ ih | finalHash U _ ih => simp only [tapeRun,compute_smulK,ih]
  | g2 P _ ih => simp only [tapeRun,map_smul,ih]
  | observe L k ih => simp only [tapeRun,visible_smulK,ih,Finset.mul_sum]
  | decap j ct k ih =>
    by_cases e : ct ∈ h.entries j
    · simp only [tapeRun,ite_eq_left e,ih]
    · simp only [tapeRun,ite_eq_right e,Measured.branch_smul,ih,Finset.mul_sum]
  | challenge j k ih =>
    by_cases room : (h.entries j).length < cap
    · simp only [tapeRun,dite_eq_left room]
      cases plant
      · simp only [Bool.false_eq_true,ite_false,ih,mean_scale]
      · simp only [ite_true,frameOrd_smul,ih,mean_scale]
    · simp only [tapeRun,dite_eq_right room,mul_zero]

/-- Acceptance remains a probability even if the predictor supplies a
replacement ciphertext body or if future challengers decline to issue. -/
theorem tapeRun_bounds (plant : Bool) (pr : Ietf.Primitives) (cfg : Config p u cap) (draw) (pub)
    (t : Program p Z u) (h : History p u cap) (v : IssuanceState p Z) :
    0 ≤ tapeRun plant pr cfg draw pub t h v ∧ tapeRun plant pr cfg draw pub t h v ≤ ‖v‖^2 := by
  induction t generalizing h v with
  | done E =>
    refine ⟨QROM.acceptMass_nonneg ..,?_⟩
    unfold tapeRun QROM.acceptMass
    rw [PiLp.norm_sq_eq_of_L2 (fun _ : Work p Z × QuantumDecapInstrument.DB (Derive p) (Pair p) => ℂ)]
    exact Finset.sum_le_sum_of_subset_of_nonneg (Finset.subset_univ _) fun i _ _ => sq_nonneg _
  | abort => exact ⟨le_rfl,sq_nonneg _⟩
  | gate U _ ih => simpa only [tapeRun,Figure5MeasuredMulti.computeNorm] using ih h (compute (liftGate U) v)
  | g1 P _ ih => simpa only [tapeRun,Figure5MeasuredMulti.computeNorm] using ih h (compute (liftGate (fixedQuery P cfg.g)) v)
  | finalHash P _ ih => simpa only [tapeRun,Figure5MeasuredMulti.computeNorm] using ih h (compute (liftGate (fixedQuery P cfg.f)) v)
  | g2 P _ ih => simpa only [tapeRun,Figure5MeasuredMulti.queryNorm] using ih h (Sequence.query (liftPort P) v)
  | observe L k ih =>
    refine ⟨Finset.sum_nonneg fun o _ => (ih o.2 h _).1,?_⟩
    exact (Finset.sum_le_sum fun o _ => (ih o.2 h _).2).trans_eq (Measured.visible_total _ v)
  | decap j ct k ih =>
    by_cases e : ct ∈ h.entries j
    · simpa only [tapeRun,ite_eq_left e] using ih none h v
    · simp only [tapeRun,ite_eq_right e]
      exact ⟨Finset.sum_nonneg fun o _ => (ih (some o.2) h _).1,
        (Finset.sum_le_sum fun o _ => (ih (some o.2) h _).2).trans_eq (Measured.branch_total .sim pr _ v)⟩
  | challenge j k ih =>
    by_cases room : (h.entries j).length < cap
    · simp only [tapeRun,dite_eq_left room]
      let i : Slot u cap := (j,⟨(h.entries j).length,room⟩)
      let s := fun entry => if plant then frameOrd (slotAddress cfg i entry) entry.2 v else v
      have norm (entry) : ‖s entry‖ = ‖v‖ := by cases plant <;> simp only [s,Bool.false_eq_true,ite_false,ite_true,frameOrd_norm]
      refine ⟨(const_mean (draw i) 0).symm.trans_le (mean_mono (draw i) fun e _ => (ih _ _ (s e)).1),?_⟩
      refine (mean_mono (draw i) (fun e _ => (ih _ _ (s e)).2.trans_eq ?_)).trans_eq (const_mean (draw i) _)
      rw [norm]
    · simp only [tapeRun,dite_eq_right room]; exact ⟨le_rfl,sq_nonneg _⟩

private theorem mean_answer (K : Pair p → ℝ) :
    mean (SHAKEMatrix.flat (Pair p)) K =
      ∑ y : Pair p, ‖QuantumChallengeCell.amplitude (Pair p)‖^2 * K y := by
  simp only [mean,SHAKEMatrix.flat,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,ENNReal.toReal_natCast,
    Figure5MeasuredCCA.amplitude_sq]

/-- Probability law of framed issuance before the private full tape is
pre-sampled. The physical simulator still uses the same input and table. -/
theorem issueRun_eq_freshTapeRun (pr : Ietf.Primitives) (cfg : Config p u cap) (real : Bool)
    (P : Program p Z u) (hist : History p u cap) (v : IssuanceState p Z) :
    issueRun true freshDraw pr cfg real P hist v =
      tapeRun true pr cfg (fun _ => SHAKEMatrix.flat (Entry p)) (actualIssuer pr cfg real) P hist v := by
  induction P generalizing hist v with
  | done | abort => rfl
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => exact ih _ _
  | observe L k ih => exact Finset.sum_congr rfl (fun o _ => ih o.2 _ _)
  | decap j ct k ih =>
    by_cases refused : ct ∈ hist.entries j
    · simp only [issueRun,tapeRun,ite_eq_left refused]; exact ih none _ _
    · simp only [issueRun,tapeRun,ite_eq_right refused]
      exact Finset.sum_congr rfl (fun o _ => ih (some o.2) _ _)
  | challenge j k ih =>
    by_cases room : (hist.entries j).length < cap
    · simp only [issueRun,tapeRun,dite_eq_left room,freshDraw,ite_true]
      rw [Figure5MeasuredCCA.avg_pair (I:=SlotCoins p) (J:=Pair p)]
      apply congrArg (mean (SHAKEMatrix.flat (SlotCoins p))); funext coins
      rw [mean_answer]
      apply Finset.sum_congr rfl; intro y _
      let e := publication pr (Figure5MeasuredMulti.forSlot (cfg.keys j) cfg.g cfg.f coins) real y
      rw [ih e _ _,framedRead_eq,tapeRun_smul]
      rfl
    · simp only [issueRun,tapeRun,dite_eq_right room]

def pureTape (t : FullTape p u cap) : FullDraw p u cap := fun i => PMF.pure (t i)

private theorem tapeRun_draw_agrees (plant : Bool) (pr : Ietf.Primitives) (cfg : Config p u cap)
    (pub : Issuer p u cap) (draw alt : FullDraw p u cap) (P : Program p Z u) (hist : History p u cap)
    (v : IssuanceState p Z) (agree : ∀ i : Slot u cap, (hist.entries i.1).length ≤ i.2.val → draw i = alt i) :
    tapeRun plant pr cfg draw pub P hist v = tapeRun plant pr cfg alt pub P hist v := by
  induction P generalizing hist v with
  | done | abort => rfl
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => exact ih _ _ agree
  | observe _ k ih => exact Finset.sum_congr rfl (fun o _ => ih o.2 _ _ agree)
  | decap j ct k ih =>
    by_cases refused : ct ∈ hist.entries j
    · simp only [tapeRun,ite_eq_left refused]; exact ih none _ _ agree
    · simp only [tapeRun,ite_eq_right refused]
      exact Finset.sum_congr rfl (fun o _ => ih (some o.2) _ _ agree)
  | challenge j k ih =>
    by_cases room : (hist.entries j).length < cap
    · simp only [tapeRun,dite_eq_left room]
      let i : Slot u cap := (j,⟨(hist.entries j).length,room⟩)
      rw [show draw i=alt i from agree i le_rfl]
      apply congrArg (mean _); funext entry
      apply ih
      exact fun a later => agree a ((Figure5MeasuredMulti.record_mono hist j a.1 _ room).trans later)
    · simp only [tapeRun,dite_eq_right room]

/-- Pre-sampling the full tape is exact. The current coordinate is the next
slot of this receiver, and cannot reappear in any later continuation. -/
theorem tapeRun_presample (plant : Bool) (pr : Ietf.Primitives) (cfg : Config p u cap) (pub : Issuer p u cap)
    (P : Program p Z u) (hist : History p u cap) (v : IssuanceState p Z) :
    tapeRun plant pr cfg (fun _ => SHAKEMatrix.flat (Entry p)) pub P hist v =
      mean (SHAKEMatrix.flat (FullTape p u cap)) (fun tape => tapeRun plant pr cfg (pureTape tape) pub P hist v) := by
  symm
  induction P generalizing hist v with
  | done | abort => simp only [tapeRun,const_mean]
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => exact ih _ _
  | observe _ k ih =>
    simp only [tapeRun,mean_sum]
    exact Finset.sum_congr rfl (fun o _ => ih o.2 _ _)
  | decap j ct k ih =>
    by_cases refused : ct ∈ hist.entries j
    · simp only [tapeRun,ite_eq_left refused]; exact ih none _ _
    · simp only [tapeRun,ite_eq_right refused,mean_sum]
      exact Finset.sum_congr rfl (fun o _ => ih (some o.2) _ _)
  | challenge j k ih =>
    by_cases room : (hist.entries j).length < cap
    · simp only [tapeRun,dite_eq_left room,pureTape,Figure5QuantumCPA.mean_pure]
      let x : Slot u cap := (j,⟨(hist.entries j).length,room⟩)
      let K := fun (tape : FullTape p u cap) (entry : Entry p) =>
        let e := pub x entry
        tapeRun plant pr cfg (pureTape tape) pub (k e) (hist.record j e.1 room)
          (if plant then frameOrd (slotAddress cfg x entry) entry.2 v else v)
      change mean (SHAKEMatrix.flat (FullTape p u cap)) (fun tape => K tape (tape x)) = _
      rw [Figure5MeasuredMulti.mean_read x K]
      apply congrArg (mean (SHAKEMatrix.flat (Entry p))); funext entry
      trans mean (SHAKEMatrix.flat (FullTape p u cap)) (fun tape => K tape entry)
      · apply congrArg (mean _); funext tape
        apply tapeRun_draw_agrees
        intro i later
        unfold pureTape
        apply congrArg PMF.pure
        apply Function.update_of_ne
        intro eq
        have e₁ : i.1 = j := congrArg Prod.fst eq
        have e₂ : i.2.val = (hist.entries j).length := congrArg (fun j : Slot u cap => j.2.val) eq
        rw [e₁,Hist.record_self,List.length_cons] at later
        omega
      · exact ih _ _ _
    · simp only [tapeRun,dite_eq_right room,const_mean]

/-- The actual framed Figure 5 execution, with all prospective slot coins
private and independently uniform; the adversary never sees unused entries. -/
def tapedGame (base : Ietf.Primitives) (A : Strategy p Z u) (cap : ℕ) (real : Bool) : ℝ :=
  mean (SHAKEMatrix.flat (Fin u → KeyCoins p)) fun coins =>
    mean (tableLaw p) fun T => mean (SHAKEMatrix.flat (G₁ p)) fun g =>
      mean (SHAKEMatrix.flat (F p)) fun f =>
        let pr := primitives p base T
        let cfg := generate (cap:=cap) pr coins (fun _ _ => Figure5MeasuredMulti.zeroSlot p) g f
        mean (SHAKEMatrix.flat (FullTape p u cap)) fun tape =>
          tapeRun true pr cfg (pureTape tape) (actualIssuer pr cfg real) (A.play cfg.pubs) Hist.empty
            (uniformTable (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) (stateFor cfg A))

open private Figure5MeasuredMulti.zeroSlot from SecurityProofs.Quantum.Figure5.MeasuredMulti

theorem framed_eq_taped (base : Ietf.Primitives) (A : Strategy p Z u) (cap : ℕ) (real : Bool) :
    issuedGame true base A cap real = tapedGame base A cap real := by
  unfold issuedGame tapedGame
  apply congrArg (mean (SHAKEMatrix.flat (Fin u → KeyCoins p))); funext coins
  apply congrArg (mean (tableLaw p)); funext T
  apply congrArg (mean (SHAKEMatrix.flat (G₁ p))); funext g
  apply congrArg (mean (SHAKEMatrix.flat (F p))); funext f
  let pr := primitives p base T
  let cfg := generate (cap:=cap) pr coins (fun _ _ => Figure5MeasuredMulti.zeroSlot p) g f
  let v : IssuanceState p Z := uniformTable (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) (stateFor cfg A)
  exact (issueRun_eq_freshTapeRun pr cfg real (A.play cfg.pubs) Hist.empty v).trans
    (tapeRun_presample true pr cfg (actualIssuer pr cfg real) (A.play cfg.pubs) Hist.empty v)

end
end Frodo.Security.Figure5MeasuredMulti
