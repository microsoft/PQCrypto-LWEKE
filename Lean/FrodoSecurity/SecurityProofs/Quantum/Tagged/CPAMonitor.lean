import SecurityProofs.Quantum.Tagged.CPAJoint

/-! The joint first-hit score is an executable multi-user PKE tester. It
samples the reference ROMs itself and evaluates only the ordinary public
controller and one monitored bit, not the honest KEM or a decryption key. -/
namespace Frodo.Security.QuantumTagged.CPA
open QROM QuantumPuncture Figure5MixtureSecurity
open SHAKEMatrix (flat)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 600000
open private Figure5QuantumCPA.atom_bind from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private Figure5MeasuredCCA.avg_pair from SecurityProofs.Quantum.Figure5.MeasuredPublic
open Figure5MeasuredCCA (mean_switch)

variable {PK M S C R K W : Type} {u cap lanes w : ℕ}
variable [Fintype PK] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype C]
    [Fintype R] [Nonempty R] [Fintype K] [Nonempty K] [Fintype W]

/-- The event kernel presented with actual PKE challenge bodies, and with
only the attacker's own independently sampled message/salt tape as advice. -/
def monitorTest (eg : R → Word w) (ef : K → Word w) (A : Attack PK M S C K W u cap lanes w)
    (pk : Fin u → PK) (ms : Tape M S u cap) (ct : Slot u cap → C) : PMF Bool :=
  PMF.bernoulliENNReal (ENNReal.ofReal (monitor eg ef A pk ms ct)) (by
    rw [←ENNReal.ofReal_one]; exact ENNReal.ofReal_le_ofReal (monitor_mem eg ef A pk ms ct).2)

@[simp] theorem monitorTest_win (eg : R → Word w) (ef : K → Word w) (A : Attack PK M S C K W u cap lanes w)
    (pk : Fin u → PK) (ms : Tape M S u cap) (ct : Slot u cap → C) :
    Hybrid.win (monitorTest eg ef A pk ms ct) = monitor eg ef A pk ms ct := by
  simp [Hybrid.win,monitorTest,PMF.bernoulliENNReal,ENNReal.toReal_ofReal (monitor_mem eg ef A pk ms ct).1]

/-- The ordinary left-right PKE experiment at all slots. The monitor submits
one pair `(sampledMessage,dummy)` per slot. The challenger samples each
ciphertext's explicit coins independently and uniformly. -/
def pkeTest (keys : PMF (Fin u → PK)) (enc : PK → M → R → C) (eg : R → Word w) (ef : K → Word w)
    (A : Attack PK M S C K W u cap lanes w) (dummy : M) (real : Bool) : PMF Bool :=
  keys.bind fun pk => (flat (Tape M S u cap)).bind fun ms => (flat (Slot u cap → R)).bind fun r =>
    let ct := if real then bodies enc pk ms r else fun i => enc (pk i.1) dummy (r i)
    monitorTest eg ef A pk ms ct

/-- There is one tester in both worlds; the switch is entirely in the
supplied ciphertext bodies, not in the monitored addresses or public view. -/
theorem pkeTest_score (keys : PMF (Fin u → PK)) (enc : PK → M → R → C) (eg : R → Word w) (ef : K → Word w)
    (A : Attack PK M S C K W u cap lanes w) (dummy : M) (real : Bool) :
    Hybrid.win (pkeTest keys enc eg ef A dummy real) =
      mean keys (fun pk => mean (flat (Tape M S u cap)) (fun ms => mean (flat (Slot u cap → R))
        (fun r => monitor eg ef A pk ms (if real then bodies enc pk ms r else fun i => enc (pk i.1) dummy (r i))))) := by
  simp only [pkeTest,Hybrid.win,Figure5QuantumCPA.atom_bind]
  apply congrArg (mean keys); funext pk
  apply congrArg (mean (flat (Tape M S u cap))); funext ms
  apply congrArg (mean (flat (Slot u cap → R))); funext r
  exact monitorTest_win eg ef A pk ms _

theorem pkeTest_real (keys : PMF (Fin u → PK)) (enc : PK → M → R → C) (eg : R → Word w) (ef : K → Word w)
    (A : Attack PK M S C K W u cap lanes w) (dummy : M) :
    Hybrid.win (pkeTest keys enc eg ef A dummy true) = expectedHit keys enc eg ef A := by
  simp only [pkeTest_score,ite_true,expectedHit]

private def saltMessageEquiv : Tape M S u cap ≃ ((Slot u cap → S) × (Slot u cap → M)) where
  toFun ms := (fun i => (ms i).2,fun i => (ms i).1)
  invFun z i := (z.2 i,z.1 i)
  left_inv _ := rfl
  right_inv _ := rfl

/-- The entire tapes are independent, not just their individual cells. -/
theorem tape_split (K : Tape M S u cap → ℝ) :
    mean (flat (Tape M S u cap)) K = mean (flat (Slot u cap → S)) (fun salt =>
      mean (flat (Slot u cap → M)) (fun m => K (fun i => (m i,salt i)))) := by
  simp only [QuantumMultiSource.mean_flat_sum]
  calc
    _ = DeferredSampling.mean (fun z : (Slot u cap → S) × (Slot u cap → M) =>
        K (saltMessageEquiv.symm z)) := (DeferredSampling.mean_reindex saltMessageEquiv.symm K).symm
    _ = _ := DeferredSampling.mean_prod _

/-- Reduce the ideal score to a fixed ordinary controller for each public
salt tape. The same score can be instantiated with any proved blinding
bound on the indicated monitor. -/
 theorem pkeTest_ideal_bound (keys : PMF (Fin u → PK)) (enc : PK → M → R → C)
    (eg : R → Word w) (ef : K → Word w) (A : Attack PK M S C K W u cap lanes w)
    (dummy : M) (L : ℝ)
    (localBound : ∀ (pk : Fin u → PK) (ct : Slot u cap → C) (g : M × S → R)
      (f : Final PK M S C → K) (z : Slot u cap → K),
      mean (flat (Slot u cap → S)) (fun salt => mean (flat (Slot u cap → M)) (fun m =>
        hitAt eg ef A pk (fun i => (m i,salt i)) ct g f z)) ≤ L) :
    Hybrid.win (pkeTest keys enc eg ef A dummy false) ≤ L := by
  rw [pkeTest_score]
  simp only [Bool.false_eq_true,ite_false]
  refine (mean_mono keys (fun pk _ => ?_)).trans_eq (const_mean keys L)
  let Extra := (Slot u cap → R) × (M × S → R) × (Final PK M S C → K) × (Slot u cap → K)
  let μ := flat Extra
  let v := fun (x : Extra) ms => hitAt eg ef A pk ms (fun i => enc (pk i.1) dummy (x.1 i)) x.2.1 x.2.2.1 x.2.2.2
  change mean (flat (Tape M S u cap)) (fun ms => mean (flat (Slot u cap → R)) (fun r =>
    monitor eg ef A pk ms (fun i => enc (pk i.1) dummy (r i)))) ≤ L
  have e (ms : Tape M S u cap) : mean (flat (Slot u cap → R)) (fun r =>
      monitor eg ef A pk ms (fun i => enc (pk i.1) dummy (r i))) = mean μ (fun x => v x ms) := by
    simp only [μ, v, Extra,monitor,Figure5MeasuredCCA.avg_pair]
  simp only [e]
  rw [mean_switch (flat (Tape M S u cap)) μ (fun ms x => v x ms)]
  refine (mean_mono μ (fun x _ => ?_)).trans_eq (const_mean μ L)
  rw [tape_split]
  exact localBound pk _ _ _ _

/-- End-to-end tagging bound given the explicit ideal monitor bound. The
actual PKE distinguishing term is a single multi-instance tester gap. -/
theorem game_gap_by_pke (keys : PMF (Fin u → PK)) (enc : PK → M → R → C)
    (eg : R → Word w) (ef : K → Word w) (A : Attack PK M S C K W u cap lanes w)
    (dummy : M) (D Q : ℕ) (ok : ∀ pk ct s z, QuantumParallel.Controlled.Fits (A.tree pk ct s z) D Q)
    (L : ℝ) (ideal : Hybrid.win (pkeTest keys enc eg ef A dummy false) ≤ L) :
    |game keys enc eg ef A true - game keys enc eg ef A false| ≤
      2*Real.sqrt ((D:ℝ)*(|Hybrid.win (pkeTest keys enc eg ef A dummy true)-
                            Hybrid.win (pkeTest keys enc eg ef A dummy false)|+L)) +
        ((u*cap).choose 2:ℝ)/((Fintype.card M:ℝ)*(Fintype.card S:ℝ)) := by
  apply (game_gap_by_monitor keys enc eg ef A D Q ok).trans
  have bound : expectedHit keys enc eg ef A ≤
      |Hybrid.win (pkeTest keys enc eg ef A dummy true)-Hybrid.win (pkeTest keys enc eg ef A dummy false)|+L := by
    rw [←pkeTest_real keys enc eg ef A dummy]
    have h := le_abs_self (Hybrid.win (pkeTest keys enc eg ef A dummy true)-Hybrid.win (pkeTest keys enc eg ef A dummy false))
    linarith only [h,ideal]
  have h := Real.sqrt_le_sqrt (mul_le_mul_of_nonneg_left bound (Nat.cast_nonneg D : 0 ≤ (D:ℝ)))
  exact add_le_add (mul_le_mul_of_nonneg_left h (by norm_num : (0:ℝ)≤2)) le_rfl

end
end Frodo.Security.QuantumTagged.CPA
