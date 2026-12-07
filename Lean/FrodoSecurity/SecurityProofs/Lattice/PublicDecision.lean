import SecurityProofs.Lattice.ActualRows
import SecurityProofs.Lattice.TargetRows
import SecurityProofs.Lattice.RowIdeal
import SecurityProofs.Lattice.Response

/-! A decision experiment uses one uniform mask for the entire public
BDD instance, together with independent DGS vectors and scalar noises. -/
namespace Frodo.Security.Lattice.BDDPublicDecision
open MeasureTheory BDDBasisMetric BDDActualRows BDDCovariance
open scoped ENNReal InnerProductSpace
noncomputable section

abbrev Tapes (q n m : ℕ) := Row q n × (Fin m → IVec n × ℝ)

def sampleLaw (q m : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {R : ℝ} (hR : 0 < R)
    (s : ℝ) : Measure (Tapes q n m) :=
  (uniformLaw (Row q n)).prod (Measure.pi fun _ : Fin m =>
    (BDDDGSFiber.law D R hR).toMeasure.prod (gaussian s))

private theorem translate (q : ℕ) [NeZero q] (z : IVec n) :
    MeasurePreserving (BDDSamples.secret q z) (uniformLaw (Row q n)) (uniformLaw (Row q n)) := by
  have e := BDDSamples.masked_joint q z (PMF.pure ())
  have u := congrArg (PMF.map Prod.snd) e
  simp only [PMF.pure_bind,PMF.map_comp,Function.comp_def] at u
  refine ⟨Measurable.of_discrete,?_⟩
  unfold uniformLaw
  rw [PMF.toMeasure_map _ _ Measurable.of_discrete]
  have end_eq : PMF.map id (PMF.uniformOfFintype (Row q n)) = _ := PMF.map_id _
  exact congrArg PMF.toMeasure (u.trans end_eq)

private def project (q : ℕ) (D : E n ≃L[ℝ] E n) (v : E n) (w : IVec n × ℝ) :
    Row q n × ℝ := (BDDDGSFiber.row q w.1,⟪D (ints w.1),v⟫_ℝ + w.2)

private theorem project_law (q : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {R : ℝ} (hR : 0 < R)
    (s : ℝ) (v : E n) : MeasurePreserving (project q D v)
      ((BDDDGSFiber.law D R hR).toMeasure.prod (gaussian s)) (actual q D hR s v) := by
  refine ⟨?_,rfl⟩
  exact ((Measurable.of_discrete (f:=BDDDGSFiber.row q)).comp measurable_fst).prodMk
    (((Measurable.of_discrete (f:=fun k => ⟪D (ints k),v⟫_ℝ)).comp measurable_fst).add measurable_snd)

private def normalize (q : ℕ) (D : E n ≃L[ℝ] E n) (z : IVec n) (v : E n)
    (u : Tapes q n m) : Row q n × (Fin m → Row q n × ℝ) :=
  (BDDSamples.secret q z u.1,fun i => project q D v (u.2 i))

private theorem normalize_law (q m : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {R : ℝ} (hR : 0 < R)
    (s : ℝ) (z : IVec n) (v : E n) :
    MeasurePreserving (normalize (m:=m) q D z v) (sampleLaw q m D hR s)
      ((uniformLaw (Row q n)).prod (Measure.pi fun _ : Fin m => actual q D hR s v)) :=
  (translate q z).prod (measurePreserving_pi _ _ (fun _ => project_law q D hR s v))

/-- Compute the public instance from the target supplied to the reduction.
The mask in the first tape component is shared by every label. -/
def instanceOf (q : ℕ) (D : E n ≃L[ℝ] E n) (target : E n) (u : Tapes q n m) :
    Input q n m (ZMod q) :=
  let observed := fun i => BDDTargetRows.publicRow q D target u.1 (u.2 i).1 (u.2 i).2
  (fun i => (observed i).1,fun i => (observed i).2)

def acceptance (q m : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {R : ℝ} (hR : 0 < R)
    (s : ℝ) (target : E n) (A : Set (Input q n m (ZMod q))) : ℝ :=
  (sampleLaw q m D hR s).real (instanceOf q D target ⁻¹' A)

private theorem instance_eq (q : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) (z : IVec n) (x : E n)
    (u : Tapes q n m) :
    instanceOf q D (freq D z+x) u =
      BDDRowIdeal.signal q n m (BDDSamples.secret q z u.1)
        (fun i => project q D ((q:ℝ)⁻¹ • x) (u.2 i)) := by
  unfold instanceOf
  simp only [BDDTargetRows.public_eq]
  rfl

/-- Acceptance of a distinguisher on rows generated from the public BDD
target is close to its acceptance in Frodo's rounded-Gaussian decision-LWE
experiment. The Gaussian samples, rows, labels, and shared uniform secret
on the right are sampled by the existing integer-tape specification. -/
theorem decision (q : ℕ) [NeZero q] {C α r R η ε : ℝ} (hc : 1 < C) (ha : 0 < α)
    (hr : 0 < r) (hR : r ≤ R) (hη : 0 ≤ η) (width : C*(q:ℝ)*η ≤ r)
    (he : 0 ≤ ε) (he1 : ε < 1) (D : E n ≃L[ℝ] E n)
    (smooth : SmoothingAt (lattice D) η ε) (z : IVec n) (x : E n)
    (near : ‖x‖ ≤ BDDOHCP.radius C α q r) (m : ℕ) (A : Set (Input q n m (ZMod q))) :
    let s := α/C
    let v := (q:ℝ)⁻¹ • x
    |acceptance q m D (hr.trans_le hR) s (freq D z+x) A -
      BDDDecision.acceptance q n m (Real.sqrt (BDDKernel.variance R s v)) A| ≤ m*(2*ε/(1+ε)) := by
  intro s v
  let σ := Real.sqrt (BDDKernel.variance R s v)
  let P := actual q D (hr.trans_le hR) s v
  let Q := BDDRowLaw.ideal (A:=Row q n) σ
  let F := fun u : Row q n × (Fin m → Row q n × ℝ) => BDDRowIdeal.signal q n m u.1 u.2
  let S := F ⁻¹' A
  have mf : Measurable F := BDDRowIdeal.signal_measurable q n m
  have hA : MeasurableSet A := A.toFinite.measurableSet
  have ms : MeasurableSet S := mf hA
  have pa := normalize_law q m D (hr.trans_le hR) s z v
  have source : instanceOf q D (freq D z+x) ⁻¹' A = normalize q D z v ⁻¹' S := by
    ext u
    exact (congrArg (· ∈ A) (instance_eq q D z x u)).to_iff
  have first : acceptance q m D (hr.trans_le hR) s (freq D z+x) A =
      ((uniformLaw (Row q n)).prod (Measure.pi fun _ : Fin m => P)).real S := by
    rw [acceptance,source,measureReal_def,pa.measure_preimage ms.nullMeasurableSet]
    rfl
  have last := congrArg (fun μ : Measure (Input q n m (ZMod q)) => μ A)
    (BDDRowIdeal.ideal_signal q n m σ)
  have mi : Measurable (integerSignal q n m) := Measurable.of_discrete
  change ((uniformLaw (Row q n)).prod (Measure.pi fun _ : Fin m => Q)).map F A =
    (integerTapesLaw q n m (σ*q)).map (integerSignal q n m) A at last
  rw [Measure.map_apply mf hA,Measure.map_apply mi hA] at last
  rw [first]
  change |_ - ((integerTapesLaw q n m (σ*q)) (integerSignal q n m ⁻¹' A)).toReal| ≤ _
  rw [←last]
  exact BDDDecision.add_randomness (uniformLaw (Row q n)) _ _ (fun ev hm =>
    batch q hc ha hr hR hη width he he1 D smooth x near m ev hm) S ms

/-- At nonnegative log scale the concrete query is within the same error
of the radial probability used by the hidden-center analysis. -/
theorem oracle_approx (q : ℕ) [NeZero q] {C α r η ε : ℝ} (hc : 1 < C) (ha : 0 < α)
    (hr : 0 < r) (hη : 0 ≤ η) (width : C*(q:ℝ)*η ≤ r) (he : 0 ≤ ε) (he1 : ε < 1)
    (D : E n ≃L[ℝ] E n) (smooth : SmoothingAt (lattice D) η ε)
    (z : IVec n) (x : E n) (near : ‖x‖ ≤ BDDOHCP.radius C α q r)
    (m : ℕ) (A : Set (Input q n m (ZMod q))) (t : ℝ) (ht : 0 ≤ t) :
    |acceptance q m D (mul_pos (Real.exp_pos t) hr) (α/C) (freq D z+x) A -
      BDDResponse.oracle q n m A r (α/C) x t| ≤ m*(2*ε/(1+ε)) := by
  have le : r ≤ Real.exp t*r := le_mul_of_one_le_left hr.le (Real.one_le_exp ht)
  exact decision q hc ha hr le hη width he he1 D smooth z x near m A

end
end Frodo.Security.Lattice.BDDPublicDecision
