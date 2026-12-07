import SecurityProofs.Lattice.GaussianSampler.Law

/-! Transfer the actual two-word sampler through independent DGS rows, their
shared secret mask, and the joint decision test. -/
namespace Frodo.Security.Lattice.BDDFiniteGaussian
open MeasureTheory ProbabilityTheory Set BDDBasisMetric BDDPublicDecision BDDCovariance BDDRoundingPrecision
open scoped ENNReal InnerProductSpace
noncomputable section
set_option maxHeartbeats 550000

private theorem event_avg (μ : PMF ℤ) (S : Set ℤ) :
    μ.toMeasure.real S = NoiseMixture.avg μ (S.indicator (fun _ => (1:ℝ))) := by
  classical
  rw [Measure.real,PMF.toMeasure_apply μ (show MeasurableSet S from MeasurableSet.of_discrete)]
  rw [ENNReal.tsum_toReal_eq]
  · apply tsum_congr;intro i;by_cases h : i∈S <;> simp [h,Set.indicator]
  · intro i;by_cases h : i∈S <;> simp [h,Set.indicator,PMF.apply_ne_top]

theorem grid_event (H prec order r b j : ℕ) (hH : 0<H) (S : Set ℤ) :
    |(coins H prec order r b j).toMeasure.real S-(quantized (H*2^j)).toMeasure.real S| ≤
      (deficit H prec order r b:ℝ) := by
  classical
  rw [event_avg,event_avg]
  exact grid_gap _ _ _ _ _ _ hH _ (fun k => by by_cases h : k∈S <;> simp [Set.indicator,h])

/-- The same uniform one-row bound suffices for a joint test of m rows. -/
theorem independent_gap {X : Type*} [MeasurableSpace X] (μ ν : Measure X) [IsProbabilityMeasure μ] [IsProbabilityMeasure ν]
    {δ : ℝ} (gap : ∀ S, MeasurableSet S → |μ.real S-ν.real S| ≤ δ) (m : ℕ)
    (S : Set (Fin m → X)) (hS : MeasurableSet S) :
    |(Measure.pi fun _ : Fin m => μ).real S - (Measure.pi fun _ : Fin m => ν).real S| ≤ m*δ := by
  induction m with
  | zero =>
    rcases S.eq_empty_or_nonempty with h|h
    · simp [h]
    · obtain ⟨a,ha⟩ := h
      have all : S=univ := Set.eq_univ_of_forall (fun x => (Subsingleton.elim a x) ▸ ha)
      simp [all]
  | succ m ih =>
    let e := MeasurableEquiv.piFinSuccAbove (fun _ : Fin (m+1) => X) 0
    let T := e.symm ⁻¹' S
    have mt : MeasurableSet T := e.symm.measurable hS
    have cv (κ : Measure X) [IsProbabilityMeasure κ] :
        (Measure.pi fun _ : Fin (m+1) => κ).real S = (κ.prod (Measure.pi fun _ : Fin m => κ)).real T :=
      (congrArg ENNReal.toReal (((measurePreserving_piFinSuccAbove (fun _ : Fin (m+1) => κ) 0).symm).measure_preimage hS.nullMeasurableSet)).symm
    rw [cv μ,cv ν]
    let V := Measure.pi fun _ : Fin m => ν
    have a := BDDDecision.add_randomness μ (Measure.pi fun _ : Fin m => μ) V ih T mt
    let sw := Prod.swap ⁻¹' T
    have ms : MeasurableSet sw := measurable_swap mt
    have c (κ : Measure X) [IsProbabilityMeasure κ] : (V.prod κ).real sw = (κ.prod V).real T :=
      congrArg ENNReal.toReal (Measure.measurePreserving_swap.measure_preimage mt.nullMeasurableSet)
    have l := BDDDecision.add_randomness V μ ν gap sw ms
    rw [c μ,c ν] at l
    apply (abs_sub_le _ ((μ.prod V).real T) _).trans
    exact (add_le_add a l).trans_eq (by push_cast;ring)

abbrev IntTapes (q n m : ℕ) := BDDActualRows.Row q n × (Fin m → IVec n × ℤ)

def integerLaw (q m : ℕ) [NeZero q] (D : E n ≃L[ℝ] E n) {R : ℝ} (hR : 0<R) (P : PMF ℤ) : Measure (IntTapes q n m) :=
  (uniformLaw (BDDActualRows.Row q n)).prod (Measure.pi fun _ : Fin m => (BDDDGSFiber.law D R hR).toMeasure.prod P.toMeasure)

def outputs (q G : ℕ) (D : E n ≃L[ℝ] E n) (target : E n) (s : ℝ) (t : IntTapes q n m) :
    Input q n m (ZMod q) :=
  (fun i => BDDDGSFiber.row q (t.2 i).1, fun i => discretize q (offset q D target t.1 (t.2 i).1 + s*(t.2 i).2/G))

private def quant (s : ℝ) (G : ℕ) (x : ℝ) : ℤ := ⌊(G:ℝ)*(s⁻¹*x)⌋

private theorem quant_meas (s : ℝ) (G : ℕ) : Measurable (quant s G) :=
  Int.measurable_floor.comp (measurable_const.mul (measurable_const.mul measurable_id))

private theorem quant_law {s : ℝ} (hs : 0<s) (G : ℕ) : MeasurePreserving (quant s G) (gaussian s) (quantized G).toMeasure := by
  let f := fun x : ℝ => s⁻¹*x
  let k := fun x : ℝ => ⌊(G:ℝ)*x⌋
  have mf : Measurable f := measurable_const.mul measurable_id
  have mk : Measurable k := Int.measurable_floor.comp (measurable_const.mul measurable_id)
  have one : MeasurePreserving f (gaussian s) (gaussian 1) := by
    refine ⟨mf,?_⟩
    unfold f gaussian
    erw [gaussianReal_map_const_mul]
    congr 1
    · simp
    · ext;change s⁻¹^2*(s^2/(2*Real.pi))=1^2/(2*Real.pi);field_simp
  letI : IsProbabilityMeasure ((gaussian 1).map k) := isProbabilityMeasure_map mk.aemeasurable
  have mapk : MeasurePreserving k (gaussian 1) (quantized G).toMeasure := by
    refine ⟨mk,?_⟩
    exact (Measure.toPMF_toMeasure _).symm
  exact mapk.comp one

def approxScalar (q G : ℕ) (D : E n ≃L[ℝ] E n) (x : E n) (s : ℝ) (u : BDDPublicDecision.Tapes q n m) (i : Fin m) : ℝ :=
  offset q D x u.1 (u.2 i).1+s*(quant s G (u.2 i).2)/G

private theorem near {s : ℝ} (hs : 0<s) (G : ℕ) (hG : 0<G) (x : ℝ) :
    |x - s*(quant s G x)/G| ≤ s/G := by
  have g : 0<(G:ℝ) := by exact_mod_cast hG
  let y := (G:ℝ)*(s⁻¹*x)
  have l := Int.floor_le y
  have r := Int.lt_floor_add_one y
  have id : s*y = G*x := by dsimp [y];field_simp
  have l' := mul_le_mul_of_nonneg_left l hs.le
  have r' := mul_le_mul_of_nonneg_left r.le hs.le
  change |x - s*(⌊y⌋:ℝ)/G|≤s/G
  apply abs_le.mpr
  constructor
  · rw [←neg_div,le_sub_iff_add_le,←add_div,div_le_iff₀ g];nlinarith only [l',id,hs.le]
  · rw [sub_le_iff_le_add,←add_div,le_div_iff₀ g];nlinarith only [r',id]

theorem finite_decision (q m H prec order r b j : ℕ) [NeZero q] (hH : 0<H)
    (D : E n ≃L[ℝ] E n) (target : E n) {R s : ℝ} (hR : 0<R) (hs : 0<s) (A : Set (Input q n m (ZMod q))) :
    let G := H*2^j
    let actual := integerLaw q m D hR (coins H prec order r b j)
    |actual.real (outputs q G D target s ⁻¹' A) - BDDPublicDecision.acceptance q m D hR s target A| ≤
      m*((deficit H prec order r b:ℝ) + (1+BDDRankOne.dualTail ((s*q)^2))*(2*(q*(s/G)))) := by
  classical
  intro G actual
  let Gpos : 0<G := Nat.mul_pos hH (by positivity)
  let T := outputs (m:=m) q G D target s ⁻¹' A
  have mt : MeasurableSet T := MeasurableSet.of_discrete
  let ν := (BDDDGSFiber.law D R hR).toMeasure.prod (coins H prec order r b j).toMeasure
  let η := (BDDDGSFiber.law D R hR).toMeasure.prod (quantized G).toMeasure
  letI vi : IsProbabilityMeasure ν := inferInstanceAs (IsProbabilityMeasure ((BDDDGSFiber.law D R hR).toMeasure.prod (coins H prec order r b j).toMeasure))
  letI ei : IsProbabilityMeasure η := inferInstanceAs (IsProbabilityMeasure ((BDDDGSFiber.law D R hR).toMeasure.prod (quantized G).toMeasure))
  letI : IsProbabilityMeasure (Measure.pi (fun _ : Fin m => ν)) := Measure.pi.instIsProbabilityMeasure _
  letI : IsProbabilityMeasure (Measure.pi (fun _ : Fin m => η)) := Measure.pi.instIsProbabilityMeasure _
  have approx : |actual.real T - (integerLaw q m D hR (quantized G)).real T| ≤ (m:ℝ)*(deficit H prec order r b:ℝ) := BDDDecision.add_randomness (uniformLaw (BDDActualRows.Row q n)) (Measure.pi fun _ : Fin m => ν) (Measure.pi fun _ : Fin m => η)
    (independent_gap _ _ (fun S ms => BDDDecision.add_randomness (BDDDGSFiber.law D R hR).toMeasure _ _
      (fun S _ => grid_event H prec order r b j hH S) S ms) m) T mt
  let Q := fun t : BDDPublicDecision.Tapes q n m => (t.1,fun i : Fin m => ((t.2 i).1,quant s G (t.2 i).2))
  have mp : MeasurePreserving Q (sampleLaw q m D hR s) (integerLaw q m D hR (quantized G)) :=
    (MeasurePreserving.id _).prod (measurePreserving_pi _ _ (fun _ => (MeasurePreserving.id _).prod (quant_law hs G)))
  have eq : (integerLaw q m D hR (quantized G)).real T =
      (sampleLaw q m D hR s).real (render q (approxScalar q G D target s) ⁻¹' A) :=
    (congrArg ENNReal.toReal (mp.measure_preimage mt.nullMeasurableSet)).symm
  have single := BDDRoundingPrecision.acceptance q m D target hR hs (h:=s/G) (by positivity) (approxScalar q G D target s) ?_ ?_ A
  · rw [abs_sub_comm] at single
    apply (abs_sub_le _ ((integerLaw q m D hR (quantized G)).real T) _).trans
    rw [mul_add]
    exact add_le_add approx (eq ▸ single)
  · intro i
    have mi : Measurable (fun t : BDDPublicDecision.Tapes q n m => t.2 i) := (measurable_pi_apply i).comp measurable_snd
    exact ((Measurable.of_discrete (f:=fun b : BDDActualRows.Row q n × IVec n =>
      offset q D target b.1 b.2)).comp (measurable_fst.prodMk (measurable_fst.comp mi))).add
      ((measurable_const.mul ((Measurable.of_discrete (f:=fun k : ℤ => (k:ℝ))).comp ((quant_meas s G).comp (measurable_snd.comp mi)))).div_const _)
  · intro u i
    simpa only [argument,approxScalar,add_sub_add_left_eq_sub] using near hs G Gpos (u.2 i).2

end
end Frodo.Security.Lattice.BDDFiniteGaussian
