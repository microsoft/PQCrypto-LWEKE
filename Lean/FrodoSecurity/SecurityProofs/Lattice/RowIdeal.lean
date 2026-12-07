import SecurityProofs.Lattice.RowLaw

/-! The ideal public-row experiment uses exactly the existing rounded
uniform-secret LWE tapes after rounding each response and adding the
inner product with a single, shared secret. -/
namespace Frodo.Security.Lattice.BDDRowIdeal
open MeasureTheory Set
open scoped ENNReal
noncomputable section

def signal (q n m : ℕ) (secret : Fin n → ZMod q) (xs : Fin m → (Fin n → ZMod q) × ℝ) :
    Input q n m (ZMod q) :=
  (fun i => (xs i).1, fun i => dot (xs i).1 secret + discretize q (xs i).2)

private def tapes (q n m : ℕ) (x : (Fin n → ZMod q) × (Fin m → (Fin n → ZMod q) × ℝ)) : IntegerTapes q n m :=
  (fun i => (x.2 i).1, x.1, fun i => round ((q:ℝ)*(x.2 i).2))

private theorem measurable_tapes (q n m : ℕ) [NeZero q] : Measurable (tapes q n m) := by
  apply Measurable.prodMk
  · exact measurable_pi_lambda (fun i => measurable_fst.comp ((measurable_pi_apply i).comp measurable_snd))
  · apply measurable_fst.prodMk
    exact measurable_pi_lambda (fun i => (scale_and_round q 1).measurable.comp
      (measurable_snd.comp ((measurable_pi_apply i).comp measurable_snd)))

theorem signal_measurable (q n m : ℕ) [NeZero q] :
    Measurable (fun u : (Fin n → ZMod q) × (Fin m → (Fin n → ZMod q) × ℝ) =>
      signal q n m u.1 u.2) :=
  (Measurable.of_discrete (f:=integerSignal q n m)).comp (measurable_tapes q n m)

theorem uniform_rows {A : Type} [Fintype A] [Nonempty A] [MeasurableSpace A]
    [MeasurableSingletonClass A] (m : ℕ) :
    (Measure.pi fun _ : Fin m => uniformLaw A) = uniformLaw (Fin m → A) := by
  classical
  apply Measure.ext_of_singleton
  intro x
  conv_lhs => rw [← Set.univ_pi_singleton x,Measure.pi_pi]
  have atom {T : Type} [Fintype T] [Nonempty T] [MeasurableSpace T] [MeasurableSingletonClass T]
      (x : T) : uniformLaw T {x} = (Fintype.card T : ℝ≥0∞)⁻¹ := by
    rw [uniformLaw,PMF.toMeasure_apply_singleton _ _ (measurableSet_singleton _),PMF.uniformOfFintype_apply]
  simp only [atom,Fintype.card_fun,Fintype.card_fin,Nat.cast_pow,ENNReal.inv_pow,Finset.prod_const,
    Finset.card_univ]

/-- Equality as measures, for all downstream tests and also for zero rows. -/
theorem ideal_signal (q n m : ℕ) [NeZero q] (σ : ℝ) :
    ((uniformLaw (Fin n → ZMod q)).prod
      (Measure.pi fun _ : Fin m => BDDRowLaw.ideal (A:=Fin n → ZMod q) σ)).map
        (fun u => signal q n m u.1 u.2) =
    (integerTapesLaw q n m (σ*q)).map (integerSignal q n m) := by
  let K := uniformLaw (Fin n → ZMod q)
  let A := uniformLaw (Rows q n m)
  let E := Measure.pi fun _ : Fin m => roundedGaussian (σ*q)
  have split := measurePreserving_arrowProdEquivProdArrow (Fin n → ZMod q) ℝ (Fin m)
    (fun _ => K) (fun _ => gaussian σ)
  rw [show (Measure.pi fun _ : Fin m => K) = A from uniform_rows m] at split
  have round := measurePreserving_pi _ _ (fun _ : Fin m => scale_and_round q σ)
  have splitRound := ((MeasurePreserving.id A).prod round).comp split
  have left := (MeasurePreserving.id K).prod splitRound
  have assoc := MeasurePreserving.symm _ (measurePreserving_prodAssoc K A E)
  have swap := (Measure.measurePreserving_swap (μ:=K) (ν:=A)).prod (MeasurePreserving.id E)
  have right := (measurePreserving_prodAssoc A K E).comp (swap.comp (assoc.comp left))
  have hp : MeasurePreserving (tapes q n m) ((uniformLaw (Fin n → ZMod q)).prod
      (Measure.pi fun _ : Fin m => BDDRowLaw.ideal (A:=Fin n → ZMod q) σ))
      (integerTapesLaw q n m (σ*q)) := right
  rw [←hp.map_eq,Measure.map_map Measurable.of_discrete hp.measurable]
  rfl

end
end Frodo.Security.Lattice.BDDRowIdeal
