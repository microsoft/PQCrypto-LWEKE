import SecurityProofs.Lattice.FiniteDecoder.Bits

/-! An arbitrary fresh binary-answer oracle on finite inputs is a mixture of
deterministic tests for analysis of a single call. The caller's execution
generates its own input, submits it and observes only the returned bit. -/
namespace Frodo.Security.Lattice.BDDOpaque
open MeasureTheory
open scoped ENNReal Classical
noncomputable section

def accept {S : Type*} (f : S→Bool) : Set S := {x | f x=true}

def mean {T : Type*} [Fintype T] (μ : PMF T) (f : T→ℝ) : ℝ := ∑ t,(μ t).toReal*f t

theorem weights {T : Type*} [Fintype T] (μ : PMF T) : ∑ t,(μ t).toReal=1 := by
  rw [←ENNReal.toReal_sum (fun t _ => μ.apply_ne_top t),← tsum_fintype (L := SummationFilter.unconditional _),μ.tsum_coe,ENNReal.toReal_one]

@[simp] theorem mean_const {T : Type*} [Fintype T] (μ : PMF T) (d : ℝ) :
    mean μ (fun _ => d)=d := by simp only [mean,←Finset.sum_mul,weights,one_mul]

theorem mean_gap {T : Type*} [Fintype T] (μ : PMF T) (d : ℝ) (f g : T→ℝ)
    (h : ∀ t,|f t-g t|≤d) : |mean μ f-mean μ g| ≤ d := by
  rw [mean,mean,←Finset.sum_sub_distrib]
  calc _ ≤ ∑ t,|(μ t).toReal*f t-(μ t).toReal*g t| := Finset.abs_sum_le_sum_abs _ _
       _ ≤ ∑ t,(μ t).toReal*d := Finset.sum_le_sum fun t _ => by
         rw [←mul_sub,abs_mul,abs_of_nonneg ENNReal.toReal_nonneg]
         exact mul_le_mul_of_nonneg_left (h t) ENNReal.toReal_nonneg
       _ = d := mean_const μ d

def tables {S : Type*} [Fintype S] (K : S→PMF Bool) : PMF (S→Bool) :=
  (Measure.pi fun x => (K x).toMeasure).toPMF

theorem tables_eval {S : Type*} [Fintype S] (K : S→PMF Bool) (x : S) :
    (tables K).map (Function.eval x)=K x := by
  apply PMF.toMeasure_injective
  rw [←PMF.toMeasure_map (Function.eval x) (tables K) (measurable_pi_apply x),tables,Measure.toPMF_toMeasure]
  exact (BDDEmpirical.coordinate (fun a => (K a).toMeasure) x).map_eq

def call {X S : Type*} (μ : PMF X) (render : X→Option S) (K : S→PMF Bool) : PMF Bool :=
  μ.bind fun x => match render x with
    | some s => K s
    | none => PMF.pure false

def observed {X S : Type*} (render : X→Option S) (f : S→Bool) (x : X) : Bool :=
  match render x with
  | some s => f s
  | none => false

theorem call_as_mixture {X S : Type*} [Fintype S] (μ : PMF X) (render : X→Option S) (K : S→PMF Bool) :
    call μ render K = (tables K).bind fun f => μ.map (observed render f) := by
  change _ = (tables K).bind fun f => μ.bind fun x => PMF.pure (observed render f x)
  rw [←PMF.bind_comm]
  apply congrArg (PMF.bind μ)
  funext x
  cases h : render x with
  | none => simp only [h,observed,PMF.bind_const]
  | some s =>
    simp only [h,observed]
    exact (tables_eval K s).symm

theorem probability_bind {T : Type*} [Fintype T] (μ : PMF T) (p : T→PMF Bool) :
    (μ.bind p).toMeasure.real {true}=mean μ (fun t=>(p t).toMeasure.real {true}) := by
  simp only [Measure.real,PMF.toMeasure_apply_singleton _ _ (measurableSet_singleton _),
    mean,PMF.bind_apply,tsum_fintype,ENNReal.toReal_sum (fun t _ => ENNReal.mul_ne_top (μ.apply_ne_top t) ((p t).apply_ne_top _)),ENNReal.toReal_mul]

end
end Frodo.Security.Lattice.BDDOpaque
