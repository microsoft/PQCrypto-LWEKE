import SecurityProofs.Quantum.ClassicalDecapTree

/-! Coupling of classical request games with arbitrary coherent computations
between requests. Replacing the genuine answer on an empty extraction incurs
a spreadness cost. A wrong nonempty extraction incurs its first-event probability. -/
namespace Frodo.Security.QuantumDecapInstrument.Measured
open Frodo Figure5Profile QuantumExtract QuantumPuncture Sequence
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option synthInstance.maxSize 2000
set_option maxHeartbeats 700000
set_option linter.unusedSectionVars false
variable {X Z : Type} [LinearOrder X] [Fintype X] [Fintype Z] {p : Profile}

open private Measured.diff_sum from SecurityProofs.Quantum.ClassicalDecapTree

private theorem norm_aggregate {A E : Type} [Fintype A] [NormedAddCommGroup E]
    (u v : A → E) (a b d : ℝ) (ha : 0≤a) (hb : 0≤b) (hd : 0≤d)
    (hu : ∑ i, ‖u i‖^2 = a^2) (hv : ∑ i, ‖v i‖^2 = b^2) (h : ∑ i, ‖u i-v i‖^2 ≤ d^2) :
    (∑ i, (‖u i‖+‖v i‖)*‖u i-v i‖) ≤ (a+b)*d := by
  let w := fun i => ‖u i-v i‖
  have H : Real.sqrt (∑ i, (w i)^2) ≤ d := (Real.sqrt_le_sqrt h).trans_eq (Real.sqrt_sq hd)
  have A₁ := Real.sum_mul_le_sqrt_mul_sqrt Finset.univ (fun i => ‖u i‖) w
  have A₂ := Real.sum_mul_le_sqrt_mul_sqrt Finset.univ (fun i => ‖v i‖) w
  rw [hu,Real.sqrt_sq ha] at A₁
  rw [hv,Real.sqrt_sq hb] at A₂
  simpa only [add_mul,Finset.sum_add_distrib,w] using
    add_le_add (A₁.trans (mul_le_mul_of_nonneg_left H ha)) (A₂.trans (mul_le_mul_of_nonneg_left H hb))

private theorem transfer {A E : Type} [Fintype A] [NormedAddCommGroup E]
    (u v : A → E) (f g : A → ℝ) (a b d : ℝ) (ha : 0≤a) (hb : 0≤b) (hd : 0≤d)
    (hu : ∑ i, ‖u i‖^2 = a^2) (hv : ∑ i, ‖v i‖^2 = b^2) (h : ∑ i, ‖u i-v i‖^2 ≤ d^2)
    (pointwise : ∀ i, |f i-g i| ≤ (‖u i‖+‖v i‖)*‖u i-v i‖) :
    |(∑ i, f i)-∑ i, g i| ≤ (a+b)*d :=
  (Measured.diff_sum f g).trans ((Finset.sum_le_sum fun i _ => pointwise i).trans
    (norm_aggregate u v a b d ha hb hd hu hv h))

private theorem terminal {I : Type} [Fintype I] (E : Finset I) (u v : State I) :
    |QROM.acceptMass E u-QROM.acceptMass E v| ≤ (‖u‖+‖v‖)*‖u-v‖ := by
  let proj := fun w : State I => w-keep E w
  have nn (w : State I) : ‖proj w‖ ≤ ‖w‖ := by
    have eq := removed_sq E w
    have h := mass_split E w
    dsimp only [proj]; nlinarith [sq_nonneg ‖keep E w‖,norm_nonneg w,norm_nonneg (w-keep E w)]
  have sub : proj (u-v)=proj u-proj v := by
    ext i; by_cases hi : i∈E <;> simp [proj,keep,hi]
  rw [←removed_sq,←removed_sq]
  change |‖proj u‖^2-‖proj v‖^2| ≤ _
  rw [sq_sub_sq,abs_mul,abs_of_nonneg (add_nonneg (norm_nonneg _) (norm_nonneg _))]
  exact mul_le_mul (add_le_add (nn u) (nn v))
    ((abs_norm_sub_norm_le ..).trans ((congrArg norm sub).symm.le.trans (nn (u-v))))
    (abs_nonneg _) (add_nonneg (norm_nonneg _) (norm_nonneg _))

/-- Unnormalized outcome stability allows probabilities to be summed over
the measurements in the entire continuation without conditioning on a rare branch. -/
theorem run_diff (m : Mode) (pr : Ietf.Primitives) (tree : Tree p X Z) (u v : Ket X (G2Answer p) Z) :
    |run m pr tree u-run m pr tree v| ≤ (‖u‖+‖v‖)*‖u-v‖ := by
  induction tree generalizing u v with
  | done E =>
    unfold Sequence.Ket QuantumPuncture.State at u v
    simpa only [run,QROM.acceptMass] using (@terminal (Z × DB X (G2Answer p)) inferInstance E u v)
  | gate U t ih => simpa only [run,compute_norm,compute_dist] using ih (compute U u) (compute U v)
  | read P t ih => simpa only [run,←map_sub,LinearIsometryEquiv.norm_map] using ih (Sequence.query P u) (Sequence.query P v)
  | observe l t ih =>
    apply transfer (visible l u) (visible l v) _ _ _ _ _ (norm_nonneg _) (norm_nonneg _) (norm_nonneg _)
      (visible_total ..) (visible_total ..) _ (fun i => ih i _ _)
    simp_rw [←visible_sub,visible_total]
    rfl
  | decap r t ih =>
    let w := fun (v : Ket X (G2Answer p) Z) (o : Option X × Field p) => branch m pr r v o.1 o.2
    apply transfer (w u) (w v) _ _ _ _ _ (norm_nonneg _) (norm_nonneg _) (norm_nonneg _)
      (branch_total ..) (branch_total ..) _ (fun o => ih o.2 _ _)
    simp only [w,←branch_sub,branch_total,le_refl]

def budget : Tree p X Z → ℕ → Prop
  | .done _, _ => True
  | .gate _ t, n | .read _ t, n => budget t n
  | .observe _ t, n => ∀ o,budget (t o) n
  | .decap _ t, n => 0<n ∧ ∀ k,budget (t k) (n-1)

def bounded (pr : Ietf.Primitives) (ε : ℝ) : Tree p X Z → Prop
  | .done _ => True
  | .gate _ t | .read _ t => bounded pr ε t
  | .observe _ t => ∀ o, bounded pr ε (t o)
  | .decap r t => (∀ x, ((targetFiber pr r x).card:ℝ)/Fintype.card (G2Answer p) ≤ ε) ∧
      ∀ k, bounded pr ε (t k)

theorem real_middle (pr : Ietf.Primitives) (ε : ℝ) (hε : 0≤ε) (tree : Tree p X Z)
    (n : ℕ) (hn : budget tree n) (cap : bounded pr ε tree) (v : Ket X (G2Answer p) Z) :
    |run .real pr tree v-run .middle pr tree v| ≤ (n:ℝ)*(4*Real.sqrt ε)*‖v‖^2 := by
  induction tree generalizing v n with
  | done E => simp only [run,sub_self,abs_zero]; positivity
  | gate U t ih => simpa only [run,compute_norm] using ih n hn cap (compute U v)
  | read P t ih => simpa only [run,LinearIsometryEquiv.norm_map] using ih n hn cap (Sequence.query P v)
  | observe l t ih =>
    apply (Measured.diff_sum _ _).trans
    apply (Finset.sum_le_sum (fun o _ => ih o n (hn o) (cap o) (visible l v o))).trans_eq
    rw [←Finset.mul_sum,visible_total]
  | decap r t ih =>
    let w := fun mode (o : Option X × Field p) => branch mode pr r v o.1 o.2
    let a := fun o => run .real pr (t o.2) (w .real o)
    let b := fun o => run .real pr (t o.2) (w .middle o)
    let c := fun o => run .middle pr (t o.2) (w .middle o)
    have hdist : (∑ o, ‖w .real o-w .middle o‖^2) ≤ (2*Real.sqrt ε*‖v‖)^2 :=
      (guess_sq pr r ε cap.1 v).trans_eq (by ring_nf; rw [Real.sq_sqrt hε]; ring)
    have first := transfer (w .real) (w .middle) a b ‖v‖ ‖v‖ (2*Real.sqrt ε*‖v‖)
      (norm_nonneg _) (norm_nonneg _) (by positivity) (branch_total ..) (branch_total ..)
      hdist (fun o => run_diff .real pr (t o.2) _ _)
    have last := (Measured.diff_sum b c).trans (Finset.sum_le_sum (fun o _ =>
      ih o.2 (n-1) (hn.2 o.2) (cap.2 o.2) (w .middle o)))
    rw [←Finset.mul_sum,show (∑ o, ‖w .middle o‖^2)=‖v‖^2 from branch_total ..] at last
    have hn' : (n:ℝ) = ((n-1:ℕ):ℝ)+1 := by
      exact_mod_cast (Nat.sub_add_cancel (show 1 ≤ n from hn.1)).symm
    exact (abs_sub_le (∑ o,a o) (∑ o,b o) (∑ o,c o)).trans ((add_le_add first last).trans_eq (by rw [hn']; ring))

/-- The cost of the first wrong extracted message is its probability. Only
the empty-extraction re-encryption check incurs a square-root disturbance. -/
theorem comparison (pr : Ietf.Primitives) (ε : ℝ) (hε : 0≤ε) (tree : Tree p X Z)
    (n : ℕ) (hn : budget tree n) (cap : bounded pr ε tree) (v : Ket X (G2Answer p) Z) :
    |run .real pr tree v-run .sim pr tree v| ≤ (n:ℝ)*(4*Real.sqrt ε)*‖v‖^2 + fail pr tree v :=
  (abs_sub_le _ (run .middle pr tree v) _).trans
    (add_le_add (real_middle pr ε hε tree n hn cap v) (stopped pr tree v))

end
end Frodo.Security.QuantumDecapInstrument.Measured
