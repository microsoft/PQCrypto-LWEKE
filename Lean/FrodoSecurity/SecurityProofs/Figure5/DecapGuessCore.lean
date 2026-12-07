import SecurityProofs.Figure5.DecapPatch

/-! A public query distinguishes two fixed tables only at the exceptional
addresses. Count guesses made by an adaptive computation with private coins. -/
namespace Frodo.Security.Figure5DecapGuess
open Games OracleComp OracleSpec DeferredSampling USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {I X Y K : Type} {O : OracleSpec I}
abbrev Mark (O : OracleSpec I) := (i : I) → O.domain i → Bool
abbrev Answer (O : OracleSpec I) := QueryImpl O ProbComp
abbrev Pr (p : ProbComp Bool) := (probOutput p true).toReal

def hits (ref : Answer O) (mark : Mark O) (p : OracleComp O X) : ProbComp Bool :=
  p.construct' (fun _ => pure false) (fun i x _ k => if mark i x then pure true else
    ref.impl (query i x) >>= k) (pure false)

private theorem mono_add (q : ProbComp X) (l r bad : X → ProbComp Bool)
    (h : ∀ x, probOutput (l x) true ≤ probOutput (r x) true + probOutput (bad x) true) :
    probOutput (q >>= l) true ≤ probOutput (q >>= r) true + probOutput (q >>= bad) true := by
  simp only [probOutput_bind_eq_tsum,← ENNReal.tsum_add]
  exact ENNReal.tsum_le_tsum (fun x => (mul_le_mul_left' (h x) _).trans_eq (mul_add _ _ _))

private theorem upto_le (l r ref : Answer O) (mark : Mark O)
    (eq : ∀ i (x : O.domain i), mark i x = false →
      l.impl (query i x) = ref.impl (query i x) ∧ r.impl (query i x) = ref.impl (query i x))
    (p : OracleComp O Bool) :
    probOutput (simulateQ l p) true ≤ probOutput (simulateQ r p) true + probOutput (hits ref mark p) true := by
  induction p using OracleComp.inductionOn with
  | pure | failure => simp [hits,OracleComp.construct',probOutput_pure]
  | query_bind i x k ih =>
    simp only [simulateQ_query_bind]
    change _ ≤ _ + probOutput (if mark i x then pure true else ref.impl (query i x) >>= _) true
    cases hm : mark i x
    · rw [if_neg (by decide : false ≠ true), (eq i x hm).1,(eq i x hm).2]
      exact mono_add _ _ _ _ ih
    · simp only [if_true,probOutput_pure_self]
      exact probOutput_le_one.trans le_add_self

theorem upto (l r ref : Answer O) (mark : Mark O)
    (eq : ∀ i (x : O.domain i), mark i x = false →
      l.impl (query i x) = ref.impl (query i x) ∧ r.impl (query i x) = ref.impl (query i x))
    (p : OracleComp O Bool) :
    |Pr (simulateQ l p) - Pr (simulateQ r p)| ≤ Pr (hits ref mark p) := by
  have conv {a b c : ProbComp Bool} (le : probOutput a true ≤ probOutput b true + probOutput c true) :
      Pr a ≤ Pr b + Pr c := by
    have h := ENNReal.toReal_mono (ENNReal.add_ne_top.mpr ⟨probOutput_ne_top,probOutput_ne_top⟩) le
    rwa [ENNReal.toReal_add probOutput_ne_top probOutput_ne_top] at h
  have hr := conv (upto_le l r ref mark eq p)
  have hl := conv (upto_le r l ref mark (fun i x h => (eq i x h).symm) p)
  rw [abs_le]
  constructor <;> linarith

theorem split_hits (ref : Answer O) (a b : Mark O) (p : OracleComp O X) :
    Pr (hits ref (fun i x => a i x || b i x) p) ≤ Pr (hits ref a p) + Pr (hits ref b p) := by
  suffices h : probOutput (hits ref (fun i x => a i x || b i x) p) true ≤
      probOutput (hits ref a p) true + probOutput (hits ref b p) true by
    have t := ENNReal.toReal_mono (ENNReal.add_ne_top.mpr ⟨probOutput_ne_top,probOutput_ne_top⟩) h
    rwa [ENNReal.toReal_add probOutput_ne_top probOutput_ne_top] at t
  induction p using OracleComp.inductionOn with
  | pure | failure => simp [hits,OracleComp.construct',probOutput_pure]
  | query_bind i x k ih =>
    change probOutput (if a i x || b i x then pure true else ref.impl (query i x) >>= _) true ≤
      probOutput (if a i x then pure true else ref.impl (query i x) >>= _) true +
      probOutput (if b i x then pure true else ref.impl (query i x) >>= _) true
    cases ha : a i x <;> cases hb : b i x <;> simp only [Bool.false_or,Bool.true_or,
      Bool.false_eq_true,if_false,if_true,probOutput_pure_self]
    · exact mono_add _ _ _ _ ih
    · exact le_add_self
    · exact le_self_add
    · exact le_self_add

private theorem mean_prefix [Fintype K] [Nonempty K] (q : ProbComp X) (k : X → K → ProbComp Bool)
    (b : ℝ) (hb : 0 ≤ b) (h : ∀ x, mean (fun t => Pr (k x t)) ≤ b) :
    mean (fun t => Pr (q >>= fun x => k x t)) ≤ b := by
  letI : SelectableType K := STChallenge.finiteSampler _
  rw [← uniform_then,STChance.output_comm]
  apply STChance.bounded_continuation _ _ _ hb
  intro x; rw [uniform_then]; exact h x

/-- Each tagged address determines at most one hidden key. Other queries
have zero cost and arbitrary responses shared by all choices of that key. -/
theorem guess [Fintype K] [Nonempty K] (ref : Answer O) (m : K → Mark O) (cost : I → ℕ)
    (atom : ∀ i x, mean (fun t => if m t i x then (1:ℝ) else 0) ≤ (cost i:ℝ)/Fintype.card K)
    (p : OracleComp O X) (q : ℕ) (bound : Within cost p q) :
    mean (fun t => Pr (hits ref (m t) p)) ≤ (q:ℝ)/Fintype.card K := by
  induction p using OracleComp.inductionOn generalizing q with
  | pure | failure => simp [hits,OracleComp.construct',Pr,probOutput_pure]; positivity
  | query_bind i x k ih =>
    obtain ⟨hw,hk⟩ := bound
    let n := q-cost i
    let tail := fun t => Pr (ref.impl (query i x) >>= fun y => hits ref (m t) (k y))
    have next : mean tail ≤ (n:ℝ)/Fintype.card K :=
      mean_prefix _ _ _ (by positivity) (fun y => ih y n (hk y))
    calc
      _ ≤ mean (fun t => (if m t i x then (1:ℝ) else 0) + tail t) := by
        apply mean_le
        intro t
        change Pr (if m t i x then pure true else ref.impl (query i x) >>= _) ≤ _
        cases e : m t i x <;> simp [Pr,tail,probOutput_pure]
        exact le_rfl
      _ = mean (fun t => if m t i x then (1:ℝ) else 0) + mean tail := by
        simp only [mean,Finset.sum_add_distrib,add_div]
      _ ≤ _ := by
        have le := add_le_add (atom i x) next
        rwa [← add_div,← Nat.cast_add,show cost i + n = q by dsimp [n]; omega] at le

end
end Frodo.Security.Figure5DecapGuess
