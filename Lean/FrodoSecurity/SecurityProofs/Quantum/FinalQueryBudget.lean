import SecurityProofs.Figure5.G2Collision
import SecurityProofs.Quantum.Qrom

/-! The separate F oracle in Figure 5 carries information even if no queries
are made to G₁ or G₂. This finite instance tests a literal accounting of q in
Theorem 2. It uses one message, perfect correctness, and one challenge. -/
namespace Frodo.Security.QuantumFinalQueryBudget
open Games OracleComp QROM DeferredSampling
open scoped Classical
noncomputable section

def scheme : ExplicitPKE Unit Unit Unit Unit Unit where
  keygen := pure ((),())
  encrypt _ _ _ := ()
  decrypt _ _ := ()

def wire : Wire Unit Unit Unit Unit Unit Bool Unit where
  pk _ := []
  ct _ := []
  msg _ := []
  salt _ := []
  digest _ := []
  key k := [k]
  fallback _ := [false]

/-- The lazy transcript uses exactly one G₂ bit and at most two F bits at
distinct addresses. On an address reuse it preserves the original answer. -/
def cells (k low high : Bool) : Tables Unit Unit Bool Bool where
  G₁ _ := ()
  G₂ _ := ((),k)
  F bits := if bits = [true] then high else low

/-- The observer makes one direct public F query, independently of the
encapsulation's internal oracle calls. -/
def observe (s : Bool) : PublicComp (hashSpec Unit Unit Bool Bool) Bool := do
  let x : Bool ← hquery (D:=Unit) (R:=Unit) (K:=Bool) (SS:=Bool) .F [false]
  return decide (x = s)

theorem honest (k low high : Bool) :
    fixedTable (cells k low high) (sfoEncAt scheme wire () () ()) =
      pure (((),()),if k then high else low) := by
  rw [Figure5G2Collision.point_enc]
  cases k <;> rfl

theorem observed (k low high s : Bool) :
    fixedTable (cells k low high) (observe s) = pure (low == s) := by
  rw [observe, fixed_bind, fixed_f (cells k low high) [false], pure_bind, fixed_pure]
  apply congrArg (pure : Bool → ProbComp Bool)
  change decide ((if [false] = [true] then high else low) = s) = _
  cases low <;> cases s <;> cases high <;> decide

theorem basis_query (low high : Bool) :
    QROM.query (W:=Unit) (fun k : Bool => (fun _ : Fin 1 => if k then high else low))
      (EuclideanSpace.single (false,(fun _ => false),()) (1:ℂ)) =
        EuclideanSpace.single (false,(fun _ => low),()) (1:ℂ) := by
  rw [query_basis]
  cases low <;> rfl

private def test (testBit : Bool) (k lo hi independent : Bool) : ℝ :=
  if (lo == (if testBit then (if k then hi else lo) else independent)) then 1 else 0

/-- In each branch the hidden G₂ prekey, the two F answers, and the
independent challenger key are four independent fair bits. -/
def branch (b : Bool) : ℝ :=
  mean fun k : Bool => mean fun lo : Bool => mean fun hi : Bool =>
    mean fun fresh : Bool => test b k lo hi fresh

theorem branch_laws : branch true = 3/4 ∧ branch false = 1/2 := by
  norm_num [branch,mean,Fintype.sum_bool,test]

/-- For any PKE observer, including one that retains quantum memory, the
two challenge branches give the identical ciphertext and conditioning
state. The function may describe any final Born-rule acceptance event. -/
def baseScore {S : Type} [Fintype S] (prior : PMF S) (prepare : S → Unit × Unit)
    (accept : S → Unit → ℝ) (b : Bool) :=
  ∑ s, (prior s).toReal * accept s (scheme.encrypt () (if b then (prepare s).1 else (prepare s).2) ())

theorem base_zero {S : Type} [Fintype S] (prior : PMF S) (prepare : S → Unit × Unit)
    (accept : S → Unit → ℝ) : |baseScore prior prepare accept true - baseScore prior prepare accept false| = 0 := by
  simp [baseScore,scheme]

theorem perfect (m r : Unit) : scheme.decrypt () (scheme.encrypt () m r) = m := Subsingleton.elim _ _

/-- Actual public calls by the observer, including its single F query. -/
def observerBudget (lambda : ℕ) : Budget where
  users := 1
  challenges := 1
  q := 0
  qF := 1
  qD := 0
  depth := 1
  saltBits := 0
  lambda := lambda
  gamma := 0
  messages := 1
  delta := 0

/-- Budget used by the printed accounting. -/
def literalBudget (l : ℕ) : Budget := {(observerBudget l) with qF := 0}

/-- For the literal budget, when the salt error exponent is at least 9,
the printed right side is strictly below the normalized KEM gap 1/4.
At one challenge a salt collision is impossible. -/
theorem literal_budget_fails (l : ℕ) (hl : 9 ≤ l) :
    printedBound (observerBudget l) 0 <
      |branch true - branch false| := by
  rw [branch_laws.1,branch_laws.2]
  simp only [printedBound,theorem2Bound,cpaBound,correctnessLoss,simulationLoss,Budget.totalQueries,observerBudget]
  norm_num
  have e : (2:ℝ)^9 ≤ (2:ℝ)^l := pow_le_pow_right₀ (by norm_num) hl
  have x : 1/(2:ℝ)^l < (1/16:ℝ)^2 := by
    apply (div_lt_iff₀ (by positivity)).mpr
    norm_num at e ⊢
    linarith
  have hs : Real.sqrt (1/(2:ℝ)^l) < 1/16 := (Real.sqrt_lt' (by norm_num)).mpr x
  norm_num [one_div,abs_of_nonneg] at hs ⊢
  linarith

private def countG : ℕ ⊕ HashIndex → ℕ
  | .inr .G₁ | .inr .G₂ => 1
  | _ => 0

private def countF : ℕ ⊕ HashIndex → ℕ
  | .inr .F => 1
  | _ => 0

/-- The actual VCVio program has G₁/G₂ cost zero and F cost exactly one
on every path (in particular, the F cap cannot be zero). -/
theorem observe_queries (s : Bool) :
    USimulation.Within countG (observe s) 0 ∧
    USimulation.Within countF (observe s) 1 ∧ ¬ USimulation.Within countF (observe s) 0 := by
  refine ⟨⟨Nat.zero_le _, fun _ => trivial⟩, ⟨le_rfl, fun _ => trivial⟩, ?_⟩
  intro h
  exact Nat.not_succ_le_zero 0 h.1

/-- Charging the actual final-hash call covers the normalized witness gap
of one quarter for every residual exponent. -/
theorem amended_budget_covers (l : ℕ) :
    |branch true - branch false| ≤ theorem2Bound (observerBudget l) 0 := by
  rw [branch_laws.1,branch_laws.2]
  norm_num [theorem2Bound,cpaBound,correctnessLoss,simulationLoss,Budget.totalQueries,observerBudget]
  have one : (1:ℝ) ≤ Real.sqrt (6 + ((2:ℝ)^l)⁻¹) := by
    rw [← Real.sqrt_one]
    apply Real.sqrt_le_sqrt
    have h : 0 ≤ ((2:ℝ)^l)⁻¹ := by positivity
    linarith
  linarith

end
end Frodo.Security.QuantumFinalQueryBudget
