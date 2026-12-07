import Mathlib.Analysis.InnerProductSpace.PiL2
import Mathlib.Tactic.NormNum
import ToMathlib.General

/-! Finite quantum random oracles and the component bounds in FrodoKEM §7.1.2.
The quantum oracle is a linear isometry on complex amplitudes. A table is sampled
once per experiment and shared by every query. The final composition explicitly
takes the CPA, decapsulation simulation and failing-plaintext estimates as hypotheses. -/

namespace Frodo.Security.QROM

noncomputable section

abbrev Word (w : ℕ) := Fin w → Bool
abbrev Basis (X W : Type) (w : ℕ) := X × Word w × W
abbrev Ket (X W : Type) (w : ℕ) [Fintype X] [Fintype W] :=
  EuclideanSpace ℂ (Basis X W w)

/-- Bitwise XOR. -/
def wordXor {w : ℕ} (a b : Word w) : Word w := fun j => xor (a j) (b j)

@[simp] theorem wordXor_cancel {w : ℕ} (a b : Word w) : wordXor (wordXor a b) b = a := by
  funext j
  simp only [wordXor, Bool.xor_assoc, Bool.xor_self, Bool.xor_false]

/-- Basis permutation of the query. The workspace can be entangled with both registers. -/
def xorPerm {X W : Type} {w : ℕ} (h : X → Word w) : Equiv.Perm (Basis X W w) where
  toFun := fun ⟨x, y, t⟩ => (x, wordXor y (h x), t)
  invFun := fun ⟨x, y, t⟩ => (x, wordXor y (h x), t)
  left_inv := fun ⟨_, _, _⟩ => by simp
  right_inv := fun ⟨_, _, _⟩ => by simp

/-- Coherent evaluation of the fixed table on arbitrary superpositions. -/
def query {X W : Type} [Fintype X] [Fintype W] {w : ℕ} (h : X → Word w) :
    Ket X W w ≃ₗᵢ[ℂ] Ket X W w := LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ (xorPerm h)

theorem query_basis {X W : Type} [Fintype X] [Fintype W] [DecidableEq X] [DecidableEq W]
    {w : ℕ} (h : X → Word w) (x : X) (y : Word w) (t : W) (a : ℂ) :
    query h (EuclideanSpace.single (x, y, t) a) =
      EuclideanSpace.single (x, wordXor y (h x), t) a :=
  EuclideanSpace.piLpCongrLeft_single _ _ _

theorem query_twice {X W : Type} [Fintype X] [Fintype W] {w : ℕ}
    (h : X → Word w) (ψ : Ket X W w) : query h (query h ψ) = ψ := by
  ext ⟨x,y,t⟩
  change ψ (x, wordXor (wordXor y (h x)) (h x), t) = ψ (x,y,t)
  rw [wordXor_cancel]

/-- The oracle distribution draws a uniformly random *whole* finite function. -/
def randomTable (X : Type) [Fintype X] (w : ℕ) : PMF (X → Word w) := by
  classical
  exact PMF.uniformOfFintype _

/-- An experiment can draw the independent G₁, G₂ and F tables once, then use
the corresponding coherent query operators throughout its execution. -/
def threeTables (X Y Z : Type) [Fintype X] [Fintype Y] [Fintype Z] (i j k : ℕ) :
    PMF ((X → Word i) × (Y → Word j) × (Z → Word k)) := do
  let g₁ ← randomTable X i
  let g₂ ← randomTable Y j
  let f ← randomTable Z k
  pure (g₁, g₂, f)

/-- A sequential circuit with a fixed number of calls. The given unitaries can
operate on all input, answer and work registers. Each layer calls the same table. -/
def run {X W : Type} [Fintype X] [Fintype W] {w : ℕ} (h : X → Word w)
    (gates : List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w)) (ψ : Ket X W w) : Ket X W w :=
  gates.foldl (fun state U => query h (U state)) ψ

theorem run_norm {X W : Type} [Fintype X] [Fintype W] {w : ℕ} (h : X → Word w)
    (gates : List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w)) (ψ : Ket X W w) :
    ‖run h gates ψ‖ = ‖ψ‖ := by
  induction gates generalizing ψ with
  | nil => rfl
  | cons U us ih =>
    change ‖run h us (query h (U ψ))‖ = ‖ψ‖
    rw [ih, LinearIsometryEquiv.norm_map, LinearIsometryEquiv.norm_map]

/-- Projective measurement of an accepting set of computational basis states. -/
def acceptMass {ι : Type} [Fintype ι] (accept : Finset ι) (ψ : EuclideanSpace ℂ ι) : ℝ :=
  ∑ i ∈ accept, ‖ψ i‖ ^ 2

theorem acceptMass_nonneg {ι : Type} [Fintype ι] (accept : Finset ι)
    (ψ : EuclideanSpace ℂ ι) : 0 ≤ acceptMass accept ψ := by
  exact Finset.sum_nonneg fun i _ => sq_nonneg _

theorem acceptMass_le_one {ι : Type} [Fintype ι] (accept : Finset ι)
    (ψ : EuclideanSpace ℂ ι) (normalized : ‖ψ‖ = 1) : acceptMass accept ψ ≤ 1 := by
  classical
  calc
    _ ≤ ∑ i, ‖ψ i‖ ^ 2 := Finset.sum_le_sum_of_subset_of_nonneg
      (Finset.subset_univ _) (fun _ _ _ => sq_nonneg _)
    _ = ‖ψ‖ ^ 2 := (PiLp.norm_sq_eq_of_L2 (fun _ : ι => ℂ) ψ).symm
    _ = 1 := by rw [normalized, one_pow]

/-- Acceptance in the finite random-oracle experiment. The state and all circuit
gates are independent of the table. A final arbitrary unitary precedes basis
measurement. All oracle invocations in one run use the same sampled table. -/
def qromAccept {X W : Type} [Fintype X] [Fintype W] {w : ℕ}
    (gates : List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w))
    (finalGate : Ket X W w ≃ₗᵢ[ℂ] Ket X W w)
    (accept : Finset (Basis X W w)) (ψ : Ket X W w) : ℝ := by
  classical
  exact (∑ h : X → Word w, acceptMass accept (finalGate (run h gates ψ))) /
    (Fintype.card (X → Word w) : ℝ)

theorem qromAccept_mem_unit {X W : Type} [Fintype X] [Fintype W] {w : ℕ}
    (gates : List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w))
    (finalGate : Ket X W w ≃ₗᵢ[ℂ] Ket X W w)
    (accept : Finset (Basis X W w)) (ψ : Ket X W w) (hψ : ‖ψ‖ = 1) :
    qromAccept gates finalGate accept ψ ∈ Set.Icc (0 : ℝ) 1 := by
  classical
  have hc : (0 : ℝ) < Fintype.card (X → Word w) := by exact_mod_cast Fintype.card_pos
  constructor
  · exact div_nonneg (Finset.sum_nonneg fun h _ => acceptMass_nonneg _ _) hc.le
  · apply (div_le_iff₀ hc).2
    calc
      _ ≤ ∑ _ : X → Word w, (1 : ℝ) := by
        apply Finset.sum_le_sum
        intro h _
        exact acceptMass_le_one _ _ (by rw [LinearIsometryEquiv.norm_map, run_norm, hψ])
      _ = _ := by simp

/-- Query caps for the amended §7.1.2 statement. The public oracle interfaces
are G₁, G₂, and F. Honest and simulated internal calls have separate costs in
the reductions that produce the component adversaries. The message space has positive cardinality. -/
structure Budget where
  users : ℕ
  challenges : ℕ
  /-- Public G₁ and G₂ queries combined. -/
  q : ℕ
  /-- Public final-hash F queries. -/
  qF : ℕ
  qD : ℕ
  /-- Public oracle-query depth, including F layers. -/
  depth : ℕ
  saltBits : ℕ
  lambda : ℕ
  gamma : ℕ
  messages : ℕ+
  delta : ℝ

/-- Total number of public oracle queries charged to the adversary. -/
def Budget.totalQueries (b : Budget) : ℕ := b.q + b.qF

def cpaBound (b : Budget) (a : ℝ) : ℝ :=
  4 * Real.sqrt (b.depth * a) +
  (b.users : ℝ) * b.challenges * (b.challenges - 1 : ℕ) /
    (((b.messages : ℕ) : ℝ) * (2:ℝ)^b.saltBits) +
  4 * Real.sqrt (b.depth * (6 * (b.totalQueries : ℝ) / ((b.messages : ℕ) : ℝ)) + 1 / (2:ℝ)^b.lambda)

/-- The one-target monitored CPA game has loss at most the amended Eq. (4)
when its actual depth, number of oracle calls and PKE advantage fit the
budget. The collision addend is nonnegative for every choice of counters. -/
theorem singleTarget_cpaBound (b : Budget) (D Q M : ℕ) (ε a : ℝ)
    (hd : D ≤ b.depth) (hq : Q ≤ b.totalQueries) (hm : (b.messages : ℕ) = M)
    (hne : 0 ≤ ε) (ha : ε ≤ a) :
    2 * Real.sqrt ((D : ℝ) * (ε + 4 * (Q : ℝ) / M)) ≤ cpaBound b a := by
  subst M
  let A := (b.depth : ℝ) * a
  let B := (b.depth : ℝ) * (6 * (b.totalQueries : ℝ) / (b.messages : ℕ)) +
    1 / (2 : ℝ)^b.lambda
  have hd' : (D : ℝ) ≤ b.depth := by exact_mod_cast hd
  have hq' : (Q : ℝ) ≤ b.totalQueries := by exact_mod_cast hq
  have hA : 0 ≤ A := mul_nonneg (Nat.cast_nonneg _) (hne.trans ha)
  have hB : 0 ≤ B := by dsimp [B]; positivity
  have first : (D : ℝ) * ε ≤ A := mul_le_mul hd' ha hne (Nat.cast_nonneg _)
  have counts : 4 * (Q : ℝ) ≤ 6 * b.totalQueries := by linarith [Nat.cast_nonneg (α:=ℝ) Q]
  have second : (D : ℝ) * (4 * Q / (b.messages : ℕ)) ≤ B := by
    apply le_add_of_le_of_nonneg _ (by positivity)
    exact mul_le_mul hd' (div_le_div_of_nonneg_right counts (by positivity))
      (by positivity) (Nat.cast_nonneg _)
  have split : Real.sqrt ((D : ℝ) * (ε + 4 * Q / (b.messages : ℕ))) ≤
      Real.sqrt A + Real.sqrt B := by
    apply Real.sqrt_le_iff.mpr ⟨by positivity, ?_⟩
    rw [mul_add]
    apply (add_le_add first second).trans
    rw [add_sq, Real.sq_sqrt hA, Real.sq_sqrt hB]
    have h2 : 0 ≤ 2 * Real.sqrt A * Real.sqrt B := by positivity
    linarith
  have collision : 0 ≤ (b.users : ℝ) * b.challenges * (b.challenges - 1 : ℕ) /
      (((b.messages : ℕ) : ℝ) * (2 : ℝ)^b.saltBits) := by positivity
  change _ ≤ 4 * Real.sqrt A + _ + 4 * Real.sqrt B
  linarith [Real.sqrt_nonneg A, Real.sqrt_nonneg B]

def correctnessLoss (b : Budget) : ℝ := 10 * ((b.totalQueries : ℝ) + b.qD + 1)^2 * b.delta

def simulationLoss (b : Budget) : ℝ :=
  12 * (b.qD : ℝ) * (b.totalQueries + 4 * (b.qD : ℝ)) * (2:ℝ) ^ (-(b.gamma : ℝ) / 2)

/-- Right-hand side of the amended Theorem 2, with all three public oracles charged. -/
def theorem2Bound (b : Budget) (a : ℝ) : ℝ :=
  cpaBound b a + correctnessLoss b + simulationLoss b

/-- Historical right-hand side of Eqs. (4)–(5). It uses the combined G₁/G₂
count even when the trace contains F queries. -/
def printedBound (b : Budget) (a : ℝ) : ℝ :=
  theorem2Bound {b with qF := 0} a

theorem eq_printed_of_no_F (b : Budget) (h : b.qF = 0) (a : ℝ) :
    theorem2Bound b a = printedBound b a := by
  cases b; simp_all [printedBound]

/-- Charging F enlarges each query-dependent estimate when the correctness
parameter is a probability bound. -/
theorem printed_le_amended (b : Budget) (a : ℝ) (hδ : 0 ≤ b.delta) :
    printedBound b a ≤ theorem2Bound b a := by
  have hq : (b.q : ℝ) ≤ (b.q + b.qF : ℕ) := by exact_mod_cast Nat.le_add_right b.q b.qF
  unfold printedBound theorem2Bound cpaBound correctnessLoss simulationLoss
  simp only [Budget.totalQueries, Nat.add_zero]
  gcongr

/-- Conditional composition, with explicit adversary witnesses and the three
component advantage statements. Establishing those hypotheses for the quantum
games is the cryptographic part of Theorem 2. -/
theorem theorem2_of_components {CCA KCPA PCPA FFP : Type*} (b : Budget)
    (cca : CCA → ℝ) (kemCPA : KCPA → ℝ) (pkeCPA : PCPA → ℝ) (ffp : FFP → ℝ)
    (hSim : ∀ a, ∃ k f, cca a ≤ kemCPA k + ffp f + simulationLoss b)
    (hCPA : ∀ k, ∃ p, kemCPA k ≤ cpaBound b (pkeCPA p))
    (hFFP : ∀ f, ffp f ≤ correctnessLoss b) (a : CCA) :
    ∃ p, cca a ≤ theorem2Bound b (pkeCPA p) := by
  obtain ⟨k,f,h⟩ := hSim a
  obtain ⟨p,hp⟩ := hCPA k
  have hf := hFFP f
  unfold theorem2Bound
  exact ⟨p, by linarith⟩


end
end Frodo.Security.QROM
