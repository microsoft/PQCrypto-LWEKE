import SecurityProofs.Quantum.Puncture

/-! Batched coherent queries to an ordinary finite random oracle. A layer
specifies its active lanes. Their address, answer and work registers may
be jointly entangled. The first-hit monitor measures whether *any* active
address lies in the changed set before the table is queried. -/
namespace Frodo.Security.QuantumParallel
open QROM QuantumPuncture
noncomputable section
variable {X W : Type} [Fintype X] [Fintype W] {lanes w : ℕ}

abbrev Basis (X W : Type) (lanes w : ℕ) := (Fin lanes → X) × (Fin lanes → Word w) × W
abbrev Space (X W : Type) [Fintype X] [Fintype W] (lanes w : ℕ) := State (Basis X W lanes w)

def answers (mask : Finset (Fin lanes)) (h : X → Word w) (x : Fin lanes → X)
    (y : Fin lanes → Word w) : Fin lanes → Word w := fun j =>
  if j ∈ mask then wordXor (y j) (h (x j)) else y j

omit [Fintype X] in
theorem answers_twice (mask : Finset (Fin lanes)) (h : X → Word w) (x : Fin lanes → X)
    (y : Fin lanes → Word w) : answers mask h x (answers mask h x y) = y := by
  funext j
  by_cases eq : j ∈ mask <;> simp [answers,eq]

def permutation (mask : Finset (Fin lanes)) (h : X → Word w) : Equiv.Perm (Basis X W lanes w) where
  toFun := fun ⟨x,y,z⟩ => (x,answers mask h x y,z)
  invFun := fun ⟨x,y,z⟩ => (x,answers mask h x y,z)
  left_inv := fun ⟨_,_,_⟩ => by simp [answers_twice]
  right_inv := fun ⟨_,_,_⟩ => by simp [answers_twice]

def query (mask : Finset (Fin lanes)) (h : X → Word w) : Unitary (Basis X W lanes w) :=
  LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ (permutation mask h)

def marked (S : Finset X) (mask : Finset (Fin lanes)) : Finset (Basis X W lanes w) := by
  classical
  exact Finset.univ.filter (fun b => ∃ j ∈ mask, b.1 j ∈ S)

theorem agree_on_miss (S : Finset X) (mask : Finset (Fin lanes)) (h h' : X → Word w)
    (agree : ∀ x ∉ S, h x = h' x) (ψ : Space X W lanes w) :
    query mask h (keep (marked S mask) ψ) = query mask h' (keep (marked S mask) ψ) := by
  classical
  ext ⟨x,y,z⟩
  change keep (marked S mask) ψ (x,answers mask h x y,z) =
    keep (marked S mask) ψ (x,answers mask h' x y,z)
  by_cases hit : ∃ j ∈ mask, x j ∈ S
  · simp [keep,marked,hit]
  · have eq : answers mask h x y = answers mask h' x y := by
      funext j
      by_cases active : j ∈ mask
      · simp only [answers,if_pos active,agree _ (fun found => hit ⟨j,active,found⟩)]
      · simp [answers,active]
    rw [eq]

structure Step (X W : Type) [Fintype X] [Fintype W] (lanes w : ℕ) where
  prepare : Unitary (Basis X W lanes w)
  active : Finset (Fin lanes)

def instrument (S : Finset X) (h h' : X → Word w) (agree : ∀ x ∉ S, h x = h' x)
    (step : Step X W lanes w) : Layer (Basis X W lanes w) where
  prepare := step.prepare
  reference := query step.active h
  changed := query step.active h'
  marked := marked S step.active
  same := agree_on_miss S step.active h h' agree

def execute (h : X → Word w) : List (Step X W lanes w) → Space X W lanes w → Space X W lanes w
  | [], ψ => ψ
  | q::qs, ψ => execute h qs (query q.active h (q.prepare ψ))

private theorem run_eq (S : Finset X) (h h' : X → Word w) (agree : ∀ x ∉ S, h x = h' x)
    (qs : List (Step X W lanes w)) (ψ : Space X W lanes w) (b : Bool) :
    QuantumPuncture.run b (qs.map (instrument S h h' agree)) ψ = execute (if b then h' else h) qs ψ := by
  induction qs generalizing ψ with
  | nil => rfl
  | cons q qs ih => cases b <;> exact ih _

/-- All the first-hit probabilities refer to the actual monitored reference
circuit. Neither the marked set nor the altered replies need be independent
of the reference table for this pointwise bound. -/
theorem layer_bound (S : Finset X) (h h' : X → Word w) (agree : ∀ x ∉ S, h x = h' x)
    (qs : List (Step X W lanes w)) (ψ : Space X W lanes w) (unit : ‖ψ‖=1)
    (U : Unitary (Basis X W lanes w)) (E : Finset (Basis X W lanes w)) :
    |acceptMass E (U (execute h qs ψ))-acceptMass E (U (execute h' qs ψ))| ≤
      2*Real.sqrt ((qs.length : ℝ)*find (qs.map (instrument S h h' agree)) ψ) := by
  simpa only [run_eq,List.length_map,Bool.false_eq_true,if_false,if_true] using
    acceptance (qs.map (instrument S h h' agree)) ψ unit U E

end
end Frodo.Security.QuantumParallel
