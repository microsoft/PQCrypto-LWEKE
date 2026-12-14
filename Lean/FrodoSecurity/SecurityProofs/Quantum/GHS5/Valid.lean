import SecurityProofs.Quantum.GHS5.Tree

/-! A certificate for a failure search with honest challenge draws.
F contains the addresses already drawn. The predicate p records what
the ordinary cell at each such address may contain on this branch. -/
namespace Frodo.Security.GHS5
open QuantumDecapInstrument QuantumExtract QuantumPuncture QuantumDecapInstrument.Sequence
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 500000
set_option synthInstance.maxSize 3000
set_option maxRecDepth 5000

variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

def Tree.Valid (B : X → Finset Y) (ε : ℝ) (T : ℕ) :
    Tree X Y Z → Finset X → (X → Option Y → Prop) → ℕ → ℕ → Prop
  | .done _, _, _, _, _ => True
  | .gate _ t, F, p, g, d => Valid B ε T t F p g d
  | .read _ t, F, p, g, d => 0 < g ∧ Valid B ε T t F p (g-1) d
  | .observe _ t, F, p, g, d => ∀ o, Valid B ε T (t o) F p g d
  | .draw x z t, F, p, g, d =>
      ∀ y, ∃ p' : X → Option Y → Prop,
        (∀ a ∈ insert x F, ∀ o, (a ∈ F → p a o) → (a = x → o.getD z = y) → p' a o) ∧
        Valid B ε T (t y) (insert x F) p' g d
  | .decap r t, F, p, g, d =>
      0 < d ∧ r.Small ε ∧
      (∀ i y, y ∈ r.S i → r.fails i y = true → y ∈ B i) ∧
      (∃ H : Finset X, (∀ x ∈ F, x ∉ H → r.S x = ∅) ∧ H.card ≤ T) ∧
      (∀ x ∈ F, ∀ o, p x o → ¬inFiber (r.S x) o) ∧
      ∀ i, Valid B ε T (t i) F p g (d-1)

end
end Frodo.Security.GHS5
