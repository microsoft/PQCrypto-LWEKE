import SecurityProofs.GHSFrodo.Reprogram
import SecurityProofs.GHSFrodo.Plant

/-! # Hidden address programming for raw expansion queries

For fixed public inputs and fixed honest raw rows, a distinguisher is
given query access to a table. A query is local in the address register:
two tables agreeing on all addresses of nonzero input amplitude induce
exactly the same output state. A table-independent unitary following
the query can be included in the same step. The same circuit is used
for every value of the hidden seed, including on inverse passes.
-/
namespace Frodo.Security.GHSFrodo.Reprogram
open QuantumPuncture
open scoped Classical
noncomputable section

variable {X V I S J : Type}

/-- The controls of a query can depend on the basis vector and the
round. The initial state and final measurement are fixed. A spectator
workspace is allowed by including it in I. -/
structure Circuit (X V I : Type) [Fintype I] where
  start : State I
  unit : ‖start‖ = 1
  address : ℕ → I → X
  step : (X → V) → ℕ → Unitary I
  local_step : ∀ T T' i (ψ : State I),
    (∀ b, ψ b ≠ 0 → T (address i b) = T' (address i b)) →
    step T i ψ = step T' i ψ
  accept : Finset I

def Circuit.prob [Fintype I] (A : Circuit X V I) (Q : ℕ) (T : X → V) :=
  QROM.acceptMass A.accept (execute (A.step T) A.start Q)

/-- A circuit may be chosen separately for each public transcript, but
it cannot depend on the oracle table except through the indicated gates.
Fewer than Q calls can be padded by table-independent gates. -/
def Realized (f : (X → V) → ℝ) (Q : ℕ) : Prop :=
  ∃ (I : Type) (_ : Fintype I) (A : Circuit X V I), ∀ T, f T = A.prob Q T

theorem Realized.bounded {f : (X → V) → ℝ} {Q : ℕ}
    (hf : Realized f Q) (T : X → V) : 0 ≤ f T ∧ f T ≤ 1 := by
  obtain ⟨I,inst,A,eq⟩ := hf
  rw [eq]
  exact ⟨QROM.acceptMass_nonneg _ _, QROM.acceptMass_le_one _ _
    ((execute_norm _ _ _).trans A.unit)⟩

/-- A single sampled address vector is used in all Q queries. No
independence between the components of this vector is required. -/
theorem Realized.planted [Fintype S] {f : (X → V) → ℝ} {Q : ℕ}
    (hf : Realized f Q) (w : S → ℝ) (hw : ∀ s, 0 ≤ w s) (mass : ∑ s, w s = 1)
    (p : ℝ) (hp : 0 ≤ p) (a : S → J → X)
    (hhit : ∀ x, (∑ s, w s * (if x ∈ Set.range (a s) then (1:ℝ) else 0)) ≤ p)
    (T : X → V) (v : J → V) :
    |(∑ s, w s * f (Plant.put (a s) T v)) - f T| ≤ 4*(Q:ℝ)^2*p := by
  obtain ⟨I,inst,A,eq⟩ := hf
  let bad := fun (i : ℕ) (s : S) =>
    Finset.univ.filter (fun b : I => A.address i b ∈ Set.range (a s))
  have local_eq (i : ℕ) (s : S) (ψ : State I) :
      A.step (Plant.put (a s) T v) i (keep (bad i s) ψ) =
        A.step T i (keep (bad i s) ψ) := by
    apply A.local_step
    intro b hb
    apply Plant.put_away
    intro mem
    have h : b ∈ bad i s := Finset.mem_filter.mpr ⟨Finset.mem_univ _, mem⟩
    exact hb (by change (if b ∈ bad i s then 0 else ψ b) = 0; rw [ite_eq_left h])
  have small (i : ℕ) (b : I) : (∑ s, if b ∈ bad i s then w s else 0) ≤ p := by
    simpa only [bad, Finset.mem_filter, Finset.mem_univ, true_and, mul_ite, mul_one,
      mul_zero] using hhit (A.address i b)
  simp_rw [eq]
  exact hidden_set w hw mass p hp (A.step T)
    (fun i s => A.step (Plant.put (a s) T v) i) bad local_eq small A.start A.unit Q A.accept

end
end Frodo.Security.GHSFrodo.Reprogram
