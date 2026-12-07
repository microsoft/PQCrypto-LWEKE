import SecurityProofs.Shared.SHAKEMatrix
import Mathlib.LinearAlgebra.Lagrange
import Mathlib.Algebra.Polynomial.Eval.Degree

/-! A table evaluator using n finite-field coefficients. Its restriction to
every set of at most n addresses is exactly uniform. Equality of bounded
table marginals is the hypothesis used by the polynomial method for
quantum oracle algorithms. -/
namespace Frodo.Security.QuantumLimitedTables
open Frodo.Security.SHAKEMatrix
open scoped BigOperators Classical
open private SHAKEMatrix.flat_snd SHAKEMatrix.map_table from SecurityProofs.Shared.SHAKEMatrix
noncomputable section

variable {X K : Type} [DecidableEq X] [Field K] [Fintype K]

/-- Evaluate a sampled coefficient vector at one encoded public address. -/
def read (code : X → K) {n : ℕ} (c : Fin n → K) (x : X) : K :=
  ∑ i, c i * code x ^ (i:ℕ)

private def restrict (code : X → K) (n : ℕ) (s : Finset X) : (Fin n → K) →+ (s → K) where
  toFun c x := read code c x
  map_zero' := by ext x; simp [read]
  map_add' c d := by ext x; simp [read,add_mul,Finset.sum_add_distrib]

omit [Fintype K] in
private theorem onto (code : X ↪ K) (n : ℕ) (s : Finset X) (size : s.card ≤ n) :
    Function.Surjective (restrict (code : X → K) n s) := by
  classical
  intro target
  let values : X → K := fun x => if mem : x∈s then target ⟨x,mem⟩ else 0
  let P := Lagrange.interpolate s (code : X → K) values
  have atNode (x : s) : P.eval (code x) = target x := by
    rw [show P.eval (code x) = values x from Lagrange.eval_interpolate_at_node values code.injective.injOn x.2]
    simp [values]
  refine ⟨fun i => P.coeff i,?_⟩
  funext x
  change (∑ i : Fin n,P.coeff i * code x ^ (i:ℕ))=_
  rw [←atNode]
  by_cases zero : P=0
  · simp [zero]
  have deg : P.natDegree < n := by
    have h : P.degree < (s.card : WithBot ℕ) := Lagrange.degree_interpolate_lt values code.injective.injOn
    rw [Polynomial.degree_eq_natDegree zero] at h
    exact lt_of_lt_of_le (by exact_mod_cast h) size
  rw [Polynomial.eval_eq_sum_range' deg]
  exact Fin.sum_univ_eq_sum_range (fun i => P.coeff i * code x ^ i) n

/-- A surjective homomorphism of finite additive groups preserves uniformity. -/
theorem uniform_map {A B : Type} [AddCommGroup A] [AddCommGroup B] [Fintype A] [Fintype B]
    (f : A →+ B) (surj : Function.Surjective f) : (flat A).map f=flat B := by
  classical
  let choose := Function.surjInv surj
  have ok : ∀b, f (choose b)=b := Function.rightInverse_surjInv surj
  let split : A ≃ f.ker × B :=
    { toFun := fun a => (⟨a-choose (f a), by simp [ok]⟩,f a)
      invFun := fun u => u.1.1+choose u.2
      left_inv := fun a => sub_add_cancel _ _
      right_inv := by rintro ⟨⟨a,ha⟩,b⟩; change f a=0 at ha; simp [ha,ok] }
  change (flat A).map (Prod.snd ∘ split)=flat B
  rw [←PMF.map_comp,flat_equiv,SHAKEMatrix.flat_snd]

/-- The sampler uses n field elements, independently of the number of
possible addresses. -/
theorem uniform_on (code : X ↪ K) (n : ℕ) (s : Finset X) (size : s.card≤n) :
    (flat (Fin n → K)).map (fun c => fun x : s => read code c x)=flat (s→K) :=
  uniform_map (restrict (code : X → K) n s) (onto code n s size)

/-- Uniformly projecting field output preserves exact independence. -/
theorem uniform_project {Y : Type} [Fintype Y] [Nonempty Y] (code : X ↪ K) (decode : K → Y)
    (balanced : (flat K).map decode=flat Y) (n : ℕ) (s : Finset X) (size : s.card≤n) :
    (flat (Fin n → K)).map (fun c => fun x : s => decode (read code c x))=flat (s→Y) := by
  classical
  let restrict := fun c : Fin n → K => fun x : s => read code c x
  let output := fun v : s → K => fun x => decode (v x)
  change (flat (Fin n → K)).map (output ∘ restrict)=flat (s→Y)
  rw [←PMF.map_comp,uniform_on code n s size]
  exact SHAKEMatrix.map_table decode balanced

end
end Frodo.Security.QuantumLimitedTables
