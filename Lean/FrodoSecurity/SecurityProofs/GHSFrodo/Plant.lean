import SecurityProofs.Shared.SHAKEMatrix
import SecurityProofs.Shared.DeferredSampling

/-! # Simultaneous programming of independently sampled raw rows

On distinct hidden addresses, programming independent rows gives exactly
the joint law of a fresh random table and its entries at those addresses.
The entire table is retained in this identity. A later test may interrogate
it coherently. Key and encryption addresses live in disjoint domains.
-/
namespace Frodo.Security.GHSFrodo.Plant
open SHAKEMatrix (flat flat_equiv)
open DeferredSampling (mean mean_prod mean_const)
open private SHAKEMatrix.flat_pair from SecurityProofs.Shared.SHAKEMatrix
open scoped Classical
noncomputable section

variable {I J R S X V : Type}

/-- Replace every selected row. The theorems that use the selected
values require injectivity of the address map. -/
def put (s : J → X) (T : X → V) (v : J → V) (x : X) : V :=
  if h : ∃ j, s j = x then v (Classical.choose h) else T x

theorem put_at {s : J → X} (hs : Function.Injective s)
    (T : X → V) (v : J → V) (j : J) : put s T v (s j) = v j := by
  have h : ∃ i, s i = s j := ⟨j,rfl⟩
  rw [put,dite_eq_left h,hs (Classical.choose_spec h)]

theorem put_away {s : J → X} (T : X → V) (v : J → V) {x : X}
    (h : x ∉ Set.range s) : put s T v x = T x := by
  exact dite_eq_right h

theorem read_put {s : J → X} (hs : Function.Injective s)
    (T : X → V) (v : J → V) : put s T v ∘ s = v :=
  funext (put_at hs T v)

def exchange (s : J → X) (z : (X → V) × (J → V)) : (X → V) × (J → V) :=
  (put s z.1 z.2, z.1 ∘ s)

theorem exchange_twice {s : J → X} (hs : Function.Injective s) :
    Function.Involutive (exchange (V:=V) s) := by
  rintro ⟨T,v⟩
  refine Prod.ext ?_ (read_put hs T v)
  change put s (put s T v) (T ∘ s) = T
  funext x
  by_cases h : x ∈ Set.range s
  · obtain ⟨j,rfl⟩ := h
    rw [put_at hs]
    rfl
  · rw [put_away _ _ h, put_away _ _ h]

def exchangeEquiv (s : J → X) (hs : Function.Injective s) :
    ((X → V) × (J → V)) ≃ ((X → V) × (J → V)) where
  toFun := exchange s
  invFun := exchange s
  left_inv := exchange_twice hs
  right_inv := exchange_twice hs

section
variable [Fintype X] [Fintype J] [Fintype V] [Nonempty V]

/-- Program all the hidden addresses in a single operation. This is
an equality of joint laws, including all entries outside the planted set. -/
theorem joint (s : J → X) (hs : Function.Injective s) :
    ((flat (X → V)).bind fun T => (flat (J → V)).map fun v => (put s T v, v)) =
      (flat (X → V)).map (fun T => (T, T ∘ s)) := by
  let e := exchangeEquiv (V:=V) s hs
  have apply_e (z) : e z = exchange s z := rfl
  let f := fun z : (X → V) × (J → V) => (z.1,z.1 ∘ s)
  have h := congrArg (fun d => PMF.map f d) (flat_equiv e)
  rw [PMF.map_comp, ← SHAKEMatrix.flat_pair] at h
  simp only [PMF.map_bind, PMF.map_comp, Function.comp_def, f, apply_e,
    exchange, put_at hs] at h
  simpa only [PMF.map, PMF.bind_const, Function.comp_def] using h

/-- The expectation form allows arbitrary real tests of the joint data,
including a quantum acceptance probability. -/
theorem joint_mean (s : J → X) (hs : Function.Injective s)
    (f : (X → V) → (J → V) → ℝ) :
    mean (fun T => mean (fun v => f (put s T v) v)) = mean (fun T => f T (T ∘ s)) := by
  let e := exchangeEquiv (V:=V) s hs
  have apply_e (z) : e z = exchange s z := rfl
  let F := fun z : (X → V) × (J → V) => f z.1 (z.1 ∘ s)
  have h : mean (fun z => F (e z)) = mean F := by
    unfold mean
    rw [e.sum_comp]
  rw [mean_prod, mean_prod F] at h
  simpa only [F, apply_e, exchange, read_put hs, mean_const] using h

end

/-- For Frodo, I = Fin u, J = Fin u × Fin c. Key and encryption raw
streams may use a common padded row width and read different prefixes. -/
def tagged (k : I → R) (e : J → S) : I ⊕ J → R ⊕ S := Sum.map k e

theorem tagged_injective {k : I → R} {e : J → S}
    (hk : Function.Injective k) (he : Function.Injective e) :
    Function.Injective (tagged k e) := by
  rintro (a | a) (b | b) h <;> simp [tagged] at h ⊢
  · exact hk h
  · exact he h

end
end Frodo.Security.GHSFrodo.Plant
