import SecurityProofs.Quantum.Figure5.MultiParallelCPA
import SecurityProofs.Quantum.Figure5.MeasuredPublic

/-! Exact full-ROM programming at an injective family of addresses. This
is a permutation of the *entire* oracle and an independent answer tape,
not a hybrid or an assertion that the adversary has not queried a cell.
The continuation may use the resulting table in public quantum operations,
private instruments, and adaptive messages. -/
namespace Frodo.Security.QuantumJointProgramming
open Figure5MixtureSecurity
open Figure5MultiParallelCPA (patchList patchList_off)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {I J Y : Type} [Fintype I] [Fintype J] [Fintype Y] [Nonempty Y]
open private Figure5MeasuredCCA.avg_pair from SecurityProofs.Quantum.Figure5.MeasuredPublic
open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure
  from SecurityProofs.Quantum.Figure5.QuantumRecovery

/-- Use the same patch operator as the checked multi-user CPA reduction. -/
def program (a : J ↪ I) (f : I → Y) (z : J → Y) : I → Y :=
  patchList f ((Finset.univ : Finset J).toList.map fun i => (a i,z i))

private theorem patch_mem (a : J ↪ I) (f : I → Y) (z : J → Y) (j : J)
    (t : List J) (mem : j ∈ t) : patchList f (t.map fun i => (a i,z i)) (a j) = z j := by
  induction t with
  | nil => simp at mem
  | cons i t ih =>
    simp only [List.map_cons,patchList]
    by_cases eq : j=i
    · subst i; exact Function.update_self ..
    · rw [Function.update_of_ne (fun h => eq (a.injective h))]
      exact ih ((List.mem_cons.mp mem).resolve_left eq)

@[simp] theorem program_on (a : J ↪ I) (f : I → Y) (z : J → Y) (j : J) :
    program a f z (a j) = z j :=
  patch_mem a f z j _ (Finset.mem_toList.mpr (Finset.mem_univ _))

theorem program_off (a : J ↪ I) (f : I → Y) (z : J → Y) (x : I)
    (off : ∀ j, a j ≠ x) : program a f z x = f x := by
  apply patchList_off
  intro c hc
  obtain ⟨j,_,rfl⟩ := List.mem_map.mp hc
  exact off j

private def swap (a : J ↪ I) (w : (I → Y) × (J → Y)) : (I → Y) × (J → Y) :=
  (program a w.1 w.2,w.1 ∘ a)

private theorem swap_twice (a : J ↪ I) (w : (I → Y) × (J → Y)) : swap a (swap a w) = w := by
  apply Prod.ext
  · funext x
    by_cases h : ∃ j, a j=x
    · obtain ⟨j,rfl⟩ := h; exact program_on ..
    · have off (j : J) : a j ≠ x := fun e => h ⟨j,e⟩
      exact (program_off a _ _ x off).trans (program_off a _ _ x off)
  · funext j
    exact program_on ..

/-- Simultaneously exchange all on-image cells with the independent tape. -/
def swapEquiv (a : J ↪ I) : ((I → Y) × (J → Y)) ≃ ((I → Y) × (J → Y)) :=
  ⟨swap a,swap a,swap_twice a,swap_twice a⟩

/-- Sample an entire oracle, and compute all its outputs at the addresses;
this is exactly resampling independent keys and programming them into that
same original table. The interpreter `K` may use the entire programmed table. -/
theorem mean_program (a : J ↪ I) (K : (I → Y) → (J → Y) → ℝ) :
    mean (SHAKEMatrix.flat (I → Y)) (fun f => K f (f ∘ a)) =
    mean (SHAKEMatrix.flat (I → Y)) (fun f => mean (SHAKEMatrix.flat (J → Y)) (fun z => K (program a f z) z)) := by
  let P := fun w : (I → Y) × (J → Y) => K w.1 (w.1 ∘ a)
  have eq := congrArg (fun μ => mean μ P) (SHAKEMatrix.flat_equiv (swapEquiv (Y:=Y) a))
  simp only [PMF.map,Figure5QuantumCPA.mean_bind,Figure5QuantumCPA.mean_pure,Function.comp_apply] at eq
  rw [Figure5MeasuredCCA.avg_pair,Figure5MeasuredCCA.avg_pair] at eq
  symm at eq
  simpa only [P,swapEquiv,Equiv.coe_fn_mk,swap,Function.comp_def,program_on,const_mean] using eq

/-- Same joint law with explicit finite enumerations of both function spaces.
In concrete profiles the structural decidable equality may choose an
extensionally equal but not definitionally equal enumeration. -/
theorem mean_program_enumerations (a : J ↪ I) (K : (I → Y) → (J → Y) → ℝ)
    (fi : Fintype (I → Y)) (fj : Fintype (J → Y)) :
    @mean (I → Y) fi (@SHAKEMatrix.flat (I → Y) fi inferInstance) (fun f => K f (f ∘ a)) =
    @mean (I → Y) fi (@SHAKEMatrix.flat (I → Y) fi inferInstance) (fun f =>
      @mean (J → Y) fj (@SHAKEMatrix.flat (J → Y) fj inferInstance) (fun z => K (program a f z) z)) := by
  let i₀ : Fintype (I → Y) := @Pi.instFintype I (fun _ => Y)
    (fun a b => Classical.propDecidable (a=b)) inferInstance (fun _ => inferInstance)
  let j₀ : Fintype (J → Y) := @Pi.instFintype J (fun _ => Y)
    (fun a b => Classical.propDecidable (a=b)) inferInstance (fun _ => inferInstance)
  rw [show fi = i₀ from Subsingleton.elim _ _,show fj = j₀ from Subsingleton.elim _ _]
  exact mean_program a K

end
end Frodo.Security.QuantumJointProgramming
