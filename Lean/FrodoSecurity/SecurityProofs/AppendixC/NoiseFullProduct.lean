import SecurityProofs.Shared.AdaptiveNoise

/-! Independent coefficient blocks at all seed addresses. Each address has its
own output shape. Sampling and the fresh-row identity use no finiteness
assumption on the coefficient range or on the result of a continuation. -/
namespace Frodo.Security.NoiseFull
open scoped Classical
noncomputable section

variable {D X R : Type}
abbrev Addr (Seed : D → Type) := Sigma Seed
abbrev Rows (Seed Slot : D → Type) (X : Type) := (a : Addr Seed) → Slot a.1 → X

/-- One draw from μ per actual coefficient slot, in the basis used by the
adaptive noise interpreter. -/
def blockLaw (Slot : D → Type) [∀ d, Fintype (Slot d)] (μ : PMF X) (d : D) : PMF (Slot d → X) :=
  (Hybrid.inds (Fintype.card (Slot d)) (fun _ => μ)).map (AdaptiveNoise.asSlots Slot d)

section Product
variable {I : Type} {B : I → Type} [DecidableEq I]

/-- Starting from any table, replace the listed coordinates with independent
draws of their respective types. -/
private def sample (law : ∀ i, PMF (B i)) (base : ∀ i, B i) : List I → PMF ((i : I) → B i)
  | [] => PMF.pure base
  | i :: tail => (law i).bind fun b => (sample law base tail).map fun t => Function.update t i b

private theorem sample_swap (law : ∀ i, PMF (B i)) (base : ∀ i, B i) (a : I)
    (ls : List I) (mem : a ∈ ls) (k : ((i : I) → B i) → B a → PMF R) :
    (sample law base ls).bind (fun t => k t (t a)) =
      (law a).bind fun z => (sample law base ls).bind fun t => k (Function.update t a z) z := by
  induction ls generalizing k with
  | nil => simp at mem
  | cons i ls ih =>
    by_cases eq : a = i
    · subst i
      simp only [sample,PMF.bind_bind,PMF.bind_map,Function.comp_def,Function.update_self,
        Function.update_idem,PMF.bind_const]
    · have rem : a ∈ ls := (List.mem_cons.mp mem).resolve_left eq
      simp only [sample,PMF.bind_bind,PMF.bind_map,Function.comp_def,Function.update_of_ne eq]
      calc
        _ = (law i).bind (fun v => (law a).bind (fun z => (sample law base ls).bind fun t =>
          k (Function.update (Function.update t a z) i v) z)) := by
            apply congrArg (law i).bind
            funext v
            exact ih rem (fun t y => k (Function.update t i v) y)
        _ = _ := by
          rw [PMF.bind_comm (law i) (law a)]
          apply congrArg (law a).bind; funext z
          apply congrArg (law i).bind; funext v
          apply congrArg (sample law base ls).bind; funext t
          rw [Function.update_comm eq]

end Product
variable (Seed Slot : D → Type) [Fintype (Addr Seed)] [DecidableEq (Addr Seed)] [∀ d, Fintype (Slot d)]

/-- The full random table. Every address is visited exactly once in the
finite enumeration, overwriting the starting value at each coordinate. -/
def full (μ : PMF X) : PMF (Rows Seed Slot X) :=
  sample (fun a : Addr Seed => blockLaw Slot μ a.1)
    (fun _ _ => Classical.choose μ.support_nonempty) (Finset.univ : Finset (Addr Seed)).toList

/-- Reading an address from the full table has the same law as drawing that
whole row independently and writing it into a fresh full table. The
continuation may use both the response and the entire resulting table. -/
theorem full_swap (μ : PMF X) (a : Addr Seed)
    (k : Rows Seed Slot X → (Slot a.1 → X) → PMF R) :
    (full Seed Slot μ).bind (fun t => k t (t a)) =
      (blockLaw Slot μ a.1).bind fun z => (full Seed Slot μ).bind fun t => k (Function.update t a z) z := by
  apply sample_swap
  simp

/-- Every address has exactly its prescribed, domain-shaped marginal. -/
theorem full_row (μ : PMF X) (a : Addr Seed) :
    (full Seed Slot μ).map (fun t => t a) = blockLaw Slot μ a.1 := by
  have h := full_swap Seed Slot μ a (fun _ z => PMF.pure z)
  change (full Seed Slot μ).bind (fun t => PMF.pure (t a)) = _
  simpa only [PMF.bind_const, PMF.bind_pure] using h

end
end Frodo.Security.NoiseFull
