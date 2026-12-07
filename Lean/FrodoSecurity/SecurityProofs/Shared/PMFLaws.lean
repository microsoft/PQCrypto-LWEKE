import ToMathlib.General
import Mathlib.Probability.ProbabilityMassFunction.Constructions

/-! Product and transport laws shared by the finite exact PMF models. The
sampler is the Mathlib PMF monad, not a separate probability implementation. -/
namespace Frodo.Security.PMFLaws

noncomputable section
variable {α β γ δ : Type*}

/-- Independent draws in the order of the two product coordinates. -/
abbrev independent (p : PMF α) (q : PMF β) : PMF (α × β) :=
  p.bind fun a => q.map (Prod.mk a)

theorem independent_apply (p : PMF α) (q : PMF β) (z : α × β) :
    independent p q z = p z.1 * q z.2 := by
  classical
  rw [independent, PMF.bind_apply, tsum_eq_single z.1]
  · rw [PMF.map_apply, tsum_eq_single z.2]
    · simp
    · intro b hb
      rw [if_neg (fun h => hb (congrArg Prod.snd h).symm)]
  · intro a ha
    rw [PMF.map_apply]
    have hn (b : β) : z ≠ (a, b) := fun h => ha (congrArg Prod.fst h).symm
    simp [hn]

theorem uniform_product [Fintype α] [Fintype β] [Nonempty α] [Nonempty β] :
    PMF.uniformOfFintype (α × β) = independent (PMF.uniformOfFintype α) (PMF.uniformOfFintype β) := by
  ext z
  rw [independent_apply]
  simp [PMF.uniformOfFintype_apply, Fintype.card_prod, ENNReal.mul_inv]

theorem map_equiv_apply (e : α ≃ β) (p : PMF α) (b : β) :
    p.map e b = p (e.symm b) := by
  classical
  rw [PMF.map_apply, tsum_eq_single (e.symm b)]
  · simp
  · intro a ha
    exact if_neg (fun h => ha (e.injective (by simp [← h])))

theorem uniform_map_equiv [Fintype α] [Fintype β] [Nonempty α] [Nonempty β] (e : α ≃ β) :
    (PMF.uniformOfFintype α).map e = PMF.uniformOfFintype β := by
  ext b
  rw [map_equiv_apply]
  simp [PMF.uniformOfFintype_apply, Fintype.card_congr e]

theorem map_independent (p : PMF α) (q : PMF β) (f : α → γ) (g : β → δ) :
    (independent p q).map (Prod.map f g) = independent (p.map f) (q.map g) := by
  simp only [independent, PMF.map_bind, PMF.bind_map, PMF.map_comp]
  rfl

end
end Frodo.Security.PMFLaws
