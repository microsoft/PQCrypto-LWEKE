import SecurityProofs.Shared.Hybrid
import Mathlib.Logic.Equiv.Prod

/-! Draw each user's public key and its conditional ciphertext randomness
together, or draw all public keys first. The second lemma converts the
single uniform GHS tape to independent per-user and per-challenge coins. -/
namespace Frodo.Security.GHSFrodo
noncomputable section

private theorem joint_mass {α β : Type} (μ : PMF α) (ν : α → PMF β) (x : α × β) :
    (μ.bind fun a => (ν a).map fun b => (a,b)) x = μ x.1 * ν x.1 x.2 := by
  classical
  rw [PMF.bind_apply, tsum_eq_single x.1]
  · rw [PMF.map_apply, tsum_eq_single x.2]
    · rw [ite_eq_left (show x = (x.1,x.2) from rfl)]
    · intro b hb
      exact ite_eq_right fun h => hb (congrArg Prod.snd h).symm
  · intro a ha
    have ne (b : β) : x ≠ (a,b) := fun h => ha (congrArg Prod.fst h).symm
    simp [PMF.map_apply, ne]

/-- Product of the joint laws equals a product of first marginals followed
by a product of conditionals. There is no finite-support hypothesis. -/
theorem inds_pair {α β : Type} (k : ℕ) (μ : PMF α) (ν : α → PMF β) :
    Hybrid.inds k (fun _ => μ.bind fun a => (ν a).map fun b => (a,b)) =
      (Hybrid.inds k (fun _ => μ)).bind fun as' =>
        (Hybrid.inds k (fun i => ν (as' i))).map fun bs i => (as' i, bs i) := by
  classical
  ext x
  rw [Hybrid.inds_apply, PMF.bind_apply, tsum_eq_single (fun i => (x i).1)]
  · rw [PMF.map_apply, tsum_eq_single (fun i => (x i).2)]
    · rw [ite_eq_left (show x = (fun i => ((x i).1, (x i).2)) from rfl)]
      simp only [joint_mass, Hybrid.inds_apply, Finset.prod_mul_distrib]
    · intro bs hb
      apply ite_eq_right
      intro h
      exact hb (funext fun i => (congrArg Prod.snd (congrFun h i)).symm)
  · intro ys hy
    have ne (bs : Fin k → β) : x ≠ (fun i => (ys i, bs i)) :=
      fun h => hy (funext fun i => (congrArg Prod.fst (congrFun h i)).symm)
    simp [PMF.map_apply, ne]

/-- Currying the GHS tape preserves exactly the law of all the coins,
including the cases with no users or no queries. -/
theorem flat_slots {R : Type} [Fintype R] [Nonempty R] (u c : ℕ) :
    (PMF.uniformOfFintype (Fin u × Fin c → R)).map (fun f i j => f (i,j)) =
      Hybrid.inds u (fun _ => Hybrid.inds c (fun _ => PMF.uniformOfFintype R)) := by
  classical
  simp only [Hybrid.inds_uniform]
  let e := Equiv.curry (Fin u) (Fin c) R
  change (PMF.uniformOfFintype _).map e = PMF.uniformOfFintype _
  ext x
  rw [PMF.map_apply, tsum_eq_single (e.symm x)]
  · simp [PMF.uniformOfFintype_apply, Fintype.card_congr e]
  · intro a ha
    exact ite_eq_right fun h => ha (e.injective (by simp [← h]))

/-- Process each slot's coins using the corresponding user's public key. -/
theorem flat_slots_map {R β : Type} [Fintype R] [Nonempty R] (u c : ℕ) (F : Fin u → R → β) :
    (PMF.uniformOfFintype (Fin u × Fin c → R)).map (fun f i j => F i (f (i,j))) =
      Hybrid.inds u (fun i => Hybrid.inds c (fun _ => (PMF.uniformOfFintype R).map (F i))) := by
  let f := fun (i : Fin u) (r : Fin c → R) (j : Fin c) => F i (r j)
  have h := congrArg (fun p : PMF (Fin u → Fin c → R) => p.map fun x i => f i (x i))
    (flat_slots (R := R) u c)
  rw [PMF.map_comp, Hybrid.inds_map u _ f] at h
  have per (i : Fin u) :
      (Hybrid.inds c (fun _ => PMF.uniformOfFintype R)).map (f i) =
        Hybrid.inds c (fun _ => (PMF.uniformOfFintype R).map (F i)) :=
    Hybrid.inds_map c (fun _ => PMF.uniformOfFintype R) (fun _ => F i)
  simp only [per] at h
  exact h

end
end Frodo.Security.GHSFrodo
