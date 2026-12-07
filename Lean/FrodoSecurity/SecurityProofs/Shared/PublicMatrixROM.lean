import SecurityProofs.Shared.HiddenHash
import SecurityProofs.PKE.Theorem3

/-! Sampling the public matrix at a published seed in an ideal matrix-valued
oracle. The sampled matrix and the oracle used for later queries stay consistent.
Connecting this ideal interface to the byte-oriented generators is a separate proof. -/
namespace Frodo.Security.PublicMatrixROM
open scoped Classical
noncomputable section

variable {Ans : Type}

/-- Replacing an ideal oracle entry by an independent fresh output preserves
the joint law of the entry and the *complete* oracle. -/
theorem program {Seed M : Type} [Fintype Seed] [Fintype M] [Nonempty M] (s : Seed) :
    let μ := PMF.uniformOfFintype ((Seed → M) × M)
    μ.map (fun p => (p.1 s, p.1)) =
      μ.map (fun p => (p.2, Function.update p.1 s p.2)) := by
  classical
  intro μ
  let e := HiddenHash.swapEntry (O := M) s
  have inv : μ.map e = μ := by
    ext a
    rw [PMF.map_apply, tsum_eq_single (e.symm a)]
    · simp [μ, PMF.uniformOfFintype_apply]
    · intro b h
      exact if_neg fun eqn => h (e.injective (by simpa using eqn.symm))
  let real := fun p : (Seed → M) × M => (p.1 s, p.1)
  have h := congrArg (fun x : PMF ((Seed → M) × M) => x.map real) inv
  change (μ.map e).map real = μ.map real at h
  rw [PMF.map_comp] at h
  apply Eq.trans h.symm
  apply congrArg μ.map
  funext p
  simp [real, e, HiddenHash.swapEntry, Function.comp_def]

/-- Any continuation may keep the public seed, make further oracle queries,
and randomize. The seed law is arbitrary and independent of the oracle. -/
theorem publish {Seed M : Type} [Fintype Seed] [Fintype M] [Nonempty M]
    (seedLaw : PMF Seed) (K : Seed → M × (Seed → M) → PMF Ans) :
    let joint := PMF.uniformOfFintype ((Seed → M) × M)
    (seedLaw.bind fun s => (joint.map fun p => (p.1 s, p.1)).bind (K s)) =
      seedLaw.bind fun s => (joint.map fun p => (p.2, Function.update p.1 s p.2)).bind (K s) := by
  intro joint
  congr 1
  funext s
  exact congrArg (fun x => PMF.bind x (K s)) (program s)

/-- FrodoPKE specialization for an ideal seed-to-matrix oracle. -/
theorem frodo_matrix {d n : ℕ} {Seed : Type} [Fintype Seed] (seedLaw : PMF Seed)
    (K : Seed → Frodo.Algebraic.Mat d n n × (Seed → Frodo.Algebraic.Mat d n n) → PMF Ans) :
    let joint := PMF.uniformOfFintype ((Seed → Frodo.Algebraic.Mat d n n) × Frodo.Algebraic.Mat d n n)
    (seedLaw.bind fun s => (joint.map fun p => (p.1 s, p.1)).bind (K s)) =
      seedLaw.bind fun s => (joint.map fun p => (p.2, Function.update p.1 s p.2)).bind (K s) :=
  publish seedLaw K

end
end Frodo.Security.PublicMatrixROM
