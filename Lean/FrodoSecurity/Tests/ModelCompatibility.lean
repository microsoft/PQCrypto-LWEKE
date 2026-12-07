import SecurityProofs.PKE.NormalFormGame

/-! Exact comparison with the old two-block noisy-learning setup. The audit
shares the independent-pair constructor; none of the samplers changes. -/

namespace Frodo.Security.ModelCompatibility
open NormalGame Matrix
noncomputable section

private def oldPair (p : PMF α) (q : PMF β) :=
  p.bind fun a => q.map (Prod.mk a)

private def oldSourceProblem {R : Type} [CommRing R] [Fintype R]
    {n m t : ℕ} (χ : PMF R) :
    NoisyLearning.Problem PMF (Mtx R t n × Mtx R m n) (Col R n) (Col R t × Col R m) where
  sampleChallenge := oldPair (flat _) (flat _)
  sampleSecret := flat _
  sampleError := oldPair (noise χ t) (noise χ m)
  noiseless := fun s design => (Matrix.mulVec design.1 s, Matrix.mulVec design.2 s)
  sampleUniform := oldPair (flat _) (flat _)

example {R : Type} [CommRing R] [Fintype R] {n m t : ℕ} (χ : PMF R) :
    sourceProblem (n := n) (m := m) (t := t) χ = oldSourceProblem χ := rfl

end
end Frodo.Security.ModelCompatibility
