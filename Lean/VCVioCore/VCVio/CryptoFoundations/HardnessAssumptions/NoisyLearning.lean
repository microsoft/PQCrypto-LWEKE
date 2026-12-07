/-
Copyright (c) 2026 Quang Dao, Oleksandr Vovkotrub. All rights reserved.
Released under Apache 2.0 license as described in the file LICENSE.
Authors: Quang Dao, Oleksandr Vovkotrub
-/

/-! The sampler and fixed-branch experiment kernel of upstream `NoisyLearning`
(1a771a60), generalized from `ProbComp` to a monad `m` so that the old
project's exact, total `PMF` samplers can be supplied directly. No sampler,
arithmetic law, Boolean score, or assumption is installed here. -/

universe u

namespace NoisyLearning

/-- A generic noisy-learning problem instance.

`Sample` is the public challenge data (e.g. a matrix), `Secret` is the hidden
secret, and `Output` is the noisy linear output given to the adversary. The
same shape covers LWE, module-LWE, and LPN once the carrier and the samplers
are chosen. -/
structure Problem (m : Type → Type u) (Sample Secret Output : Type) where
  /-- Sampler for the public challenge (e.g. the matrix `A`). -/
  sampleChallenge : m Sample
  /-- Sampler for the hidden secret. Short-secret variants restrict this
  distribution; nothing in the experiments requires it to be uniform. -/
  sampleSecret : m Secret
  /-- Sampler for the additive error term. -/
  sampleError : m Output
  /-- The noiseless map, e.g. `fun s A => vecMul s A`. -/
  noiseless : Secret → Sample → Output
  /-- The sampler for the reference value `u`, which stands in for `f(s, A) + e` in the random
  world of the decision game. It is uniform in the instances of this file, but nothing in the
  experiments requires it to be uniform. -/
  sampleUniform : m Output

section Generic

variable {m : Type → Type u} [Monad m] {Sample Secret Output : Type}

/-- The real noisy-learning distribution `(A, f(s, A) + e)`. -/
def distr [Add Output] (problem : Problem m Sample Secret Output) :
    m (Sample × Output) := do
  let challenge ← problem.sampleChallenge
  let secret ← problem.sampleSecret
  let error ← problem.sampleError
  return (challenge, problem.noiseless secret challenge + error)

/-- The matching reference distribution `(A, u)`. -/
def uniformDistr (problem : Problem m Sample Secret Output) :
    m (Sample × Output) := do
  let challenge ← problem.sampleChallenge
  let uniform ← problem.sampleUniform
  return (challenge, uniform)

/-- The real world: the adversary sees a sample from the real distribution. -/
def realExperiment [Add Output] (problem : Problem m Sample Secret Output)
    (adv : Sample × Output → m Bool) : m Bool := do
  adv (← distr problem)

/-- The random world: the adversary sees a sample from the matching reference
distribution. -/
def randomExperiment (problem : Problem m Sample Secret Output)
    (adv : Sample × Output → m Bool) : m Bool := do
  adv (← uniformDistr problem)

end Generic
end NoisyLearning
