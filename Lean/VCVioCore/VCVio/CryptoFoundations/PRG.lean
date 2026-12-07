/-
Copyright (c) 2026 Quang Dao. All rights reserved.
Released under Apache 2.0 license as described in the file LICENSE.
Authors: Quang Dao
-/

/-! `PRGScheme` and the real/ideal game kernel from VCVio 1a771a60.
The kernel takes its uniform sampler explicitly and runs in an arbitrary monad
rather than in VCVio's redesigned `ProbComp`. -/

universe u

/-- A pseudorandom generator with seed space `S` and output space `R`.
The generator is a deterministic function; security comes from the
seed being sampled uniformly. -/
structure PRGScheme (S R : Type) where
  /-- Deterministically map a seed to the generator's output. -/
  gen : S → R

namespace PRGScheme

variable {S R : Type} {m : Type → Type u} [Monad m]

/-- Real PRG experiment: sample a random seed and let the adversary
see the PRG output. -/
def prgRealExperiment (seed : m S) (prg : PRGScheme S R)
    (adversary : R → m Bool) : m Bool := do
  let s ← seed
  adversary (prg.gen s)

/-- Ideal PRG experiment: let the adversary see a uniformly random value. -/
def prgIdealExperiment (output : m R) (adversary : R → m Bool) : m Bool := do
  let r ← output
  adversary r

end PRGScheme
