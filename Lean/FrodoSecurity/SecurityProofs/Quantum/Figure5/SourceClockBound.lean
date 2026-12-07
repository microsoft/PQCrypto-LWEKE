import SecurityProofs.Quantum.Figure5.SourcePoint
import SecurityProofs.Quantum.Figure5.MeasuredDigestCollision
import SecurityProofs.Quantum.Figure5.ClockSaltBlind
import SecurityProofs.Quantum.O2H

/-! Carry the whole framed source to the actual mark-blind score. The
seeded-design transfer of that score is stated separately. -/
namespace Frodo.Security.Figure5MeasuredMulti.Parallel.ScoreCarry
open Frodo Games Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QuantumParallel.Shared QROM QuantumDecapInstrument.Sequence QuantumDecapInstrument.Aligned
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5Profile.finitePub Figure5QuantumCPA.bodyFinite Figure5QuantumCPA.inputFinite
attribute [local instance 2100] scoreDeriveEq
attribute [local instance 2000] monitorDBFinite
set_option maxRecDepth 8000
set_option synthInstance.maxSize 3400
set_option maxHeartbeats 500000
set_option linter.unusedSectionVars false
variable {p : Profile} {W : Type} [Fintype W] [LinearOrder (Derive p)] {n u cap : ℕ}
local notation "B" => Basis p W n
local notation "V" => IssuanceState p (Parallel.Work p W n)
local notation "L" => Wire p W n
open Figure5MeasuredCCA (liftGate liftPort)
open Figure5MixtureSecurity Figure5Expansion
open private Figure5MeasuredMulti.scoreInit Figure5MeasuredMulti.scoreInit_bounds
  from SecurityProofs.Quantum.Figure5.MeasuredMultiProgrammed
open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure from SecurityProofs.Quantum.Figure5.QuantumRecovery

/-- A local implementation obligation at public batches only. All other
instrument and whole-controller equalities in this comparison are checked. -/
structure LocalAlignment (C : MonitorSetup p u cap) where
  score : Batch (W:=W) (n:=n) C
  clock : FullClock.BatchWitness (StoppedClock.publicOps (p:=p) (W:=W) (n:=n)) C.analysis
  same : ∀ s xs, score.op s xs = clock.node s xs
  kind : ∀ s xs, (clock.node s xs).kind = .publicQuery

private abbrev Samples (p : Profile) (u cap : ℕ) :=
  (Fin u → KeyCoins p) × Figure5Expansion.Table p × G₁ p × CoreTape p u cap × F p × KeyTape p u cap

private def sampleLaw (p : Profile) (u cap : ℕ) : PMF (Samples p u cap) :=
  (SHAKEMatrix.flat (Fin u → KeyCoins p)).bind fun coins =>
  (Figure5Expansion.tableLaw p).bind fun T => (SHAKEMatrix.flat (G₁ p)).bind fun g =>
  (SHAKEMatrix.flat (CoreTape p u cap)).bind fun core => (SHAKEMatrix.flat (F p)).bind fun f =>
  (SHAKEMatrix.flat (KeyTape p u cap)).bind fun z => PMF.pure (coins,T,g,core,f,z)

open private Figure5MeasuredMulti.zeroSlot from SecurityProofs.Quantum.Figure5.MeasuredMulti

private def sampleCfg (base : Ietf.Primitives) (x : Samples p u cap) : Config p u cap :=
  generate (Figure5Expansion.primitives p base x.2.1) x.1 (fun _ _ => Figure5MeasuredMulti.zeroSlot p) x.2.2.1 x.2.2.2.2.1

private theorem sample_mean (base : Ietf.Primitives)
    (K : Ietf.Primitives → Config p u cap → CoreTape p u cap → F p → KeyTape p u cap → ℝ) :
    mean (sampleLaw p u cap) (fun x => K (Figure5Expansion.primitives p base x.2.1)
      (sampleCfg base x) x.2.2.2.1 x.2.2.2.2.1 x.2.2.2.2.2) =
      setupMean base (fun pr cfg core => mean (SHAKEMatrix.flat (F p)) fun f =>
        mean (SHAKEMatrix.flat (KeyTape p u cap)) fun z => K pr {cfg with f} core f z) := by
  simp only [sampleLaw,setupMean,Figure5QuantumCPA.mean_bind,Figure5QuantumCPA.mean_pure,sampleCfg]
  rfl

/-- Single-run recovery probability averaged before taking
the square root. It does not count an independent run per slot. -/
def expectedRecovery (base : Ietf.Primitives) (A : Parallel.Strategy p W n u) (cap D Q d : ℕ)
    (ok : ∀ pk, Parallel.Fits (A.play pk) D Q d) : ℝ :=
  mean (sampleLaw p u cap) (fun x => referenceSuccess A (programmedSetup (Figure5Expansion.primitives p base x.2.1)
    (sampleCfg base x) x.2.2.2.1 x.2.2.2.2.1 x.2.2.2.2.2) D Q d ok)

def digestCollision (base : Ietf.Primitives) (u cap : ℕ) : ℝ :=
  mean (sampleLaw p u cap) (fun x => Figure5ProspectiveCollision.bad (fun j =>
    (sampleCfg base x).g ((sampleCfg base x).keys j).1))


private theorem referenceSuccess_nonneg (A : Parallel.Strategy p W n u) (C : MonitorSetup p u cap)
    (D Q d : ℕ) (ok : ∀ pk, Parallel.Fits (A.play pk) D Q d) :
    0 ≤ referenceSuccess A C D Q d ok :=
  Finset.sum_nonneg fun _ _ => ENNReal.toReal_nonneg

private theorem digest_eq (base : Ietf.Primitives) (u cap : ℕ) :
    digestCollision (p:=p) base u cap = digestBadMass (p:=p) base u cap := by
  simp only [digestCollision,digestBadMass,sampleLaw,setupMean,Figure5QuantumCPA.mean_bind,
    Figure5QuantumCPA.mean_pure,sampleCfg,generate,Figure5MeasuredCCA.setup,const_mean]
  rfl


/-- With exact concrete batch and framed score identifications, the authentic
parallel programmed gap reduces to one mean of the ordinary clock score. -/
theorem programmed_clock_of_batch (base : Ietf.Primitives) (A : Parallel.Strategy p W n u) (cap D Q d : ℕ)
    (ok : ∀ pk, Parallel.Fits (A.play pk) D Q d) (pos : 0<2*Q+2*d) (align : ∀ C : MonitorSetup p u cap, LocalAlignment (W:=W) (n:=n) C) :
    |programmedGame base (compileStrategy A) cap true - programmedGame base (compileStrategy A) cap false| ≤
      4*Real.sqrt (((D:ℝ)+d)*((2*Q+2*d:ℕ):ℝ)*expectedRecovery base A cap D Q d ok) + digestBadMass (p:=p) base u cap := by
  let μ := sampleLaw p u cap
  let pr := fun (x : Samples p u cap) => Figure5Expansion.primitives p base x.2.1
  let c := fun (x : Samples p u cap) => sampleCfg base x
  let core := fun (x : Samples p u cap) => x.2.2.2.1
  let f := fun (x : Samples p u cap) => x.2.2.2.2.1
  let z := fun (x : Samples p u cap) => x.2.2.2.2.2
  let S := fun b (x : Samples p u cap) => Figure5MeasuredMulti.scoreInit (compileStrategy A) true
    (pr x) (c x) (core x) (fProgram (pr x) (c x) (core x) (f x) (z x) b) (z x)
  let E := fun x => referenceSuccess A (programmedSetup (pr x) (c x) (core x) (f x) (z x)) D Q d ok
  let bad := fun x => Figure5ProspectiveCollision.bad (fun j => (c x).g ((c x).keys j).1)
  let lam : ℝ := ((D:ℝ)+d)*((2*Q+2*d:ℕ):ℝ)
  have eq (b : Bool) : mean μ (S b)=programmedGame base (compileStrategy A) cap b :=
    sample_mean base (fun pr cfg core f z => Figure5MeasuredMulti.scoreInit (compileStrategy A) true
      pr cfg core (fProgram pr cfg core f z b) z)
  rw [←eq true,←eq false,←digest_eq]
  apply (mean_abs_diff μ _ _).trans
  have pt (x : Samples p u cap) : |S true x-S false x| ≤ 4*Real.sqrt (lam*E x)+bad x :=
    let e := align (programmedSetup (pr x) (c x) (core x) (f x) (z x))
    point_programmed_clock_of_batch A (pr x) (c x) (core x) (f x) (z x) D Q d ok pos e.score e.clock e.same e.kind
  apply (mean_mono μ (fun x _ => pt x)).trans
  rw [mean_add,mean_scale]
  have root := mean_sqrt μ (fun x => lam*E x)
    (fun x => mul_nonneg (by dsimp only [lam]; positivity) (referenceSuccess_nonneg A _ D Q d ok))
  rw [mean_scale] at root
  exact add_le_add_left (mul_le_mul_of_nonneg_left root (by norm_num : (0:ℝ) ≤ 4)) (mean μ bad)

/-- The authentic fixed-Gen adaptive multi-user/multi-challenge CCA gap in
terms of the single stopped reference score, before any LWE replacement. -/
theorem source_cca_bound_by_clock_of_batch (base : Ietf.Primitives) (A : Parallel.Strategy p W n u) (cap D Q d : ℕ)
    (ok : ∀ pk, Parallel.Fits (A.play pk) D Q d) (pos : 0<2*Q+2*d) (align : ∀ C : MonitorSetup p u cap, LocalAlignment (W:=W) (n:=n) C) (w : Parallel.Work p W n) :
    |source base A cap true - source base A cap false| ≤
      4*Real.sqrt (((D:ℝ)+d)*((2*Q+2*d:ℕ):ℝ)*expectedRecovery base A cap D Q d ok) +
      duplicateKeyMass p base u + (u.choose 2 : ℝ) / Fintype.card (Field p) +
      2 * QuantumDecapInstrument.MeasuredComparison.jointBranchLoss p u (2*Q+Q+u*cap) d +
      2 * ((u*cap:ℕ):ℝ) * issueCost p (2*Q+d+u*cap) + Figure5ProspectiveCollision.tapeBudget p u cap := by
  have h₁ := source_cca_bound_by_programmed base A cap D Q d ok w
  have h₂ := programmed_clock_of_batch base A cap D Q d ok pos align
  have h₃ := digestBadMass_le p base u cap
  linarith only [h₁,h₂,h₃]


end
end Frodo.Security.Figure5MeasuredMulti.Parallel.ScoreCarry
