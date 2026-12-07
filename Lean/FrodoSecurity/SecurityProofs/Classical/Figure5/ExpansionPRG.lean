import SecurityProofs.Figure5.ExpansionCorrectness
import VCVio.CryptoFoundations.PRG

/-! Correctness of seeded FrodoPKE at a fixed primitive interpretation.
Two public tests distinguish a single tagged expansion of a hidden uniform
seed from a uniform byte buffer. Each test independently samples the other
noise row and checks the decryption error. -/
namespace Frodo.Security.Figure5ExpansionPRG
open Frodo Ietf Games OracleComp Figure5Profile Figure5Expansion AdaptiveNoise FailureLaw
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] Figure5Profile.bytesSampler

def realRow (p : Profile) (pr : Primitives) (d : Domain) (s : Seed p) : Row p d :=
  pr.shake p.xof (address (d,s)) _

def real (p : Profile) (pr : Primitives) (d : Domain) : PMF (Row p d) :=
  (PMF.uniformOfFintype (Seed p)).map (realRow p pr d)

def uniformRow (p : Profile) (d : Domain) : PMF (Row p d) :=
  SeededEncryption.coins _

def fails (p : Profile) (k : Row p .key) (e : Row p .enc) : Bool :=
  decide (noiseBad p (readSlots p .key k) (readSlots p .enc e))

/-- Given only a challenged key-expansion buffer, sample genuine encryption
coins and test the resulting error. -/
def keyTest (p : Profile) (pr : Primitives) (k : Row p .key) : PMF Bool :=
  (real p pr .enc).map (fails p k)

/-- Given only a challenged encryption-expansion buffer, sample independent
uniform bytes for the key-expansion buffer and test the resulting error. -/
def encTest (p : Profile) (e : Row p .enc) : PMF Bool :=
  (uniformRow p .key).map (fun k => fails p k e)

/-- Ordinary distinguishing advantage for one output buffer, with the seed
hidden in the expansion branch. -/
private def prg (p : Profile) (pr : Primitives) (d : Domain) : PRGScheme (Seed p) (Row p d) :=
  ⟨realRow p pr d⟩

def signed (p : Profile) (pr : Primitives) (d : Domain) (test : Row p d → PMF Bool) : ℝ :=
  let realExp := (prg p pr d).prgRealExperiment (PMF.uniformOfFintype (Seed p)) test
  let idealExp := PRGScheme.prgIdealExperiment (uniformRow p d) test
  (realExp true).toReal - (idealExp true).toReal

/-- The imported PRG branches, instantiated with the original seed and byte laws. -/
theorem signed_eq (p : Profile) (pr : Primitives) (d : Domain) (test : Row p d → PMF Bool) :
    signed p pr d test = (((real p pr d).bind test) true).toReal -
      (((uniformRow p d).bind test) true).toReal := by
  unfold signed real
  rw [PMF.bind_map]
  rfl

def gap (p : Profile) (pr : Primitives) (d : Domain) (test : Row p d → PMF Bool) : ℝ :=
  |signed p pr d test|

private theorem uniform_eval {X : Type} [Fintype X] [Nonempty X] (f : X → PMF Bool) :
    (((PMF.uniformOfFintype X).bind f) true).toReal =
      DeferredSampling.mean (fun x => ((f x) true).toReal) := by
  rw [PMF.bind_apply,tsum_fintype,ENNReal.toReal_sum (fun x _ => ENNReal.mul_ne_top
    ((PMF.uniformOfFintype X).apply_ne_top _) ((f x).apply_ne_top _))]
  simp [PMF.uniformOfFintype_apply,ENNReal.toReal_mul,DeferredSampling.mean,div_eq_inv_mul,Finset.mul_sum]

private theorem zeroGame (p : Profile) (pr : Primitives) :
    zeroFailureGame p pr = (do
      let sk ← Games.uniform (Seed p)
      let _ ← Games.uniform (Bytes 16)
      let se ← Games.uniform (Seed p)
      return fails p (realRow p pr .key sk) (realRow p pr .enc se)) := by
  unfold zeroFailureGame
  simp only [Figure5Profile.pke,Games.Aligned.pke,Figure5Profile.coins]
  repeat' first | erw [bind_assoc] | erw [pure_bind]
  apply congrArg ((Games.uniform (Seed p)).bind)
  funext sk
  repeat' first | erw [bind_assoc] | erw [pure_bind]
  apply congrArg ((Games.uniform (Bytes 16)).bind)
  funext z
  repeat' first | erw [bind_assoc] | erw [pure_bind]
  apply congrArg ((Games.uniform (Seed p)).bind)
  funext se
  apply congrArg pure
  exact decide_eq_decide.mpr (Figure5Expansion.failure_iff p pr _ sk se _)

/-- The genuine seeded decryption event is exactly the acceptance event
when the key test receives the expansion of an independent real key seed. -/
theorem real_game (p : Profile) (pr : Primitives) :
    seededFailure p pr = (((real p pr .key).bind (keyTest p pr)) true).toReal := by
  rw [seededFailure_eq_zeroFailureGame,zeroGame]
  simp only [UCCAAverage.uniform_mass,DeferredSampling.mean_const]
  simp only [real,keyTest,PMF.bind_map,PMF.map_comp]
  rw [uniform_eval]
  apply congrArg DeferredSampling.mean
  funext sk
  simp only [Function.comp_apply,keyTest,real,PMF.map_comp]
  change _ = (((PMF.uniformOfFintype (Seed p)).bind fun se =>
    PMF.pure (fails p (realRow p pr .key sk) (realRow p pr .enc se))) true).toReal
  rw [uniform_eval]
  apply congrArg DeferredSampling.mean
  funext se
  cases h : fails p (realRow p pr .key sk) (realRow p pr .enc se) <;> simp [h,probOutput_pure]

private theorem middle (p : Profile) (pr : Primitives) :
    (uniformRow p .key).bind (keyTest p pr) = (real p pr .enc).bind (encTest p) := by
  exact PMF.bind_comm _ _ (fun k e => PMF.pure (fails p k e))

theorem ideal_game (p : Profile) :
    (((uniformRow p .enc).bind (encTest p)) true) = tableFailureMass p := by
  let z : Seed p := Vector.replicate _ 0
  have law := distinct_rows p .key .enc z z (by simp) (fails p)
  have eq := congrArg (fun d : PMF Bool => d true) law
  change (((tableLaw p).map _) true) = (((uniformRow p .key).bind (fun k =>
    (uniformRow p .enc).map (fails p k))) true) at eq
  have swap : (uniformRow p .key).bind (fun k => (uniformRow p .enc).map (fails p k)) =
      (uniformRow p .enc).bind (encTest p) := PMF.bind_comm _ _ (fun k e => PMF.pure (fails p k e))
  rw [swap] at eq
  apply eq.symm.trans
  refine Eq.trans ?_ (bad_mass p z z)
  apply congrArg (fun f => ((tableLaw p).map f) true)
  funext T
  exact decide_eq_decide.mpr Iff.rfl

/-- The exact signed difference of decryption-failure probabilities. Each
term compares the expansion of a fresh, hidden seed to a fresh uniform row. -/
theorem signed_correctness (p : Profile) (pr : Primitives) :
    seededFailure p pr - (tableFailureMass p).toReal =
      signed p pr .key (keyTest p pr) + signed p pr .enc (encTest p) := by
  simp only [signed_eq]
  rw [real_game,middle,ideal_game]
  ring

theorem abs_correctness (p : Profile) (pr : Primitives) :
    |seededFailure p pr - (tableFailureMass p).toReal| ≤
      gap p pr .key (keyTest p pr) + gap p pr .enc (encTest p) := by
  rw [signed_correctness]
  exact abs_add_le ..

set_option maxRecDepth 6000 in
/-- No idealization of the seed-expansion functions occurs on the left.
The two additive terms are advantages of the public single-buffer tests. -/
theorem deterministic_correctness (p : Profile) (pr : Primitives) :
    seededFailure p pr < (2:ℝ)^(-(FailureBounds.failureTenths (SamplerLaw.level p):ℝ)/10) +
      gap p pr .key (keyTest p pr) + gap p pr .enc (encTest p) := by
  linarith only [(le_abs_self _).trans (abs_correctness p pr),tableFailureMass_lt p]

/-- A decryption bound using the two specified tests of the fixed expansion
primitive. The transform hash queries are still interpreted in the ROM. -/
def failureBound (p : Profile) (pr : Primitives) : ℝ :=
  (2:ℝ)^(-(FailureBounds.failureTenths (SamplerLaw.level p):ℝ)/10) +
    gap p pr .key (keyTest p pr) + gap p pr .enc (encTest p)

def correction (p : Profile) (pr : Primitives) (g f d : ℕ) : ℝ :=
  let δ := failureBound p pr
  let a := min (Real.sqrt (collisionTestAdv p pr + 2*δ))
    (Real.sqrt (Figure5CipherAtom.offsetAdv p pr (zeroMessage p) + 1/(2:ℝ)^(8*p.secBytes)))
  ((g:ℝ)+f)/(2:ℝ)^(8*p.secBytes) + (if d=0 then 0 else (g:ℝ)*δ) +
    (d:ℝ)*a + earlierReplayBound p g d

set_option maxRecDepth 6000 in
theorem concrete_correctness_indCCA (p : Profile) (pr : Primitives) (u c : ℕ) (A : Attacker p u)
    (qG qF qD : ℕ)
    (hg : ∀ pub, USimulation.Within Figure5DecapGuess.gCost (A pub) qG)
    (hf : ∀ pub, USimulation.Within Figure5DecapGuess.fCost (A pub) qF)
    (hd : ∀ pub, USimulation.Within Figure5CrossReject.decapsCost (A pub) qD)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p pr) (wire p)) u c A)) = 0) :
    let N := u*c
    let g := qG+(N-1)+qD
    let f := qF+(N-1)+2*qD
    indAdvantage (runROM (indCCA (saltedFO (pke p pr) (wire p)) u c A)) ok ≤
      (∑ j : Fin u, ∑ s : Fin c, listTestAdv p pr g (pairList p pr c A j s)) +
        (N:ℝ)*correction p pr g f qD := by
  apply (multi_to_base_explicit p pr u c A qG qF qD hg hf hd ok).trans
  apply add_le_add_right
  apply mul_le_mul_of_nonneg_left _ (Nat.cast_nonneg _)
  have err : seededFailure p pr ≤ failureBound p pr := (deterministic_correctness p pr).le
  unfold correction pairCorrection atomBound
  apply add_le_add_left
  apply add_le_add
  · apply add_le_add_right
    split
    · rfl
    · exact mul_le_mul_of_nonneg_left err (Nat.cast_nonneg _)
  · apply mul_le_mul_of_nonneg_left _ (Nat.cast_nonneg _)
    apply min_le_min _ le_rfl
    apply Real.sqrt_le_sqrt
    linarith


end
end Frodo.Security.Figure5ExpansionPRG
