import SecurityProofs.Quantum.Figure5.ClockTesterIdeal
import SecurityProofs.Quantum.Figure5.FullClockSeeded

/-! The transferred probability is the uniform-stop score of the named
adaptive tester; the ideal residual is bounded after averaging the original
salt and hidden tapes. No conditioning on an observed terminal result. -/
namespace Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture Figure5Expansion Figure5MixtureSecurity
open Figure5SharedExpansion
open Figure5MultiParallelCPA (MultiSecrets multiMarked)
open Figure5SharedRows.Seeded (truePublic trueBody)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5Profile.finitePub Figure5QuantumCPA.bodyFinite Figure5QuantumCPA.inputFinite
attribute [local instance 2100] bankDerive
attribute [local instance 2000] bankDB
set_option maxRecDepth 8000
set_option synthInstance.maxSize 3400
set_option maxHeartbeats 650000
set_option linter.unusedSectionVars false
variable {p : Profile} {W : Type} [Fintype W] [LinearOrder (Derive p)] {n u cap N : ℕ}

def sharedClockScore (E : ClockCoins p u cap) (slots : Fin N ≃ Slot u cap)
    (A : Parallel.Strategy p W n u) (hidden : MultiSecrets p u cap) (no yes : Field p)
    (D Q d : ℕ) (ok : ∀ pk, Parallel.Fits (A.play pk) D Q d) (pos : 0<2*Q+2*d)
    (base : Ietf.Primitives) : ℝ :=
  letI : Nonempty (Fin (2*Q+2*d)) := ⟨⟨0,pos⟩⟩
  mean (SHAKEMatrix.flat (Fin (2*Q+2*d))) (fun i =>
    let R := referenceFor E slots A (fun _ => multiMarked p E.salts hidden) i.val no yes D Q d ok
    sharedScore R base (fun rk re =>
      let pk := truePublic base E.matrixCoin rk
      (pk,trueBody base (fun j => (slots j).1) (fun j => hidden.1 (slots j)) pk re)))

def sharedClockLoss (p : Profile) (u N Q d : ℕ) : ℝ :=
  ((u.choose 2 : ℝ)+(N.choose 2 : ℝ))*seedMass p + (N:ℝ)*(d:ℝ)*(2*Real.sqrt ((12*((Q+d:ℕ):ℝ)+16)*seedMass p))

def clockLweAdv (E : ClockCoins p u cap) (slots : Fin N ≃ Slot u cap)
    (A : Parallel.Strategy p W n u) (hidden : MultiSecrets p u cap) (no yes : Field p)
    (D Q d : ℕ) (ok : ∀ pk, Parallel.Fits (A.play pk) D Q d) (pos : 0<2*Q+2*d)
    (base : Ietf.Primitives) : ℝ :=
  let score := fun k e => Hybrid.win (mixedClockTest E slots A hidden no yes D Q d ok pos base k e)
  |score true true-score false true| + |score false true-score false false|

/-- For any external tapes, apply one column and one row test with the
randomized stop inside both games. -/
theorem sharedClockScore_gap (E : ClockCoins p u cap) (slots : Fin N ≃ Slot u cap)
    (A : Parallel.Strategy p W n u) (hidden : MultiSecrets p u cap) (no yes : Field p)
    (D Q d : ℕ) (ok : ∀ pk, Parallel.Fits (A.play pk) D Q d) (pos : 0<2*Q+2*d)
    (base : Ietf.Primitives) :
    |sharedClockScore E slots A hidden no yes D Q d ok pos base -
      Hybrid.win (mixedClockTest E slots A hidden no yes D Q d ok pos base false false)| ≤
    sharedClockLoss p u N Q d + clockLweAdv E slots A hidden no yes D Q d ok pos base := by
  exact seeded_clock_gap (E.publication slots) (fun _ => multiMarked p E.salts hidden)
    (fun x => A.play x.1) (fun _ => Games.Hist.empty) (fun x => Figure5MeasuredCCA.fresh (A.initial x.1))
    (fun x => (Figure5MeasuredCCA.fresh_norm _).trans (A.unit x.1)) no yes D Q d (fun x => ok x.1) pos base
    E.matrixCoin (fun j => (slots j).1) (fun j => hidden.1 (slots j))

set_option maxHeartbeats 0 in
/-- No per-stop or per-slot loss multiplies the hardness terms. The only
averaging outside the two tests is over the original salt/message/prekey
law, after conditioning on the other independent tapes. -/
theorem sharedClockScore_mean_le (E : ClockCoins p u cap) (slots : Fin N ≃ Slot u cap)
    (A : Parallel.Strategy p W n u) (no yes : Field p) (neq : no ≠ yes) (η : ℕ)
    (D Q d : ℕ) (ok : ∀ pk, Parallel.Fits (A.play pk) D Q d) (pos : 0<2*Q+2*d)
    (base : Ietf.Primitives) :
    let μ := SHAKEMatrix.flat (Slot u cap → Salt p)
    let ν := SHAKEMatrix.flat (MultiSecrets p u cap)
    mean μ (fun salts => mean ν fun hidden => sharedClockScore {E with salts} slots A hidden no yes D Q d ok pos base) ≤
      (η:ℝ)/Fintype.card (Field p) + (((u*cap).choose (η+1):ℕ):ℝ)/(Fintype.card (Salt p):ℝ)^η +
      sharedClockLoss p u N Q d +
      mean μ (fun salts => mean ν fun hidden => clockLweAdv {E with salts} slots A hidden no yes D Q d ok pos base) := by
  intro μ ν
  let I := fun (salt : Slot u cap → Salt p) (h : MultiSecrets p u cap) =>
    Hybrid.win (mixedClockTest {E with salts := salt} slots A h no yes D Q d ok pos base false false)
  let H := fun (salt : Slot u cap → Salt p) (h : MultiSecrets p u cap) =>
    clockLweAdv {E with salts := salt} slots A h no yes D Q d ok pos base
  have localBound (s : Slot u cap → Salt p) (h : MultiSecrets p u cap) :
      sharedClockScore {E with salts := s} slots A h no yes D Q d ok pos base ≤ I s h + sharedClockLoss p u N Q d + H s h := by
    have q := (le_abs_self _).trans (sharedClockScore_gap {E with salts := s} slots A h no yes D Q d ok pos base)
    change _ - I s h ≤ sharedClockLoss p u N Q d + H s h at q
    linarith
  have meanBound := mean_mono μ (fun s _ => mean_mono ν (fun h _ => localBound s h))
  simp only [mean_add,const_mean] at meanBound
  exact meanBound.trans (add_le_add_left (add_le_add_left
    (mixedClockTest_ideal_mean E slots A no yes neq η D Q d ok pos base) _) _)

end
end Frodo.Security.Figure5MeasuredMulti.Parallel.StoppedClock
