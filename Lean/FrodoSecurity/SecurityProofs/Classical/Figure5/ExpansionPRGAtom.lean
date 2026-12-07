import SecurityProofs.Classical.Figure5.ExpansionPRG
import SecurityProofs.Figure5.ExpansionAtomProfile
import SecurityProofs.Figure5.FixedAtom

/-! A hidden-seed test for the ciphertext point mass at a fixed expansion
primitive. Fixing a public matrix seed and a candidate first block as test
advice avoids identifying a colliding second seed. -/
namespace Frodo.Security.Figure5ExpansionPRG
open Frodo Ietf Games OracleComp Figure5Profile Figure5Expansion AdaptiveNoise
open Figure5ExpansionAtom (Mat firstBytes fresh_block)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] Figure5Profile.bytesSampler Figure5Profile.finitePub Figure5Profile.finiteSK
set_option maxHeartbeats 750000
set_option maxRecDepth 6500

def block (p : Profile) (pr : Primitives) (a : Bytes 16) (e : Row p .enc) : Mat p :=
  firstBytes p (AlgebraicIetf.ofWords (Gen p pr a)) e

def blockTest (p : Profile) (pr : Primitives) (a : Bytes 16) (b : Mat p) (e : Row p .enc) : PMF Bool :=
  PMF.pure (decide (b = block p pr a e))

private theorem first_real (p : Profile) (pr : Primitives) (pk : Pub p) (m : Field p) (r : Seed p) :
    ((pke p pr).encrypt pk m r).B' = block p pr pk.seedA (realRow p pr .enc r) := by
  let o := AlgebraicIetf.ops p pr
  change (o.encNoise r).1 * o.gen pk.seedA + (o.encNoise r).2.1 = _
  rw [encNoise_rows p pr r]
  rfl

open private Figure5ExpansionAtom.equal_mass from SecurityProofs.Figure5.ExpansionAtomTable in
theorem uniform_block (p : Profile) (pr : Primitives) (a : Bytes 16) (b : Mat p) :
    (((uniformRow p .enc).bind (blockTest p pr a b)) true).toReal ≤
        1/(2:ℝ)^Spreadness.gamma (SamplerLaw.level p) := by
  have h := Figure5ExpansionAtom.equal_mass ((uniformRow p .enc).map (block p pr a)) b
  rw [PMF.map_comp] at h
  change (((uniformRow p .enc).bind (blockTest p pr a b)) true) = _ at h
  have lim := ENNReal.toReal_mono (by simp : ((2:ℝ≥0∞)^Spreadness.gamma (SamplerLaw.level p))⁻¹ ≠ ⊤)
    (h.le.trans (fresh_block p _ b))
  simpa [one_div] using lim

open private uniform_eval from SecurityProofs.Classical.Figure5.ExpansionPRG in
theorem real_cipher_le (p : Profile) (pr : Primitives) (pk : Pub p) (m : Field p) (c : Body p) :
    Figure5CipherAtom.atom (pke p pr) pk m c ≤
      (((real p pr .enc).bind (blockTest p pr pk.seedA c.B')) true).toReal := by
  unfold real
  rw [PMF.bind_map,uniform_eval]
  apply DeferredSampling.mean_le; intro r
  change Figure5CipherAtom.eqScore ((pke p pr).encrypt pk m r) c ≤
    ((PMF.pure (decide (c.B' = block p pr pk.seedA (realRow p pr .enc r)))) true).toReal
  by_cases hit : (pke p pr).encrypt pk m r = c
  · have h := (congrArg Algebraic.Body.B' hit).symm.trans (first_real p pr pk m r)
    simp [h,Figure5CipherAtom.eqScore,hit]
  · simp only [Figure5CipherAtom.eqScore,if_neg hit]
    exact ENNReal.toReal_nonneg

/-- A first-block equality test has the public matrix seed and target
matrix in its description, and is given just one expansion buffer. -/
theorem atom_le_gap (p : Profile) (pr : Primitives) (pk : Pub p) (m : Field p) (c : Body p) :
    Figure5CipherAtom.atom (pke p pr) pk m c ≤
      1/(2:ℝ)^Spreadness.gamma (SamplerLaw.level p) + gap p pr .enc (blockTest p pr pk.seedA c.B') := by
  apply (real_cipher_le p pr pk m c).trans
  have h := uniform_block p pr pk.seedA c.B'
  have dif := le_abs_self (signed p pr .enc (blockTest p pr pk.seedA c.B'))
  rw [signed_eq] at dif
  rw [gap, signed_eq]
  linarith

/-- A single maximizing advice pair bounds all keys, plaintexts and
ciphertexts. The index may depend on the fixed primitive and the profile. -/
theorem uniform_atom (p : Profile) (pr : Primitives) :
    ∃ (a : Bytes 16) (b : Mat p), ∀ (pk : Pub p) (m : Field p) (c : Body p),
      Figure5CipherAtom.atom (pke p pr) pk m c ≤
        1/(2:ℝ)^Spreadness.gamma (SamplerLaw.level p) + gap p pr .enc (blockTest p pr a b) := by
  let f := fun v : Bytes 16 × Mat p => gap p pr .enc (blockTest p pr v.1 v.2)
  let witness : Bytes 16 × Mat p := (Vector.replicate _ 0,fun _ _ => 0)
  obtain ⟨v,_,h⟩ := Finset.exists_max_image Finset.univ f ⟨witness,Finset.mem_univ _⟩
  refine ⟨v.1,v.2,?_⟩
  intro pk m c
  apply (atom_le_gap p pr pk m c).trans
  apply add_le_add_right
  exact h (pk.seedA,c.B') (Finset.mem_univ _)

/-- For one fixed public primitive, three hidden-seed, one-buffer
distinguishers suffice for the expansion error and spread terms in the full
Figure 5 theorem. The first-block advice is fixed for all CCA adversaries.
All three transform hash interfaces retain their shared classical ROM law. -/
theorem fixed_to_three_PRG (p : Profile) (pr : Primitives) :
    ∃ (a : Bytes 16) (b : Mat p), ∀ (u c : ℕ) (A : Attacker p u) (qG qF qD : ℕ)
      (_ : ∀ pub, USimulation.Within Figure5DecapGuess.gCost (A pub) qG)
      (_ : ∀ pub, USimulation.Within Figure5DecapGuess.fCost (A pub) qF)
      (_ : ∀ pub, USimulation.Within Figure5CrossReject.decapsCost (A pub) qD)
      (ok : probFailure (runROM (indCCA (saltedFO (pke p pr) (wire p)) u c A)) = 0),
    let N := u*c
    let g := qG+(N-1)+qD
    let f := qF+(N-1)+2*qD
    indAdvantage (runROM (indCCA (saltedFO (pke p pr) (wire p)) u c A)) ok ≤
      (∑ j : Fin u, ∑ s : Fin c, listTestAdv p pr g (pairList p pr c A j s)) +
        (N:ℝ)*spreadCorrection p g f qD (failureBound p pr)
          (1/(2:ℝ)^Spreadness.gamma (SamplerLaw.level p) + gap p pr .enc (blockTest p pr a b)) := by
  obtain ⟨a,b,h⟩ := uniform_atom p pr
  refine ⟨a,b,?_⟩
  intro u c A qG qF qD hg hf hd ok
  let α := 1/(2:ℝ)^Spreadness.gamma (SamplerLaw.level p) + gap p pr .enc (blockTest p pr a b)
  have nn : 0 ≤ α := add_nonneg (by positivity) (abs_nonneg _)
  have src := multi_to_signed_atom p pr u c A qG qF qD hg hf hd ok (fun _ => α) (fun _ => nn) h
  dsimp only at src ⊢
  rw [UCCAAverage.expect_const _ (real_keys p pr)] at src
  apply src.trans
  apply add_le_add
  · apply Finset.sum_le_sum; intro j _
    apply Finset.sum_le_sum; intro t _
    unfold signedList NoiseSigned.signed listTestAdv
    rw [Games.indAdvantage_eq]
    exact mul_le_mul_of_nonneg_left (le_abs_self _) (by norm_num : (0:ℝ) ≤ 2)
  · apply mul_le_mul_of_nonneg_left _ (Nat.cast_nonneg _)
    unfold spreadCorrection
    apply add_le_add_left
    apply add_le_add_left
    apply add_le_add_right
    split
    · rfl
    · exact mul_le_mul_of_nonneg_left (deterministic_correctness p pr).le (Nat.cast_nonneg _)


end
end Frodo.Security.Figure5ExpansionPRG
