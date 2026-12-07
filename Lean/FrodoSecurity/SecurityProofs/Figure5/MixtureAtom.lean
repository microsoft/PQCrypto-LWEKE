import SecurityProofs.Shared.NoiseSigned
import SecurityProofs.Figure5.MixtureSecurity
import SecurityProofs.Shared.NoiseSignedAverage

/-! Bounding the ciphertext point mass with ordinary IND tests in a
shared-table game. Both tests use the same guess orientation for every table. -/
namespace Frodo.Security.Figure5MixtureAtom
open Frodo Games OracleComp STChallenge Figure5Profile Figure5CipherAtom
open UCCAAverage (expect)
open Figure5MixtureSecurity (mean mean_add mean_scale const_mean mean_sqrt mean_mono)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] Figure5Profile.finitePub Figure5Profile.finiteSK Figure5Profile.bytesSampler
set_option linter.unusedSectionVars false
set_option maxHeartbeats 950000

def keyCap (p : Profile) (pr : Ietf.Primitives) (pk : Pub p) : ℝ :=
  cap (pke p pr) pk (zeroMessage p)

def conditionalCap (p : Profile) (pr : Ietf.Primitives) : ℝ :=
  expect (pke p pr).keygen (fun k => keyCap p pr k.1)

def samePair (p : Profile) (pr : Ietf.Primitives) : ℝ :=
  expect (pke p pr).keygen (fun k => pair (pke p pr) k.1 (zeroMessage p) (zeroMessage p))

theorem same_nonneg (p : Profile) (pr : Ietf.Primitives) : 0 ≤ samePair p pr := by
  unfold samePair expect
  apply Finset.sum_nonneg; intro k _
  apply mul_nonneg ENNReal.toReal_nonneg
  unfold pair DeferredSampling.mean
  apply div_nonneg _ (by positivity)
  apply Finset.sum_nonneg; intro r _
  apply div_nonneg _ (by positivity)
  exact Finset.sum_nonneg fun _ _ => by unfold eqScore; split <;> norm_num

theorem conditional_le (p : Profile) (pr : Ietf.Primitives) : conditionalCap p pr ≤ Real.sqrt (samePair p pr) := by
  apply Real.le_sqrt_of_sq_le
  apply (expect_sq (pke p pr).keygen (real_keys p pr) _).trans
  apply UCandidateAverage.expect_le; intro k
  apply le_of_eq (Real.sq_sqrt _)
  unfold pair DeferredSampling.mean
  apply div_nonneg _ (by positivity)
  apply Finset.sum_nonneg; intro r _
  apply div_nonneg _ (by positivity)
  exact Finset.sum_nonneg fun _ _ => by unfold eqScore; split <;> norm_num

def cmpGame (p : Profile) (pr : Ietf.Primitives) : ProbComp Bool :=
  runROM (indCPA (STBaseIND.plain (STU.ofFrodo (pke p pr))) 1 1
    (tester (pke p pr) (zeroMessage p) (secondMessage p)))

def offsetGame (p : Profile) (pr : Ietf.Primitives) : ProbComp Bool :=
  runROM (indCPA (STBaseIND.plain (STU.ofFrodo (pke p pr))) 1 1
    (Figure5RevealIND.adversary (zeroMessage p) (offsetGuess p pr)))

open private Figure5CipherAtom.scored Figure5CipherAtom.fail_le Figure5CipherAtom.average_loss from SecurityProofs.Figure5.CipherAtomIND in
theorem cmp_oriented (p : Profile) (pr : Ietf.Primitives) :
    samePair p pr ≤ NoiseSigned.signed (cmpGame p pr) + 2*seededFailure p pr := by
  let P := pke p pr
  let m₀ := zeroMessage p
  let m₁ := secondMessage p
  have leg := tester_total P (real_keys p pr) m₀ m₁
  rw [Figure5CipherAtom.closed] at leg
  have h := NoiseSigned.bit_exact (Figure5CipherAtom.branch P m₀ m₁) leg
  simp only [Figure5CipherAtom.scored,if_true,Bool.false_eq_true,if_false] at h
  have cross := UCandidateAverage.expect_le P.keygen _ _ (fun k =>
    (mixed_le P k m₀ m₁ (zero_ne_second p)).trans (add_le_add (Figure5CipherAtom.fail_le P k m₁) (Figure5CipherAtom.fail_le P k m₀)))
  have two (f : Pub p × Algebraic.Mat p.d p.n 8 → ℝ) :
      expect P.keygen (fun k => f k + f k) = 2*expect P.keygen f := by
    simp [expect,mul_add,Finset.sum_add_distrib,two_mul]
  rw [two,Figure5CipherAtom.average_loss P (real_keys p pr)] at cross
  unfold cmpGame
  rw [Figure5CipherAtom.closed]
  exact h.le.trans (add_le_add_right cross _)

open private Figure5RevealIND.branch Figure5RevealIND.repaired Figure5RevealIND.guessing from SecurityProofs.Figure5.RevealIND in
theorem off_oriented (p : Profile) (pr : Ietf.Primitives) :
    samePair p pr ≤ NoiseSigned.signed (offsetGame p pr) + 1/(2:ℝ)^(8*p.secBytes) := by
  let P := pke p pr
  let m₀ := zeroMessage p
  let A := offsetGuess p pr
  let tr := Figure5RevealIND.branch P m₀ A
  have leg := Figure5RevealIND.complete P (real_keys p pr) m₀ A
  rw [Figure5RevealIND.closed] at leg
  have signed := NoiseSigned.bit_exact tr leg
  have bound := (pair_le_recovery p pr m₀).trans (Figure5RevealIND.repaired P m₀ A)
  have h := bound.trans (signed.le.trans (add_le_add_right (Figure5RevealIND.guessing P m₀ A) _))
  rw [keyspace,Nat.cast_pow,Nat.cast_ofNat] at h
  unfold offsetGame
  rw [Figure5RevealIND.closed]
  exact h

variable {T : Type} [Fintype T]

theorem mean_signed_le (μ : PMF T) (g : T → ProbComp Bool) :
    mean μ (fun t => NoiseSigned.signed (g t)) ≤ NoiseSignedAverage.mixedAdv μ g := by
  unfold NoiseSigned.signed NoiseSignedAverage.mixedAdv
  rw [Figure5MixtureSecurity.mean_win,mean_scale]
  simp only [sub_eq_add_neg,mean_add,const_mean]
  exact mul_le_mul_of_nonneg_left (le_abs_self _) (by norm_num)

/-- Normalized advantages of genuine base games with a single expansion
table shared by the underlying encryption algorithm and each tester. -/
def sharedAtom (μ : PMF T) (p : Profile) (pr : T → Ietf.Primitives) (δ : ℝ) : ℝ :=
  min (Real.sqrt (NoiseSignedAverage.mixedAdv μ (fun t => cmpGame p (pr t)) + 2*δ))
    (Real.sqrt (NoiseSignedAverage.mixedAdv μ (fun t => offsetGame p (pr t)) + 1/(2:ℝ)^(8*p.secBytes)))

theorem shared_bound (μ : PMF T) (p : Profile) (pr : T → Ietf.Primitives) (δ : ℝ)
    (hδ : mean μ (fun t => seededFailure p (pr t)) ≤ δ) :
    mean μ (fun t => conditionalCap p (pr t)) ≤ sharedAtom μ p pr δ := by
  have bat := (mean_mono μ (fun t _ => conditional_le p (pr t))).trans
    (mean_sqrt μ _ (fun t => same_nonneg p (pr t)))
  apply le_min (bat.trans (Real.sqrt_le_sqrt ?_)) (bat.trans (Real.sqrt_le_sqrt ?_))
  · have pairle := mean_mono μ (fun t _ => cmp_oriented p (pr t))
    rw [mean_add,mean_scale] at pairle
    exact pairle.trans (add_le_add (mean_signed_le ..) (mul_le_mul_of_nonneg_left hδ (by norm_num)))
  · have pairle := mean_mono μ (fun t _ => off_oriented p (pr t))
    rw [mean_add,const_mean] at pairle
    exact pairle.trans (add_le_add_left (mean_signed_le ..) _)

theorem cmp_total (p : Profile) (pr : Ietf.Primitives) : probFailure (cmpGame p pr) = 0 :=
  tester_total _ (real_keys p pr) _ _

theorem offset_total (p : Profile) (pr : Ietf.Primitives) : probFailure (offsetGame p pr) = 0 :=
  Figure5RevealIND.complete _ (real_keys p pr) _ _

end
end Frodo.Security.Figure5MixtureAtom
