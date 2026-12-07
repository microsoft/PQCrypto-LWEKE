import SecurityProofs.Figure5.FixedAtom
import SecurityProofs.Figure5.MixtureAtom
import SecurityProofs.Figure5.MixtureListGame

/-! End-to-end classical security when the encryption algorithm and the
reduction share one random finite setup. The oriented list tests are
averaged before taking their absolute distinguishing advantages. -/
namespace Frodo.Security.Figure5MixtureBase
open Frodo Games OracleComp USimulation Figure5Profile
open Figure5DecapGuess (gCost fCost)
open Figure5CrossReject (decapsCost)
open Figure5MixtureSecurity (mean game advantage normalized_le mean_add mean_scale mean_sum const_mean)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] finitePub finiteSK bytesSampler
set_option maxHeartbeats 1100000
variable {T : Type} [Fintype T]

private theorem correction_mean (μ : PMF T) (p : Profile) (g f d : ℕ)
    (D R : T → ℝ) (δ a : ℝ) (hδ : mean μ D ≤ δ) (ha : mean μ R ≤ a) :
    mean μ (fun t => spreadCorrection p g f d (D t) (R t)) ≤ spreadCorrection p g f d δ a := by
  have key := mul_le_mul_of_nonneg_left hδ (Nat.cast_nonneg g)
  have atom := mul_le_mul_of_nonneg_left ha (Nat.cast_nonneg d)
  by_cases e : d = 0 <;> simp only [spreadCorrection,e,if_true,if_false,mean_add,mean_scale,const_mean] <;>
    linarith

/-- An exceptional-table penalty is paid once for the entire CCA game. The
failure parameter and ciphertext cap only require expectation bounds. -/
theorem list_sum_bound (μ : PMF T) (p : Profile) (pr : T → Ietf.Primitives) (u c : ℕ)
    (A : T → Attacker p u)
    (B : T → Fin u → Fin c → Figure5RevealListIND.Attack (Pub p) (Body p) (Field p)) (g f d : ℕ) (δ a : ℝ) (E D R : T → ℝ)
    (hδ : mean μ D ≤ δ) (ha : mean μ R ≤ a) (ok : game μ p pr u c A none = 0)
    (point : ∀ t, μ t ≠ 0 → ∀ legal, indAdvantage
      (runROM (indCCA (saltedFO (pke p (pr t)) (wire p)) u c (A t))) legal ≤
      (∑ j : Fin u, ∑ s : Fin c, signedList p (pr t) g (B t j s)) +
        (u*c:ℕ)*spreadCorrection p g f d (D t) (R t) + E t) :
    advantage (game μ p pr u c A) ok ≤
      (∑ j : Fin u, ∑ s : Fin c, Figure5MixtureList.advantage μ p pr g
        (fun t => B t j s)) +
        (u*c:ℕ)*spreadCorrection p g f d δ a + mean μ E := by
  let source := fun t => runROM (indCCA (saltedFO (pke p (pr t)) (wire p)) u c (A t))
  apply (normalized_le μ source ok _ (fun t ht => point t ht _)).trans
  rw [mean_add,mean_add,mean_scale,mean_sum]
  simp_rw [mean_sum]
  apply add_le_add_left
  apply add_le_add _ (mul_le_mul_of_nonneg_left (correction_mean μ p g f d D R δ a hδ ha) (Nat.cast_nonneg _))
  exact Finset.sum_le_sum (fun j _ => Finset.sum_le_sum (fun s _ => Figure5MixtureList.signed_le μ p pr g
    (fun t => B t j s)))

/-- Instantiation on the two Figure 5 hybrids over receivers and slots. -/
theorem sum_bound (μ : PMF T) (p : Profile) (pr : T → Ietf.Primitives) (u c : ℕ)
    (A : T → Attacker p u) (g f d : ℕ) (δ a : ℝ) (E D R : T → ℝ)
    (hδ : mean μ D ≤ δ) (ha : mean μ R ≤ a) (ok : game μ p pr u c A none = 0)
    (point : ∀ t, μ t ≠ 0 → ∀ legal, indAdvantage
      (runROM (indCCA (saltedFO (pke p (pr t)) (wire p)) u c (A t))) legal ≤
      (∑ j : Fin u, ∑ s : Fin c, signedList p (pr t) g (pairList p (pr t) c (A t) j s)) +
        (u*c:ℕ)*spreadCorrection p g f d (D t) (R t) + E t) :
    advantage (game μ p pr u c A) ok ≤
      (∑ j : Fin u, ∑ s : Fin c, Figure5MixtureList.advantage μ p pr g
        (fun t => pairList p (pr t) c (A t) j s)) +
        (u*c:ℕ)*spreadCorrection p g f d δ a + mean μ E :=
  list_sum_bound μ p pr u c A (fun t => pairList p (pr t) c (A t)) g f d δ a E D R hδ ha ok point

/-- Public-key-dependent ciphertext bounds suffice, averaged over both the
shared setup and the actual key generation in that setup. -/
theorem bound (μ : PMF T) (p : Profile) (pr : T → Ietf.Primitives) (u c : ℕ) (A : T → Attacker p u)
    (qG qF qD : ℕ) (hg : ∀ t, μ t ≠ 0 → ∀ pub, Within gCost (A t pub) qG)
    (hf : ∀ t, μ t ≠ 0 → ∀ pub, Within fCost (A t pub) qF)
    (hd : ∀ t, μ t ≠ 0 → ∀ pub, Within decapsCost (A t pub) qD)
    (δ a : ℝ) (caps : T → Pub p → ℝ) (hδ : mean μ (fun t => seededFailure p (pr t)) ≤ δ)
    (ha : mean μ (fun t => UCCAAverage.expect (pke p (pr t)).keygen (fun ks => caps t ks.1)) ≤ a)
    (nn : ∀ t, μ t ≠ 0 → ∀ pk, 0 ≤ caps t pk)
    (risk : ∀ t, μ t ≠ 0 → ∀ pk m ct, Figure5CipherAtom.atom (pke p (pr t)) pk m ct ≤ caps t pk)
    (ok : game μ p pr u c A none = 0) :
    let N := u*c
    let g := qG+(N-1)+qD
    let f := qF+(N-1)+2*qD
    advantage (game μ p pr u c A) ok ≤
      (∑ j : Fin u, ∑ s : Fin c, Figure5MixtureList.advantage μ p pr g
        (fun t => pairList p (pr t) c (A t) j s)) + (N:ℝ)*spreadCorrection p g f qD δ a := by
  have step := sum_bound μ p pr u c A (qG+(u*c-1)+qD) (qF+(u*c-1)+2*qD) qD δ a (fun _ => 0)
    _ _ hδ ha ok (fun t ht legal => by
      simpa only [add_zero] using multi_to_signed_atom p (pr t) u c (A t) qG qF qD
        (hg t ht) (hf t ht) (hd t ht) legal (caps t) (nn t ht) (risk t ht))
  simpa only [const_mean,add_zero] using step

/-- The fallback bound needs no separate spreadness premise. Both
ciphertext tests, like all list tests, share the challenger's setup. -/
theorem indCPA (μ : PMF T) (p : Profile) (pr : T → Ietf.Primitives) (u c : ℕ) (A : T → Attacker p u)
    (qG qF qD : ℕ) (hg : ∀ t, μ t ≠ 0 → ∀ pub, Within gCost (A t pub) qG)
    (hf : ∀ t, μ t ≠ 0 → ∀ pub, Within fCost (A t pub) qF)
    (hd : ∀ t, μ t ≠ 0 → ∀ pub, Within decapsCost (A t pub) qD)
    (δ : ℝ) (hδ : mean μ (fun t => seededFailure p (pr t)) ≤ δ)
    (ok : game μ p pr u c A none = 0) :
    let N := u*c
    let g := qG+(N-1)+qD
    let f := qF+(N-1)+2*qD
    advantage (game μ p pr u c A) ok ≤
      (∑ j : Fin u, ∑ s : Fin c, Figure5MixtureList.advantage μ p pr g
        (fun t => pairList p (pr t) c (A t) j s)) +
        (N:ℝ)*spreadCorrection p g f qD δ (Figure5MixtureAtom.sharedAtom μ p pr δ) :=
  bound μ p pr u c A qG qF qD hg hf hd δ _ (fun t => Figure5MixtureAtom.keyCap p (pr t)) hδ
    (Figure5MixtureAtom.shared_bound μ p pr δ hδ) (fun _ _ _ => Real.sqrt_nonneg _)
    (fun t _ pk m ct => Figure5CipherAtom.profile_atom p (pr t) pk m _ ct) ok

end
end Frodo.Security.Figure5MixtureBase
