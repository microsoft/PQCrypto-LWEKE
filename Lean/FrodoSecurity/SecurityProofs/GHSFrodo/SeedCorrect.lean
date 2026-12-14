import SecurityProofs.GHSFrodo.SeedMarginal
import SecurityProofs.GHSFrodo.SeedBad
import SecurityProofs.Quantum.GHS5.Rate
import SecurityProofs.Quantum.Figure5.QuantumRecovery

/-! # Correctness under shared tagged expansion

For a fixed table and key, the probability that *some* message fails
with the sampled coins bounds the largest message-specific failure rate.
After summing over users, only a single key and a single encryption need
to be considered. Their table addresses are always distinct by tagging.
-/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE DeferredSampling Finset
open private DeferredSampling.resample from SecurityProofs.Shared.DeferredSampling
open private SeedBounds.as_mean from SecurityProofs.GHSFrodo.SeedBounds
open private shuffle from SecurityProofs.GHSFrodo.SeedBad
open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure
  from SecurityProofs.Quantum.Figure5.QuantumRecovery
open scoped Classical
noncomputable section
set_option maxHeartbeats 500000
set_option maxRecDepth 4000
set_option synthInstance.maxSize 4000

section General
variable {PK SK C M R : Type}

def anyFailure (P : STU.Base PK SK C M R) (k : PK × SK) (r : R) : ℝ :=
  if ∀ m, P.dec k.2 (P.enc k.1 m r) = some m then 0 else 1

variable [Fintype M] [Nonempty M] [Fintype R] [Nonempty R]

private theorem one_bad (P : STU.Base PK SK C M R) (k : PK × SK) :
    GHS5.singleWorst P k ≤ mean (anyFailure P k) := by
  obtain ⟨m,_,e⟩ := univ.exists_mem_eq_sup univ_nonempty
    (AdaptivePCO.loss P (PMF.uniformOfFintype R) k)
  rw [GHS5.singleWorst, CorrectnessBudget.worstMessage, e, AdaptivePCO.loss,
    ← GHS.mean_failure (fun r => P.dec k.2 (P.enc k.1 m r) = some m)]
  apply div_le_div_of_nonneg_right _ (by positivity)
  apply sum_le_sum
  intro r _
  unfold anyFailure
  by_cases h : ∀ m, P.dec k.2 (P.enc k.1 m r) = some m
  · simp only [ite_eq_left h, ite_eq_left (h m), le_refl]
  · rw [ite_eq_right h]
    split <;> norm_num

private theorem many_bad [Fintype PK] [Fintype SK] (P : STU.Base PK SK C M R)
    (μ : PMF (PK × SK)) (u : ℕ) :
    Figure5MixtureSecurity.mean (Hybrid.inds u (fun _ => μ)) (GHS5.worst P) ≤
      (u:ℝ) * Figure5MixtureSecurity.mean μ (fun k => mean (anyFailure P k)) := by
  apply GHS5.mean_worst_le
  intro i
  refine le_trans ?_ (Figure5MixtureSecurity.mean_mono μ (fun k _ => one_bad P k))
  have e := congrArg (fun p => Figure5MixtureSecurity.mean p (GHS5.singleWorst P))
    (user_marginal μ i)
  simp only [PMF.map, Figure5QuantumCPA.mean_bind, Function.comp_apply,
    Figure5QuantumCPA.mean_pure] at e
  exact e.le

private theorem uniform {X : Type} [Fintype X] [Nonempty X] (f : X → ℝ) :
    Figure5MixtureSecurity.mean (PMF.uniformOfFintype X) f = mean f :=
  SeedBounds.as_mean f

end General

variable {d n : ℕ} {W I R M : Type} [Fintype W] [Nonempty W]

/-- Failure for at least one message on a common fresh key and common
fresh encryption coins. Neither the user count nor the seed spaces occur. -/
def freshFailure (n : ℕ) (sample : W → Residue d) (encode : M → Mat d 8 8)
    (decode : Mat d 8 8 → M) : ℝ :=
  Figure5MixtureSecurity.mean (keyLaw sample n) fun k =>
    mean (anyFailure (scheme n sample encode decode) k)

/-- The same one-user all-message error bounds the failure budget
under independent fresh key and encryption words. -/
theorem fresh_failure [Fintype M] [Nonempty M]
    (sample : W → Residue d) (encode : M → Mat d 8 8) (decode : Mat d 8 8 → M) (u : ℕ) :
    Figure5MixtureSecurity.mean (setup sample n u) (GHS5.worst (scheme n sample encode decode)) ≤
    (u:ℝ) * freshFailure n sample encode decode :=
  many_bad (scheme n sample encode decode) (keyLaw sample n) u

variable [Fintype I] [Nonempty I] [Fintype R] [Nonempty R]

omit [Nonempty I] [Nonempty R] in
private theorem tagged (k : I) (r : R) (f : KeyCoins W n → Coins W n → ℝ) :
    mean (fun T : Table W I R n => f (T (.inl k)).1 (T (.inr r)).2) =
    mean (fun x => mean (f x)) := by
  have e := DeferredSampling.resample (.inl k : I ⊕ R)
    (fun (T : Table W I R n) a => f a.1 (T (.inr r)).2)
  simp only [Function.update_of_ne (show (.inr r : I ⊕ R) ≠ .inl k by simp)] at e
  rw [e, mean_prod]
  apply congrArg mean
  funext x
  dsimp only
  rw [mean_const]
  have g := DeferredSampling.resample (.inr r : I ⊕ R)
    (fun (_ : Table W I R n) a => f x a.2)
  simp only [mean_const] at g
  rw [g, mean_prod]
  exact mean_const (X := KeyCoins W n) (mean (f x))

private theorem tagged_average (f : KeyCoins W n → Coins W n → ℝ) :
    mean (fun T : Table W I R n => mean (fun k : I =>
      mean (fun r : R => f (T (.inl k)).1 (T (.inr r)).2))) =
    mean (fun x => mean (f x)) := by
  rw [mean_comm]
  conv_rhs => rw [← mean_const (X := I) (mean (fun x => mean (f x)))]
  apply congrArg mean
  funext k
  rw [mean_comm]
  simp only [tagged, mean_const]

private def component (sample : W → Residue d) (T : Table W I R n) :=
  (drawA d n).bind fun a =>
    (PMF.uniformOfFintype I).map fun k => keyPair sample a (T (.inl k)).1

/-- An exact single-user identity, prior to the union bound over users. -/
private theorem one_average (sample : W → Residue d) (encode : M → Mat d 8 8)
    (decode : Mat d 8 8 → M) :
    mean (fun T : Table W I R n => Figure5MixtureSecurity.mean (component sample T)
      (fun k => mean (anyFailure (shortScheme sample encode decode T) k))) =
    freshFailure n sample encode decode := by
  simp only [freshFailure, component, keyLaw, PMF.map, Figure5QuantumCPA.mean_bind,
    Function.comp_apply, Figure5QuantumCPA.mean_pure, uniform]
  rw [shuffle (drawA d n)]
  apply congrArg (Figure5MixtureSecurity.mean _)
  funext a
  exact tagged_average (I := I) (R := R)
    (fun x => anyFailure (scheme n sample encode decode) (keyPair sample a x))

/-- The worst-message and worst-user correctness budget of the shared
seeded scheme is at most the fresh all-message error times the number
of users. This includes every pattern of seed reuse. -/
theorem seeded_failure [Fintype M] [Nonempty M]
    (sample : W → Residue d) (encode : M → Mat d 8 8) (decode : Mat d 8 8 → M) (u : ℕ) :
    mean (fun T : Table W I R n => Figure5MixtureSecurity.mean (shortKeys sample T u)
      (GHS5.worst (shortScheme sample encode decode T))) ≤
    (u:ℝ) * freshFailure n sample encode decode := by
  rw [← one_average (I := I) (R := R) sample encode decode, mean, mean,
    ← mul_div_assoc, mul_sum]
  apply div_le_div_of_nonneg_right _ (by positivity)
  apply sum_le_sum
  intro T _
  exact many_bad (shortScheme sample encode decode T) (component sample T) u

end
end Frodo.Security.GHSFrodo
