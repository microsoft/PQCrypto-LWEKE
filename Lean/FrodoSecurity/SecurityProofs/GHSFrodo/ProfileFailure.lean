import SecurityProofs.GHSFrodo.SeedCorrect
import SecurityProofs.GHSFrodo.ProfileRound

/-! # Concrete Frodo correctness for the fresh-word and seeded bounds

A fresh key tape and a fresh encryption tape are each equivalent to
the corresponding ideal byte buffer. With both buffers fixed, Frodo
decryption fails for every message or for none. Consequently the
all-message error in the union bound is exactly the fixed-message
round-trip probability already bounded by the convolution certificate.
-/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic
open Frodo.KEM (Profile)
open HonestBytes AdaptiveNoise Figure5MixtureSecurity SampleBudget
open WorstMessage (MatA Buffer draw material recover tableBound)
open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure
  from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private uniform from SecurityProofs.GHSFrodo.SeedCorrect
open scoped Classical ENNReal
noncomputable section
set_option maxHeartbeats 400000
set_option maxRecDepth 5000
set_option synthInstance.maxSize 5000

private instance finiteBytes (n : ℕ) : Fintype (Frodo.Ietf.Bytes n) :=
  Fintype.ofEquiv _ (SeededEncryption.bytesEquiv n)

private instance finiteSymbols (p : Profile) : Fintype (Symbols p) :=
  inferInstanceAs (Fintype (Fin 8 → Fin 8 → ZMod (2^symbolBits p)))

private theorem failure_mean {Y : Type} [Fintype Y] [DecidableEq Y] (μ : PMF Y) (m : Y) :
    (μ.toOuterMeasure {y | y ≠ m}).toReal =
    mean μ (fun y => if y = m then (0:ℝ) else 1) := by
  rw [PMF.toOuterMeasure_apply_fintype, ENNReal.toReal_sum]
  · apply Finset.sum_congr rfl
    intro y _
    by_cases h : y = m <;> simp [Set.indicator, h]
  · intro y _
    by_cases h : y = m <;> simp [Set.indicator, h, PMF.apply_ne_top]

private def byteRate (p : Profile) (A : MatA p) (m : Symbols p) :=
  mean (draw p .key) fun k => mean (draw p .enc) fun e =>
    if recover p (material p A k) m e = m then (0:ℝ) else 1

private theorem direct (p : Profile) (A : MatA p) (m : Symbols p)
    (sk se : Frodo.Ietf.Bytes p.seedSEBytes) :
    byteTree p (queries p sk se (roundTrip p A m)) ∅ =
      (draw p .key).bind fun k => (draw p .enc).map (recover p (material p A k) m) := by
  simp only [queries,byteTree,byteQuery]
  apply congrArg (draw p .key).bind
  funext k
  have fresh : (OracleSpec.QueryCache.cacheQuery (∅ : Cache (profileSeed p) (slots p.n) ℤ)
      Domain.key sk (readSlots p .key k)) .enc se = none := by
    simp [show Domain.enc ≠ Domain.key by intro h; cases h]
    rfl
  rw [fresh]
  rfl

private theorem all_messages (p : Profile) (A A' : MatA p) (m : Symbols p)
    (k : Buffer p .key) (e : Buffer p .enc) :
    anyFailure (scheme p.n (wordSample p) (symbolEncode p) (symbolDecode p))
      (keyPair (wordSample p) A (keyWords p k)) (encWords p e) =
    if recover p (material p A' k) m e = m then (0:ℝ) else 1 := by
  have same (x : Symbols p) :
      recover p (material p A k) x e = x ↔ recover p (material p A' k) m e = m :=
    not_iff_not.mp (WorstMessage.failure_iff p A A' x m k e)
  unfold anyFailure
  have conv (x : Symbols p) := round_recover p A k x e
  dsimp only at conv
  simp only [conv, Option.some.injEq, same]
  have : Nonempty (Symbols p) := ⟨m⟩
  simp only [forall_const]

/-- Equality holds for any reference matrix and message. Averaging over
the actual public matrix therefore has no effect on this probability. -/
private theorem full_eq_byteRate (p : Profile) (A : MatA p) (m : Symbols p) :
    freshFailure p.n (wordSample p) (symbolEncode p) (symbolDecode p) =
    byteRate p A m := by
  rw [freshFailure, keyLaw, Figure5QuantumCPA.mean_bind]
  refine Eq.trans ?_ (const_mean (PKE.drawA (matrixWidth p) p.n) (byteRate p A m))
  apply congrArg (mean _)
  funext a
  rw [← draw_keyWords p]
  simp only [PMF.map, Figure5QuantumCPA.mean_bind, Function.comp_apply,
    Figure5QuantumCPA.mean_pure, byteRate]
  apply congrArg (mean _)
  funext k
  rw [← uniform, ← draw_encWords p]
  simp only [PMF.map, Figure5QuantumCPA.mean_bind, Function.comp_apply,
    Figure5QuantumCPA.mean_pure]
  exact congrArg (mean _) (funext fun e => all_messages p a A m k e)

/-- The exact ideal-buffer decryption error at any chosen message.
The two seeds may be equal because their expansion tags differ. -/
theorem profile_failure_eq (p : Profile) (A : MatA p) (m : Symbols p)
    (sk se : Frodo.Ietf.Bytes p.seedSEBytes) :
    freshFailure p.n (wordSample p) (symbolEncode p) (symbolDecode p) =
    ((byteTree p (queries p sk se (roundTrip p A m)) ∅).toOuterMeasure {y | y ≠ m}).toReal := by
  rw [full_eq_byteRate p A m, direct, failure_mean]
  simp only [PMF.map, Figure5QuantumCPA.mean_bind, Function.comp_apply,
    Figure5QuantumCPA.mean_pure, byteRate]

theorem profile_failure_lt (p : Profile) :
    freshFailure p.n (wordSample p) (symbolEncode p) (symbolDecode p) <
    WorstMessage.tableBound p := by
  let A : MatA p := fun _ _ => 0
  let m : Symbols p := fun _ _ => 0
  let seed : Frodo.Ietf.Bytes p.seedSEBytes := Vector.replicate _ 0
  rw [profile_failure_eq p A m seed seed]
  exact roundTrip_failure p A m seed seed

theorem profile_failure (p : Profile) :
    freshFailure p.n (wordSample p) (symbolEncode p) (symbolDecode p) ≤
    WorstMessage.tableBound p :=
  (profile_failure_lt p).le

end
end Frodo.Security.GHSFrodo
