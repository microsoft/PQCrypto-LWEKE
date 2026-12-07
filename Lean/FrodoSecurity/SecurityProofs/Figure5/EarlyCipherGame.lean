import SecurityProofs.Figure5.EarlyCipher
import SecurityProofs.Figure5.EarlyCipherTrace
import SecurityProofs.Figure5.MaskProfile

/-! Ciphertext replay from a genuine prechallenge decapsulation prefix,
through the same three-oracle table and the honest challenge encryption. -/
namespace Frodo.Security.Figure5EarlyCipher
open Games OracleComp OracleSpec USimulation JointROM Figure5Mask Figure5MaskReplay
open Figure5DecapGuess (gCost)
open Figure5CrossReject (decapsCost)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1100000
variable {PK SK C M S D R K Z SS X : Type} [DecidableEq C] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype R] [Nonempty R]
  [Fintype K] [Nonempty K] [Fintype D] [Nonempty D] [Fintype SS] [Nonempty SS]
  [Fintype Z] [Nonempty Z] [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

theorem replay_bound (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (sep : Figure5G2Collision.Separated w) (inj : ∀ pk r, Function.Injective (fun m => P.encrypt pk m r))
    (pre : Pre PK D R K SS C S X) (qG qD : ℕ)
    (hg : ∀ pk, Within (projected gCost) (pre pk) qG)
    (hd : ∀ pk, Within (projected decapsCost) (pre pk) qD) :
    win (replayGame P w pre) ≤ ((qG:ℝ)+2*qD)/((Fintype.card M:ℝ)*Fintype.card S) := by
  unfold replayGame
  apply STChance.bounded_continuation _ _ _ (by positivity)
  rintro ⟨pk,sk⟩
  apply STChance.bounded_continuation _ _ _ (by positivity)
  intro fb
  let next := fun v : Option X × List (C×S) =>
    (saltedFO (SS:=SS) P w).encaps pk >>= fun e => pure (decide (e.1 ∈ v.2))
  change win (close ∅ (trace P w pk sk fb (pre pk) [] >>= next)) ≤ _
  apply trace_bound P w pk sk fb _ [] next ∅ ∅ (by simp [Covered]; intro; rfl) qG qD (hg pk) (hd pk) _ (by positivity)
  intro v c rows cover sz len
  apply (encaps_bound P w pk sep (inj pk) c rows v.2 cover).trans
  apply div_le_div_of_nonneg_right _ (by positivity)
  simp only [Finset.card_empty,List.length_nil,Nat.zero_add] at sz len
  exact_mod_cast (show rows.card + v.2.length ≤ qG + 2*qD by omega)

open Frodo.KEM (Profile)
open Figure5Profile (Field Salt pke wire MaskPrefix)
attribute [local instance] Figure5Profile.bytesSampler

/-- Every IETF profile, including eFrodo with its singleton salt space.
The first qD counts earlier internal G₂ reads; the second counts the
earlier decapsulation ciphertexts themselves. -/
theorem profile_bound (p : Profile) (pr : Frodo.Ietf.Primitives) (pre : MaskPrefix p X) (qG qD : ℕ)
    (hg : ∀ pk, Within (projected gCost) (pre pk) qG)
    (hd : ∀ pk, Within (projected decapsCost) (pre pk) qD) :
    win (replayGame (pke p pr) (wire p) pre) ≤
      ((qG:ℝ)+2*qD)/(2:ℝ)^(8*(p.secBytes+p.saltBytes)) := by
  have b := replay_bound (pke p pr) (wire p) (Figure5G2Collision.profile_separated p)
    (Figure5MessageCodec.encrypt_injective p pr) pre qG qD hg hd
  have cs : Fintype.card (Salt p) = 2^(8*p.saltBytes) := by
    rw [← Fintype.card_congr (SeededEncryption.bytesEquiv p.saltBytes),Fintype.card_fun,Fintype.card_fin]
    simp only [Fintype.card_fin,pow_mul]; rfl
  simpa only [Figure5Profile.keyspace,cs,Nat.cast_pow,Nat.cast_ofNat,Nat.mul_add,pow_add] using b

end
end Frodo.Security.Figure5EarlyCipher
