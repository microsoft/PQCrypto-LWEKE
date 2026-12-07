import SecurityProofs.AppendixC.UChallengeGame
import SecurityProofs.AppendixC.AdaptivePCO

/-! Conditions under which the final-hash address of an honest Figure 8
encapsulation agrees with that of a receiving key. The per-user blacklist
excludes this case for the same user after the challenge. -/
namespace Frodo.Security.UKeySeparation
open Games OracleComp OracleSpec
noncomputable section
set_option linter.unusedSectionVars false

variable {PK SK C M S R K : Type} [DecidableEq C]

/-- Exact cross-key criterion, after the receiving user's per-key blacklist
has permitted decapsulation. The deterministic ST check already incorporates
both the base decryption and the receiver's public re-encryption. -/
theorem same_address_iff (P : STU.Base PK SK C M R) (G : M → S → R)
    (sender receiver : PK) (sk : SK) (m fallback : M) (s : S) :
    let c := P.enc sender m (G m s)
    let checked := STU.checked P G receiver sk (c,s)
    (checked.getD fallback, (c,s)) = (m, (c,s)) ↔
      (c = P.enc receiver m (G m s) ∧ P.dec sk c = some m) ∨
        (checked = none ∧ fallback = m) := by
  classical
  dsimp only
  rw [Prod.mk.injEq]
  simp only [and_true]
  rw [← AdaptivePCO.checked_iff]
  cases h : STU.checked P G receiver sk (P.enc sender m (G m s),s) with
  | none => simp
  | some z => simp

/-- Disjoint public encryptions for the same message and coins eliminate the
successful-check route. Only a matching fallback secret can cause equality. -/
theorem matching_requires_fallback (P : STU.Base PK SK C M R) (G : M → S → R)
    (sender receiver : PK) (sk : SK) (m fallback : M) (s : S)
    (apart : P.enc sender m (G m s) ≠ P.enc receiver m (G m s)) :
    let ct := (P.enc sender m (G m s),s)
    ((STU.checked P G receiver sk ct).getD fallback,ct) = (m,ct) ↔
      STU.checked P G receiver sk ct = none ∧ fallback = m := by
  simp only [same_address_iff, apart, false_and, false_or]

/-- If the receiving key decrypts the sender's ciphertext and the two public
encryptions agree on these coins, Figure 8 reads exactly the encapsulator's
final-hash entry for every final hash table. -/
theorem decaps_reads_challenge [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
    (P : STU.Base PK SK C M R) (G : M → S → R) (F : M → C × S → K)
    (sender receiver : PK) (sk : SK) (m fallback : M) (s : S)
    (same : P.enc sender m (G m s) = P.enc receiver m (G m s))
    (correct : P.dec sk (P.enc sender m (G m s)) = some m) :
    let ct := (P.enc sender m (G m s),s)
    STU.evaluate G F ((STU.u (STU.st P)).decaps ((sk,receiver),fallback) ct) =
      pure (F m ct) := by
  classical
  intro ct
  rw [STU.u_st_dec_evaluates]
  have h : STU.checked P G receiver sk ct = some m :=
    (AdaptivePCO.checked_iff P G receiver sk m ct.2 ct.1).mpr ⟨same,correct⟩
  rw [h]; rfl

/-- A toy, perfectly correct PKE has distinct public labels whose encryptions
coincide. Its plaintext is public. It tests the semantics of cross-key
blacklisting and makes no security assumption. -/
def examplePKE (M : Type) : STU.Base Bool Unit M M Unit where
  keygen := do return (← Games.uniform Bool,())
  encrypt _ m _ := m
  decrypt _ c := some c

/-- At different public keys the literal Figure 4 interface permits reading
the challenge hash by decapsulation under a different user. -/
theorem cross_user_witness [DecidableEq M] [DecidableEq S]
    [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
    (F : M → (M × S) → K) (m fallback : M) (s : S) :
    let P := examplePKE M
    let Q := STU.u (STU.st (Salt:=S) (K:=K) P)
    let ct := (m,s)
    let h := (Hist.empty : Hist 2 1 (M × S)).record 0 ct (by simp [Hist.empty])
    let keys : Fin 2 → (Unit × Bool) × M := fun i => (((),decide (i = 1)),fallback)
    STU.evaluate (fun _ _ => ()) F (allowedDecaps Q keys h 0 ct) = pure none ∧
      STU.evaluate (fun _ _ => ()) F (allowedDecaps Q keys h 1 ct) = pure (some (F m ct)) := by
  dsimp only
  constructor
  · simp [allowedDecaps, Hist.record, Hist.empty, STU.eval_pure]
  · simp [allowedDecaps, Hist.record, Hist.empty, STU.eval_map, STU.u_st_dec_evaluates, STU.checked,
      examplePKE, STU.Base.enc, STU.Base.dec]

end
end Frodo.Security.UKeySeparation
