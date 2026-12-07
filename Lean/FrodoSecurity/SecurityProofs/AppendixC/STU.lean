import SecurityProofs.Shared.Games

/-! The ST and implicit-rejection U transforms in Appendix C, Figures 7–8.
The G oracle here is the unkeyed, salt-dependent G₂ of Figure 7, and F
takes the message and full salted ciphertext as its typed input. -/
namespace Frodo.Security.STU
open OracleComp OracleSpec Frodo.Security.Games
noncomputable section

variable {PK SK C M Salt R K : Type}

/-- Base PKE with explicit encryption coins and possibly failing decryption. -/
abbrev Base (PK SK C M R : Type) := AsymmEncAlg.ExplicitCoins ProbComp M PK SK R C

namespace Base
abbrev enc (P : Base PK SK C M R) := P.encrypt
abbrev dec (P : Base PK SK C M R) := P.decrypt
end Base

def ofFrodo (P : ExplicitPKE PK SK C M R) : Base PK SK C M R :=
  ⟨P.keygen, P.encrypt, fun sk c => some (P.decrypt sk c)⟩

abbrev Oracles (M Salt C R K : Type) : OracleSpec (Unit ⊕ Unit) :=
  ((M × Salt) →ₒ R) ++ₒ ((M × (C × Salt)) →ₒ K)

private def g (m : M) (salt : Salt) : PublicComp (Oracles M Salt C R K) R :=
  OracleComp.lift (query (Sum.inr (Sum.inl ())) (m, salt))

def f (m : M) (ct : C × Salt) : PublicComp (Oracles M Salt C R K) K :=
  OracleComp.lift (query (Sum.inr (Sum.inr ())) (m, ct))

abbrev draw (α : Type) [Fintype α] [Nonempty α] : ProbComp α := Games.uniform α

def coins (p : ProbComp α) : PublicComp (Oracles M Salt C R K) α :=
  simulateQ ⟨fun | query j t => OracleComp.lift (query (Sum.inl j) t)⟩ p

def stEncAt (P : Base PK SK C M R) (pk : PK) (m : M) (salt : Salt) :
    PublicComp (Oracles M Salt C R K) (C × Salt) := do
  let r ← g m salt
  return (P.enc pk m r, salt)

def stDec [DecidableEq C] (P : Base PK SK C M R) (sk : SK × PK) (ct : C × Salt) :
    PublicComp (Oracles M Salt C R K) (Option M) := do
  match P.dec sk.1 ct.1 with
  | none => return none
  | some m =>
    let r ← g m ct.2
    return if ct.1 = P.enc sk.2 m r then some m else none

/-- Figure 7. Encryption samples a fresh salt and is deterministic once
the salt and random oracle are fixed. Secret storage carries the public
key used to check re-encryption. -/
def st [DecidableEq C] [Fintype Salt] [Nonempty Salt] (P : Base PK SK C M R) :
    PKE (Oracles M Salt C R K) PK (SK × PK) (C × Salt) M where
  keygen := do
    let (pk, sk) ← coins P.keygen
    return (pk, sk, pk)
  encrypt pk m := do stEncAt P pk m (← coins (draw Salt))
  decrypt := stDec P

/-- Figure 8. The salted PKE samples its salt. U supplies an independent
uniform challenge message and an independent fallback secret on keygen. -/
def u [Fintype M] [Nonempty M] (P : PKE (Oracles M Salt C R K) PK SK (C × Salt) M) :
    KEM (Oracles M Salt C R K) PK (SK × M) (C × Salt) K where
  keygen := do
    let (pk, sk) ← P.keygen
    let s ← coins (draw M)
    return (pk, sk, s)
  encaps pk := do
    let m ← coins (draw M)
    let ct ← P.enc pk m
    return (ct, ← f m ct)
  decaps sk ct := do
    let m' ← P.dec sk.1 ct
    f (m'.getD sk.2) ct

/-- The deterministic interpretation of Figure 7's decoder after fixing G. -/
def checked [DecidableEq C] (P : Base PK SK C M R) (G : M → Salt → R)
    (pk : PK) (sk : SK) (ct : C × Salt) : Option M :=
  (P.dec sk ct.1).bind fun m =>
    if ct.1 = P.enc pk m (G m ct.2) then some m else none

/-- On an honestly encrypted ciphertext the re-encryption check preserves
exactly the base scheme's event of recovering the original message. -/
theorem st_correct_iff [DecidableEq C] (P : Base PK SK C M R) (G : M → Salt → R)
    (pk : PK) (sk : SK) (m : M) (salt : Salt) :
    let c := P.enc pk m (G m salt)
    checked P G pk sk (c, salt) = some m ↔ P.dec sk c = some m := by
  intro c
  cases h : P.dec sk c with
  | none => simp [checked, h]
  | some x =>
    simp only [checked, h, Option.bind_some, Option.some.injEq]
    by_cases eq : x = m
    · subst x; simp [c]
    · by_cases ok : c = P.enc pk x (G x salt) <;> simp [ok, eq]

/-- Fix the two hash tables and leave all independent coins probabilistic. -/
def handler (G : M → Salt → R) (F : M → (C × Salt) → K) :
    QueryImpl (Oracles M Salt C R K) ProbComp where
  impl | query i x => match i, x with
    | .inl (), (m, salt) => pure (G m salt)
    | .inr (), (m, ct) => pure (F m ct)

def evaluate (G : M → Salt → R) (F : M → (C × Salt) → K)
    (p : PublicComp (Oracles M Salt C R K) α) : ProbComp α :=
  simulateQ (idOracle ++ₛₒ handler G F : QueryImpl _ ProbComp) p

@[simp] theorem eval_bind (G : M → Salt → R) (F : M → (C × Salt) → K)
    (p : PublicComp (Oracles M Salt C R K) α) (k : α → PublicComp (Oracles M Salt C R K) β) :
    evaluate G F (p >>= k) = (evaluate G F p >>= fun x => evaluate G F (k x)) :=
  simulateQ_bind ..

@[simp] theorem eval_pure (G : M → Salt → R) (F : M → (C × Salt) → K) (x : α) :
    evaluate G F (pure x) = pure x := simulateQ_pure ..

@[simp] theorem eval_map (G : M → Salt → R) (F : M → (C × Salt) → K)
    (p : PublicComp (Oracles M Salt C R K) α) (k : α → β) :
    evaluate G F (k <$> p) = k <$> evaluate G F p := simulateQ_map ..

@[simp] theorem eval_coin (G : M → Salt → R) (F : M → (C × Salt) → K)
    (p : ProbComp α) : evaluate G F (coins p) = p := by
  induction p using OracleComp.inductionOn with
  | pure => rfl
  | failure => rfl
  | query_bind j i k ih =>
    change simulateQ _ ((liftM (query (spec := PublicOracles (Oracles M Salt C R K)) (Sum.inl j) i)) >>=
      fun x => coins (k x)) = _
    rw [simulateQ_query_bind]
    change (liftM (query (spec := unifSpec) j i) >>= fun x => evaluate G F (coins (k x))) = _
    simp only [ih]

@[simp] theorem eval_g (G : M → Salt → R) (F : M → (C × Salt) → K)
    (m : M) (salt : Salt) : evaluate G F (g m salt) = pure (G m salt) :=
  simulateQ_query (idOracle ++ₛₒ handler G F : QueryImpl _ ProbComp)
    (query (Sum.inr (Sum.inl ())) (m, salt))

@[simp] theorem eval_f (G : M → Salt → R) (F : M → (C × Salt) → K)
    (m : M) (ct : C × Salt) : evaluate G F (f m ct) = pure (F m ct) :=
  simulateQ_query (idOracle ++ₛₒ handler G F : QueryImpl _ ProbComp)
    (query (Sum.inr (Sum.inr ())) (m, ct))

theorem st_enc_evaluates (P : Base PK SK C M R) (G : M → Salt → R)
    (F : M → (C × Salt) → K) (pk : PK) (m : M) (salt : Salt) :
    evaluate G F (stEncAt P pk m salt) = pure (P.enc pk m (G m salt), salt) := by simp [stEncAt]

theorem st_dec_evaluates [DecidableEq C] (P : Base PK SK C M R) (G : M → Salt → R)
    (F : M → (C × Salt) → K) (pk : PK) (sk : SK) (ct : C × Salt) :
    evaluate G F (stDec P (sk,pk) ct) = pure (checked P G pk sk ct) := by
  cases eq : P.dec sk ct.1 <;> simp [stDec, checked, eq]

/-- The return value of the actual composite decapsulation in both branches.
When the ST re-encryption check fails, it is exactly the user's rejection
oracle F(fallback, ct). -/
theorem u_st_dec_evaluates [DecidableEq C] [Fintype M] [Nonempty M] [Fintype Salt] [Nonempty Salt]
    (P : Base PK SK C M R) (G : M → Salt → R) (F : M → (C × Salt) → K)
    (pk : PK) (sk : SK) (fallback : M) (ct : C × Salt) :
    evaluate G F ((u (st P)).decaps ((sk, pk), fallback) ct) =
    pure (F ((checked P G pk sk ct).getD fallback) ct) := by
  change evaluate G F ((stDec P (sk, pk) ct) >>= fun y => f (y.getD fallback) ct) = _
  simp [st_dec_evaluates]

/-- Pointwise correctness of the U transform for every final hash table,
including tables that collide on distinct messages. -/
theorem u_correct {CT : Type} (F : M → CT → K) (ct : CT) (m fallback : M) (decrypted : Option M)
    (h : decrypted = some m) : F (decrypted.getD fallback) ct = F m ct := by simp [h]

/-- The actual success/failure events are taken on one shared tape of
honest key generation, uniform plaintext, salt, fallback and hash tables.
Any distribution on that tape is allowed. This gives the correctness part
of Appendix C, Lemma 4, when the PKE failure event is bounded by δ₁. -/
theorem u_failure_le_pke {T CT : Type} (honest : ProbComp T)
    (F : T → M → CT → K) (ct : T → CT) (message fallback : T → M) (decrypt : T → Option M) :
    probEvent honest (fun t => F t ((decrypt t).getD (fallback t)) (ct t) ≠ F t (message t) (ct t)) ≤
      probEvent honest (fun t => decrypt t ≠ some (message t)) := by
  apply probEvent_mono
  intro t _ fails ok
  exact fails (u_correct (F t) (ct t) (message t) (fallback t) (decrypt t) ok)

/-- The complete honest KEM trial in Definition 2, returning the keys in
encapsulation/decapsulation order. -/
def roundTrip {ι : Type} {H : OracleSpec ι} {CT : Type} (Q : KEM H PK SK CT K) :
    PublicComp H (K × K) := do
  let (pk, sk) ← Q.keygen
  let (ct, key) ← Q.encaps pk
  return (key, ← Q.decaps sk ct)

/-- Honest tape: keypair, fallback secret, challenge message, fresh salt. -/
def honestTape [Fintype M] [Nonempty M] [Fintype Salt] [Nonempty Salt]
    (P : Base PK SK C M R) : ProbComp ((PK × SK) × M × M × Salt) := do
  let pair ← P.keygen
  let fallback ← draw M
  let msg ← draw M
  let salt ← draw Salt
  return (pair, fallback, msg, salt)

private def trialKeys [DecidableEq C] (P : Base PK SK C M R) (G : M → Salt → R)
    (F : M → (C × Salt) → K) (v : (PK × SK) × M × M × Salt) : K × K :=
  let ((pk, sk), s, m, salt) := v
  let ct := (P.enc pk m (G m salt), salt)
  (F m ct, F ((checked P G pk sk ct).getD s) ct)

private theorem exact_roundTrip [DecidableEq C] [Fintype M] [Nonempty M]
    [Fintype Salt] [Nonempty Salt] (P : Base PK SK C M R) (G : M → Salt → R)
    (F : M → (C × Salt) → K) :
    evaluate G F (roundTrip (u (st P))) = trialKeys P G F <$> honestTape (Salt := Salt) P := by
  simp only [roundTrip, u, st, PKE.enc, PKE.dec, honestTape, eval_bind, eval_coin, eval_map, eval_pure,
    st_enc_evaluates, st_dec_evaluates, eval_f, map_eq_bind_pure_comp, Function.comp_def,
    bind_assoc, pure_bind]
  rfl

/-- For each fixed pair of oracle tables, the failure probability of the
actual VCVio KEM round trip is bounded by the base PKE decryption failure
probability with encryption coins G(message, salt) on the same honest tape. -/
theorem roundTrip_failure_le [DecidableEq C] [Fintype M] [Nonempty M]
    [Fintype Salt] [Nonempty Salt] (P : Base PK SK C M R) (G : M → Salt → R)
    (F : M → (C × Salt) → K) :
    probEvent (evaluate G F (roundTrip (u (st P)))) (fun k => k.1 ≠ k.2) ≤
    probEvent (honestTape (Salt := Salt) P) (fun v =>
      let ((pk, sk), _, m, salt) := v
      P.dec sk (P.enc pk m (G m salt)) ≠ some m) := by
  rw [exact_roundTrip, probEvent_map]
  apply probEvent_mono
  rintro ⟨⟨pk, sk⟩, s, m, salt⟩ _ failed good
  have ok := (st_correct_iff P G pk sk m salt).mpr good
  exact failed (congrArg (fun key => F key (P.enc pk m (G m salt), salt)) (by simp [ok] :
    m = (checked P G pk sk (P.enc pk m (G m salt), salt)).getD s))

end
end Frodo.Security.STU
