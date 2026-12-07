import SecurityProofs.AppendixC.USimulation

/-!
Supplemental OW-PCVA bridge for the verified Frodo runtime. `merged` extends the
actual Figure 6 handler, without changing key generation, challenge admission,
plaintext checking, or the sampled-message win test. The only new state records
issued ciphertexts, so CVO refuses every issued ciphertext **under that user**.
The same ciphertext under another user is not refused merely for that reason.
-/
namespace Frodo.Security.OWPCVABridge

open Games OracleComp OracleSpec SimOracle USimulation
noncomputable section

universe v
variable {ι : Type} {H : OracleSpec ι} {PK SK C M α : Type} {users cap : Nat}

abbrev PCA (H : OracleSpec ι) (users : Nat) (M C : Type) :=
  PublicOracles H ++ₒ pcaSpec users M C
abbrev PCVA (H : OracleSpec ι) (users : Nat) (M C : Type) :=
  PublicOracles H ++ₒ (pcaSpec users M C ++ₒ ((Fin users × C) →ₒ Bool))
abbrev Seen (users : Nat) (C : Type) := List (Fin users × C)

/-- Shared routing for the real and simulated games. No challenge is recorded
until the original handler returns, so a cap overflow still aborts first. -/
def route [DecidableEq C] {m : Type → Type v} [Monad m]
    (base : QueryImpl (PCA H users M C) m) (valid : Fin users → C → m Bool) :
    QueryImpl (PCVA H users M C) (StateT (Seen users C) m) where
  impl
  | query (.inl i) x => fun s => (fun a => (a, s)) <$> base.impl (query (spec := PCA H users M C) (.inl i) x)
  | query (.inr (.inl (.inl ()))) j => fun s => do
      let c ← base.impl (query (spec := PCA H users M C) (.inr (.inl ())) j)
      return (c, (j,c) :: s)
  | query (.inr (.inl (.inr ()))) x => fun s =>
      (fun a => (a,s)) <$> base.impl (query (spec := PCA H users M C) (.inr (.inr ())) x)
  | query (.inr (.inr ())) x => fun s =>
      let (j,c) := x
      if (j,c) ∈ s then pure (false,s) else (fun a => (a,s)) <$> valid j c

variable [Fintype M] [Nonempty M] [DecidableEq M] [DecidableEq C]

private def original (P : Games.PKE H PK SK C M) (keys : Fin users → PK × SK) :
    QueryImpl (PCA H users M C) (Handler H (Hist users cap M)) :=
  idOracle ++ₛₒ pcaHandler (limit := cap) P keys

/-- VCVio CVO off the excluded set: run the actual decryption, then test for
`some`. Do not discard failure, random-oracle effects, or the state. -/
def realValid (P : Games.PKE H PK SK C M) (keys : Fin users → PK × SK)
    (j : Fin users) (c : C) : Handler H (Hist users cap M) Bool :=
  StateT.lift (Option.isSome <$> P.dec (keys j).2 c)

def mergedTrace (P : Games.PKE H PK SK C M) (users cap : Nat)
    (A : (Fin users → PK) → OracleComp (PCVA H users M C) α) :
    PublicComp H (α × Hist users cap M) := do
  let keys ← drawKeys P.keygen users
  ((simulateQ (route (original (cap := cap) P keys) (realValid (cap := cap) P keys))
    (A fun j => (keys j).1)).run' []).run Hist.empty

/-- Same winning event as `Games.owPCA`, not the HHK17 final plaintext check. -/
def merged (P : Games.PKE H PK SK C M) (users cap : Nat)
    (A : (Fin users → PK) → OracleComp (PCVA H users M C) (Fin users × M)) :
    PublicComp H Bool := do
  let ((j, guess), h) ← mergedTrace P users cap A
  return decide (guess ∈ h.entries j)

/-- Compile the extra validity request using only the ordinary PCA interface
and the public key vector. The exclusion check is always performed first. -/
def compile (V : (Fin users → PK) → Fin users → C → OracleComp (PCA H users M C) Bool)
    (A : (Fin users → PK) → OracleComp (PCVA H users M C) α)
    (pub : Fin users → PK) : OracleComp (PCA H users M C) α :=
  (simulateQ (route idOracle (V pub)) (A pub)).run' []

private theorem fusion {S I J : Type} {O : OracleSpec I} {O' : OracleSpec J}
    {m : Type → Type v} [AlternativeMonad m] [LawfulMonad m] [LawfulAlternative m]
    (outer : QueryImpl O' m) (src : QueryImpl O (StateT S (OracleComp O')))
    (dst : QueryImpl O (StateT S m))
    (step : ∀ {a : Type} (q : OracleQuery O a) (s : S),
      simulateQ outer ((src.impl q).run s) = (dst.impl q).run s)
    (p : OracleComp O α) (s : S) :
    simulateQ outer ((simulateQ src p).run s) = (simulateQ dst p).run s := by
  induction p using OracleComp.inductionOn generalizing s with
  | pure => simp only [simulateQ_pure, StateT.run_pure]
  | failure => simp only [simulateQ_failure, StateT.run_failure']
  | query_bind i x k ih =>
    rw [simulateQ_query_bind, simulateQ_query_bind]
    simp only [StateT.run_bind, Function.comp_apply, simulateQ_bind, step]
    congr 1
    funext z
    exact ih z.1 z.2

private theorem bind_support_congr {I X Y : Type} {O : OracleSpec I}
    (p : OracleComp O X) {f g : X → OracleComp O Y}
    (h : ∀ x ∈ p.support, f x = g x) : p >>= f = p >>= g := by
  induction p using OracleComp.inductionOn with
  | pure a =>
    simp only [pure_bind]
    exact h a (by simp)
  | failure => simp only [failure_bind]
  | query_bind i x k ih =>
    simp only [bind_assoc]
    congr 1
    funext y
    apply ih
    intro a ha
    apply h
    rw [support_query_bind, Set.mem_iUnion]
    exact ⟨y, ha⟩

/-- Exact trace refinement against the *actual* `Games.owPCATrace`. The
premise is an effect-preserving implementation of nonexcluded CVO for
possible generated keys, not just equality of postprocessed acceptance bits. -/
theorem mergedTrace_eq (P : Games.PKE H PK SK C M)
    (V : (Fin users → PK) → Fin users → C → OracleComp (PCA H users M C) Bool)
    (A : (Fin users → PK) → OracleComp (PCVA H users M C) α)
    (hV : ∀ (keys : Fin users → PK × SK), keys ∈ (drawKeys P.keygen users).support →
      ∀ j c (h : Hist users cap M),
      play (pcaHandler P keys) (V (fun i => (keys i).1) j c) h = (realValid P keys j c).run h) :
    mergedTrace P users cap A = Games.owPCATrace P users cap (compile V A) := by
  unfold mergedTrace Games.owPCATrace compile Games.play
  apply bind_support_congr
  intro keys hkeys
  let outer := original (cap := cap) P keys
  have step (a : Type) (q : OracleQuery (PCVA H users M C) a) (s : Seen users C) :
      simulateQ outer (((route idOracle (V fun i => (keys i).1)).impl q).run s) =
        (((route outer (realValid P keys)).impl q).run s) := by
    cases q with
    | query i x =>
      rcases i with i | (i | i)
      · change simulateQ outer ((fun y => (y,s)) <$> (liftM (query (spec := PCA H users M C) (.inl i) x) : OracleComp _ _)) = _
        rw [simulateQ_map, simulateQ_query]
        rfl
      · rcases i with i | i <;> cases i
        · change simulateQ outer ((liftM (query (spec := PCA H users M C) (.inr (.inl ())) x) : OracleComp _ _) >>=
              fun c => pure (c, (x,c) :: s)) = _
          rw [simulateQ_query_bind]
          simp only [Function.comp_def, simulateQ_pure]; rfl
        · change simulateQ outer ((fun y => (y,s)) <$> (liftM (query (spec := PCA H users M C) (.inr (.inr ())) x) : OracleComp _ _)) = _
          rw [simulateQ_map, simulateQ_query]
          rfl
      · cases i
        obtain ⟨j,c⟩ := x
        change simulateQ outer (if (j,c) ∈ s then pure (false,s) else
          (fun y => (y,s)) <$> V (fun i => (keys i).1) j c) =
          if (j,c) ∈ s then pure (false,s) else (fun y => (y,s)) <$> realValid P keys j c
        split_ifs
        · exact simulateQ_pure ..
        · rw [simulateQ_map]
          congr 1
          funext h
          exact hV keys hkeys j c h
  change ((simulateQ (route outer (realValid P keys)) _).run' []).run _ =
    (simulateQ outer ((simulateQ (route idOracle (V fun i => (keys i).1)) _).run' [])).run _
  simp only [StateT.run'_eq, simulateQ_map, fusion outer _ _ (fun q s => step _ q s)]

/-- Exact equality of Boolean programs, before closing the public ROM. -/
theorem merged_eq (P : Games.PKE H PK SK C M)
    (V : (Fin users → PK) → Fin users → C → OracleComp (PCA H users M C) Bool)
    (A : (Fin users → PK) → OracleComp (PCVA H users M C) (Fin users × M))
    (hV : ∀ (keys : Fin users → PK × SK), keys ∈ (drawKeys P.keygen users).support →
      ∀ j c (h : Hist users cap M),
      play (pcaHandler P keys) (V (fun i => (keys i).1) j c) h = (realValid P keys j c).run h) :
    merged P users cap A = Games.owPCA P users cap (compile V A) := by
  rw [merged, mergedTrace_eq P V A hV]
  rfl

/-- A public validity predicate suffices when it reproduces the full
query-free validity computation. Total, pure decryption sets it to `true`. -/
theorem merged_eq_public (P : Games.PKE H PK SK C M) (valid : PK → C → Bool)
    (hvalid : ∀ (keys : Fin users → PK × SK) j c,
      Option.isSome <$> P.dec (keys j).2 c = pure (valid (keys j).1 c))
    (A : (Fin users → PK) → OracleComp (PCVA H users M C) (Fin users × M)) :
    merged P users cap A = Games.owPCA P users cap (compile (fun pub j c => pure (valid (pub j) c)) A) := by
  apply merged_eq
  intro keys _ j c h
  simp only [Games.play, simulateQ_pure, StateT.run_pure, realValid, StateT.run_lift, hvalid, pure_bind]

/-- No PKE correctness premise: totality means returning a message on every
ciphertext, not returning the original message on an honest ciphertext. -/
theorem merged_eq_total (P : Games.PKE H PK SK C M) (dec : SK → C → M)
    (total : ∀ sk c, P.dec sk c = pure (some (dec sk c)))
    (A : (Fin users → PK) → OracleComp (PCVA H users M C) (Fin users × M)) :
    merged P users cap A = Games.owPCA P users cap (compile (fun _ _ _ => pure true) A) := by
  apply merged_eq_public P (fun _ _ => true) _ A
  intros
  simp [total]

/-- Keep the exact explicit-coin sampler, without assuming that decryption
returns the original message on encryption. -/
def ofExplicit {R : Type} (P : Games.ExplicitPKE PK SK C M R) (coins : ProbComp R) :
    Games.PKE H PK SK C M where
  keygen := liftM P.keygen
  encrypt pk m := P.encrypt pk m <$> (liftM coins : PublicComp H R)
  decrypt sk c := pure (some (P.decrypt sk c))

/-- In particular the verified typed total Frodo PKE interface can add CVO
without changing its OW-PCA success law. This is not a parser theorem about
malformed wire strings that lie outside `C`. -/
theorem merged_explicit_eq {R : Type} (P : Games.ExplicitPKE PK SK C M R) (coins : ProbComp R)
    (A : (Fin users → PK) → OracleComp (PCVA H users M C) (Fin users × M)) :
    merged (ofExplicit P coins) users cap A = Games.owPCA (ofExplicit P coins) users cap
      (compile (fun _ _ _ => pure true) A) :=
  merged_eq_total _ P.decrypt (fun _ _ => rfl) A

abbrev PCAIndex (ι : Type) := (Nat ⊕ ι) ⊕ (Unit ⊕ Unit)

/-- Checking a public candidate costs one actual PCO request. -/
def onePCO (j : Fin users) (m : M) (c : C) : OracleComp (PCA H users M C) Bool :=
  liftM (query (spec := PCA H users M C) (.inr (.inr ())) (j,m,c))

/-- A public candidate that covers all accepting plaintexts can implement
CVO by *one* PCO call. The stated equality preserves decryption effects. -/
theorem merged_eq_candidate (P : Games.PKE H PK SK C M) (witness : PK → C → M)
    (cover : ∀ (keys : Fin users → PK × SK), keys ∈ (drawKeys P.keygen users).support → ∀ j c,
      Option.isSome <$> P.dec (keys j).2 c =
        (fun d => decide (d = some (witness (keys j).1 c))) <$> P.dec (keys j).2 c)
    (A : (Fin users → PK) → OracleComp (PCVA H users M C) (Fin users × M)) :
    merged P users cap A = Games.owPCA P users cap
      (compile (fun pub j c => onePCO j (witness (pub j) c) c) A) := by
  apply merged_eq
  intro keys hk j c h
  simp only [Games.play, onePCO, simulateQ_query]
  unfold realValid
  rw [cover keys hk j c, StateT.run_lift, map_eq_bind_pure_comp, bind_assoc]
  simp only [Function.comp_apply, pure_bind]
  rfl
abbrev PCVAIndex (ι : Type) := (Nat ⊕ ι) ⊕ ((Unit ⊕ Unit) ⊕ Unit)

def sourceCost (w : PCAIndex ι → Nat) (v : Nat) : PCVAIndex ι → Nat
  | .inl i => w (.inl i)
  | .inr (.inl i) => w (.inr i)
  | .inr (.inr ()) => v

omit [Fintype M] [Nonempty M] [DecidableEq M] in
/-- Arbitrary weights on coins, public oracles, challenge and PCO queries.
If an unexcluded CVO simulation costs at most `v`, the reduction does not
exceed the source's prefix budget charging `v` per CVO. A public Boolean
resolver uses `v = 0`, so every separate old budget is unchanged. -/
theorem compile_budget (w : PCAIndex ι → Nat) (v : Nat)
    (V : (Fin users → PK) → Fin users → C → OracleComp (PCA H users M C) Bool)
    (hV : ∀ pub j c, Within w (V pub j c) v)
    (A : (Fin users → PK) → OracleComp (PCVA H users M C) α) (pub : Fin users → PK)
    {n : Nat} (hA : Within (sourceCost w v) (A pub) n) : Within w (compile V A pub) n := by
  unfold compile
  rw [StateT.run'_eq]
  apply Within.map
  apply Within.simulateState w _ _ hA
  intro i x s
  rcases i with i | (i | i)
  · change Within w ((fun y => (y,s)) <$> OracleComp.lift (query (spec := PCA H users M C) (.inl i) x)) _
    exact Within.map (Within.one _ _) _
  · rcases i with i | i <;> cases i
    · change Within w (OracleComp.lift (query (spec := PCA H users M C) (.inr (.inl ())) x) >>=
        fun y => pure (y,(x,y) :: s)) _
      exact Within.bind (m := 0) (Within.one _ _) (fun _ => trivial)
    · change Within w ((fun y => (y,s)) <$> OracleComp.lift (query (spec := PCA H users M C) (.inr (.inr ())) x)) _
      exact Within.map (Within.one _ _) _
  · cases i
    obtain ⟨j,c⟩ := x
    change Within w (if (j,c) ∈ s then pure (false,s) else (fun y => (y,s)) <$> V pub j c) v
    split_ifs
    · trivial
    · exact Within.map (hV _ _ _) _

omit [Fintype M] [Nonempty M] [DecidableEq M] in
/-- A CVO simulation based on a covering witness charges one PCO weight for
an unexcluded CVO query, and zero target calls for a refused CVO query. -/
theorem compile_candidate_budget (w : PCAIndex ι → Nat) (witness : PK → C → M)
    (A : (Fin users → PK) → OracleComp (PCVA H users M C) α) (pub : Fin users → PK)
    {n : Nat} (hA : Within (sourceCost w (w (.inr (.inr ())))) (A pub) n) :
    Within w (compile (fun ks j c => onePCO j (witness (ks j) c) c) A pub) n :=
  compile_budget w _ _ (fun _ _ _ => Within.one _ _) A pub hA

omit [Fintype M] [Nonempty M] [DecidableEq M] in
/-- Total/pure validity disappears at no target query cost, in particular in
separate PCO, challenge, and public-oracle bounds. -/
theorem compile_public_budget (w : PCAIndex ι → Nat) (valid : PK → C → Bool)
    (A : (Fin users → PK) → OracleComp (PCVA H users M C) α) (pub : Fin users → PK)
    {n : Nat} (hA : Within (sourceCost w 0) (A pub) n) :
    Within w (compile (fun ks j c => pure (valid (ks j) c)) A pub) n :=
  compile_budget w 0 (fun ks j c => pure (valid (ks j) c)) (fun _ _ _ => trivial) A pub hA

omit [Fintype M] [Nonempty M] in
/-- Even for an ST decoder with random-oracle effects, one witness PCO
suffices if *every* base re-encryption preimage, for any coins, has that
message. Both sides execute exactly the same ST decoder, including G. -/
theorem st_candidate {Salt R K : Type} (P : STU.Base PK SK C M R)
    (pk : PK) (sk : SK) (ct : C × Salt) (m : M)
    (unique : ∀ (x : M) (r : R), ct.1 = P.enc pk x r → x = m) :
    (Option.isSome <$> (STU.stDec P (K := K) (sk,pk) ct)) =
      ((fun d => decide (d = some m)) <$> STU.stDec P (K := K) (sk,pk) ct) := by
  cases h : P.dec sk ct.1 with
  | none => simp [STU.stDec, h]
  | some x =>
    simp only [STU.stDec, h, map_eq_bind_pure_comp, bind_assoc, Function.comp_def, pure_bind]
    congr 1
    funext r
    split_ifs with he
    · simp [unique x r he]
    · rfl

private theorem drawKeys_support {X Y : Type} (gen : PublicComp H (X × Y))
    (good : X × Y → Prop) (hg : ∀ k ∈ gen.support, good k) {n : Nat}
    (ks : Fin n → X × Y) (hk : ks ∈ (drawKeys gen n).support) : ∀ j, good (ks j) := by
  induction n with
  | zero => intro j; exact Fin.elim0 j
  | succ n ih =>
    unfold drawKeys at hk
    obtain ⟨k, hgen, hk'⟩ := (mem_support_bind_iff _ _ _).mp hk
    obtain ⟨tail, htail, hks⟩ := (mem_support_bind_iff _ _ _).mp hk'
    simp only [support_pure, Set.mem_singleton_iff] at hks
    subst ks
    intro j
    exact Fin.cases (hg k hgen) (ih tail htail) j

/-- Corollary for the actual multi-user salted transformation under a
public covering-witness restriction, with the one-PCO price above. -/
theorem merged_st_eq_candidate {Salt R K : Type} [Fintype Salt] [Nonempty Salt] [DecidableEq Salt]
    (P : STU.Base PK SK C M R) (witness : PK → C × Salt → M)
    (unique : ∀ pk (ct : C × Salt) m r, ct.1 = P.enc pk m r → m = witness pk ct)
    (A : (Fin users → PK) → OracleComp (PCVA (STU.Oracles M Salt C R K) users M (C × Salt))
      (Fin users × M)) :
    merged (STU.st P) users cap A = Games.owPCA (STU.st P) users cap
      (compile (fun pub j ct => onePCO j (witness (pub j) ct) ct) A) := by
  apply merged_eq_candidate
  intro keys hkeys j ct
  have aligned : ∀ k ∈ (STU.st (K := K) (Salt := Salt) P).keygen.support, k.2.2 = k.1 := by
    intro k hk
    change k ∈ ((STU.coins (M := M) (C := C) (Salt := Salt) (R := R) (K := K) P.keygen) >>=
      fun (pk,sk) => pure (pk,sk,pk)).support at hk
    obtain ⟨⟨pk,sk⟩, _, he⟩ := (mem_support_bind_iff _ _ _).mp hk
    simp only [support_pure, Set.mem_singleton_iff] at he
    rw [he]
  have he := drawKeys_support _ (fun k => k.2.2 = k.1) aligned keys hkeys j
  exact st_candidate (K := K) P (keys j).2.2 (keys j).2.1 ct (witness (keys j).1 ct)
    (fun m r h => (unique (keys j).2.2 ct m r h).trans (congrArg (fun pk => witness pk ct) he))

/-- A total base PKE, with completely known coins, whose ST validity depends
on the secret key. The typed ciphertext `(false, ())` has a public encryption
witness `false`. If the base decoder outputs `true`, re-encryption rejects it. -/
def toy : STU.Base Unit Bool Bool Bool Unit :=
  ⟨(fun s => ((),s)) <$> Games.uniform Bool, (fun _ m _ => m), (fun sk _ => some sk)⟩

theorem st_public_coins_do_not_determine_validity :
    (false : Bool) = toy.enc () false () ∧
    (STU.checked toy (fun _ _ => ()) () false (false,())).isSome = true ∧
    (STU.checked toy (fun _ _ => ()) () true (false,())).isSome = false := by
  decide

/-- No public-only CVO answer can reproduce both decoder outcomes for the
same public key, ciphertext and *entire* fixed public coin table. This is an
obstruction to public-only erasure, not a claim about all reductions. -/
theorem no_public_st_validity :
    ¬ ∃ v : Unit → Bool × Unit → Bool,
      ∀ sk ct, v () ct = (STU.checked toy (fun _ _ => ()) () sk ct).isSome := by
  rintro ⟨v,h⟩
  have ha := (h false (false,())).trans st_public_coins_do_not_determine_validity.2.1
  have hb := (h true (false,())).trans st_public_coins_do_not_determine_validity.2.2
  exact Bool.noConfusion (ha.symm.trans hb)

end
end Frodo.Security.OWPCVABridge

namespace Frodo.Security.OWPCVABridge.Front

open Games OracleComp OracleSpec SimOracle USimulation
noncomputable section

variable {ι : Type} {H : OracleSpec ι} {PK SK C M α : Type}
variable [DecidableEq C] [DecidableEq M] [Fintype M] [Nonempty M]

/-- Only post-challenge queries exist in this type, as in modern VCVio. -/
abbrev Spec (H : OracleSpec ι) (M C : Type) :=
  PublicOracles H ++ₒ (((Fin 1 × M × C) →ₒ Bool) ++ₒ ((Fin 1 × C) →ₒ Bool))

def forward : {a : Type} → OracleQuery (Spec H M C) a → OracleQuery (PCVA H 1 M C) a
  | _, query (.inl i) x => query (spec := PCVA H 1 M C) (.inl i) x
  | _, query (.inr (.inl ())) x => query (spec := PCVA H 1 M C) (.inr (.inl (.inr ()))) x
  | _, query (.inr (.inr ())) x => query (spec := PCVA H 1 M C) (.inr (.inr ())) x

def embed (p : OracleComp (Spec H M C) α) : OracleComp (PCVA H 1 M C) α :=
  simulateQ ⟨fun q => liftM (forward q)⟩ p

/-- Pay exactly one challenge at user 0, before entering the checking phase. -/
def first (A : (Fin 1 → PK) → C → OracleComp (Spec H M C) α) (pk : Fin 1 → PK) :
    OracleComp (PCVA H 1 M C) α := do
  let cs ← liftM (query (spec := PCVA H 1 M C) (.inr (.inl (.inl ()))) (0 : Fin 1))
  embed (A pk cs)

def postCost (w : PCVAIndex ι → Nat) : PCAIndex ι → Nat
  | .inl i => w (.inl i)
  | .inr (.inl ()) => w (.inr (.inl (.inr ())))
  | .inr (.inr ()) => w (.inr (.inr ()))

omit [Fintype M] [Nonempty M] [DecidableEq C] [DecidableEq M] in
private theorem embed_budget (w : PCVAIndex ι → Nat) (p : OracleComp (Spec H M C) α)
    {n : Nat} (hp : Within (postCost w) p n) : Within w (embed p) n := by
  induction p using OracleComp.inductionOn generalizing n with
  | pure => simp only [embed, simulateQ_pure]; trivial
  | failure => simp only [embed, simulateQ_failure]; trivial
  | query_bind i x k ih =>
    have e : embed (liftM (query (spec := Spec H M C) i x) >>= k) =
        (liftM (forward (query (spec := Spec H M C) i x)) >>= fun y => embed (k y)) :=
      simulateQ_query_bind ..
    rw [e]
    rcases i with i | (i | i)
    · exact ⟨hp.1, fun y => ih y (hp.2 y)⟩
    · cases i
      exact ⟨hp.1, fun y => ih y (hp.2 y)⟩
    · cases i
      exact ⟨hp.1, fun y => ih y (hp.2 y)⟩

omit [Fintype M] [Nonempty M] [DecidableEq C] [DecidableEq M] in
/-- The embedding charges exactly the declared cost of its new frontloaded
challenge. The remaining prefix budget transfers one-for-one. -/
theorem first_budget (w : PCVAIndex ι → Nat)
    (A : (Fin 1 → PK) → C → OracleComp (Spec H M C) α) (pub : Fin 1 → PK)
    {n : Nat} (hp : ∀ c, Within (postCost w) (A pub c) n) :
    Within w (first A pub) (w (.inr (.inl (.inl ()))) + n) :=
  Within.bind (Within.one _ _) (fun _ => embed_budget w _ (hp _))

/-- Direct post-challenge handler matching modern `frontHandler` (with the
legacy public spec). Both score the sampled message and refuse CVO at the
same singleton ledger. -/
def post (P : Games.PKE H PK SK C M) (sk : SK) (cs : C) :
    QueryImpl (Spec H M C) (PublicComp H) where
  impl
  | query (.inl i) x => liftM (query (spec := PublicOracles H) i x)
  | query (.inr (.inl ())) x => do
    let (_,m,c) := x
    let d ← P.dec sk c
    return decide (d = some m)
  | query (.inr (.inr ())) x => do
    let (j,c) := x
    if (j,c) ∈ ([(0,cs)] : Seen 1 C) then pure false else do
      let d ← P.dec sk c
      return d.isSome

def experiment (P : Games.PKE H PK SK C M)
    (A : (Fin 1 → PK) → C → OracleComp (Spec H M C) (Fin 1 × M)) : PublicComp H Bool := do
  let (pk,sk) ← P.keygen
  let msg ← liftM (Games.uniform M)
  let cs ← P.enc pk msg
  let a ← simulateQ (post P sk cs) (A (fun _ => pk) cs)
  return decide (a.2 ∈ [msg])

private abbrev handler (P : Games.PKE H PK SK C M) (keys : Fin 1 → PK × SK) :=
  route (original (cap := 1) P keys) (realValid (cap := 1) P keys)

private def start (cs : C) : Seen 1 C := [(0,cs)]

private theorem post_step (P : Games.PKE H PK SK C M) (keys : Fin 1 → PK × SK) (cs : C)
    {a : Type} (q : OracleQuery (Spec H M C) a) (h : Hist 1 1 M) :
    (((handler P keys).impl (forward q)).run (start cs)).run h =
      (fun x => ((x,start cs),h)) <$> (post P (keys 0).2 cs).impl q := by
  cases q with
  | query i x =>
    rcases i with i | (i | i)
    · simp only [handler, forward, route, original, SimOracle.append, idOracle, post]
      rfl
    · cases i
      obtain ⟨j,m,c⟩ := x
      have hj : j = 0 := Subsingleton.elim _ _
      subst j
      change StateT.run ((fun (y : Bool) => (y,start cs)) <$> (fun h => do
        let d ← P.dec (keys 0).2 c; return (decide (d = some m), h))) h =
        (fun y => ((y,start cs),h)) <$> (do let d ← P.dec (keys 0).2 c; return decide (d = some m))
      rw [StateT.run_map]
      change (fun z : Bool × Hist 1 1 M => ((z.1,start cs),z.2)) <$>
        (do let d ← P.dec (keys 0).2 c; return (decide (d = some m), h)) = _
      simp only [map_eq_bind_pure_comp, bind_assoc, Function.comp_def, pure_bind]
    · cases i
      obtain ⟨j,c⟩ := x
      change StateT.run (if (j,c) ∈ start cs then pure (false,start cs) else
        (fun y => (y,start cs)) <$> realValid (cap := 1) P keys j c) h =
        (fun y => ((y,start cs),h)) <$>
          (if (j,c) ∈ start cs then pure false else
            (do let d ← P.dec (keys 0).2 c; return d.isSome))
      have hj : j = 0 := Subsingleton.elim _ _
      subst j
      split_ifs
      · rw [StateT.run_pure, map_pure]
      · rw [StateT.run_map]
        unfold realValid
        rw [StateT.run_lift]
        simp only [map_eq_bind_pure_comp, bind_assoc, Function.comp_def, pure_bind]

private theorem post_run (P : Games.PKE H PK SK C M) (keys : Fin 1 → PK × SK) (cs : C)
    (p : OracleComp (Spec H M C) α) (h : Hist 1 1 M) :
    (((simulateQ (handler P keys) (embed p)).run (start cs)).run h) =
      (fun x => ((x,start cs),h)) <$> simulateQ (post P (keys 0).2 cs) p := by
  induction p using OracleComp.inductionOn with
  | pure a => simp only [embed, simulateQ_pure, StateT.run_pure, map_pure]
  | failure => simp only [embed, simulateQ_failure, StateT.run_failure', map_eq_bind_pure_comp, failure_bind]
  | query_bind i x k ih =>
    have e : embed (liftM (query (spec := Spec H M C) i x) >>= k) =
        (liftM (forward (query (spec := Spec H M C) i x)) >>= fun y => embed (k y)) :=
      simulateQ_query_bind ..
    rw [e, simulateQ_query_bind, simulateQ_query_bind]
    simp only [StateT.run_bind, Function.comp_def, post_step, map_eq_bind_pure_comp,
      bind_assoc, pure_bind]
    congr 1
    funext y
    simpa only [map_eq_bind_pure_comp, Function.comp_def] using ih y

/-- The same frontloaded/addressed normal form checked independently on the
modern runtime is a genuine specialization of the merged Frodo game. Starts
with one fresh key and precisely one sampled challenge, with no assumption on
decryption correctness or validity. -/
theorem merged_eq_experiment (P : Games.PKE H PK SK C M)
    (A : (Fin 1 → PK) → C → OracleComp (Spec H M C) (Fin 1 × M)) :
    merged P 1 1 (first A) = experiment P A := by
  unfold merged mergedTrace experiment
  simp only [drawKeys, bind_assoc, pure_bind]
  congr 1
  funext keys
  obtain ⟨pk,sk⟩ := keys
  dsimp only
  let ks : Fin 1 → PK × SK := Fin.cases (pk,sk) Fin.elim0
  have ks_eq : ks = fun _ => (pk,sk) := funext fun j => by fin_cases j; rfl
  change (((simulateQ (handler P ks) (first A (fun j => (ks j).1))).run' []).run Hist.empty >>= _) = _
  simp only [StateT.run'_eq, first, simulateQ_query_bind, StateT.run_map, StateT.run_bind,
    Function.comp_def]
  have room : ((Hist.empty : Hist 1 1 M).entries 0).length < 1 := Nat.zero_lt_succ 0
  have step : (((handler P ks).impl (query (spec := PCVA H 1 M C) (.inr (.inl (.inl ())))
      (0 : Fin 1))).run []).run (Hist.empty : Hist 1 1 M) = (do
      let msg ← liftM (Games.uniform M)
      let cs ← P.enc pk msg
      return ((cs,start cs), (Hist.empty : Hist 1 1 M).record 0 msg room)) := by
    let sample : PublicComp H (C × M) := do
      let m ← liftM (Games.uniform M)
      let c ← P.enc (ks 0).1 m
      return (c,m)
    change (((challenge (users := 1) (limit := 1) 0 sample) >>= fun c =>
      pure (c,start c)).run Hist.empty) = _
    simp only [StateT.run_bind, StateT.run_pure]
    change (challenge (users := 1) (limit := 1) 0 sample Hist.empty >>= fun p =>
      pure ((p.1,start p.1),p.2)) = _
    simp only [challenge, dite_eq_left room, sample, bind_assoc, pure_bind]
    rfl
  rw [step]
  simp only [map_eq_bind_pure_comp, bind_assoc, Function.comp_apply, pure_bind]
  congr 1
  funext msg
  congr 1
  funext cs
  rw [post_run]
  simp only [map_eq_bind_pure_comp, Function.comp_def, bind_assoc, pure_bind]
  have pk_eq : (fun j => (ks j).1) = fun _ => pk := by rw [ks_eq]
  rw [pk_eq]
  congr 1
  funext z
  obtain ⟨j,m⟩ := z
  have hj : j = 0 := Subsingleton.elim _ _
  subst j
  simp [Hist.empty]

end
end Frodo.Security.OWPCVABridge.Front
