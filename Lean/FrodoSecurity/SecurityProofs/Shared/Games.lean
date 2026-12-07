import AlgebraicFrodoKEM
import VCVio.CryptoFoundations.AsymmEncAlg.Defs
import VCVio.CryptoFoundations.SecExp
import Mathlib.Tactic.Linarith
import VCVio.OracleComp.QueryTracking.CachingOracle
import VCVio.OracleComp.SimSemantics.Append

/-! Classical games from Glabush et al., Definitions 9, 10 and 23.
All algorithms and the adversary share the public oracle interface H.
Private random choices use fresh uniform queries. The game exposes only
public keys and query replies to the adversary. -/
namespace Frodo.Security.Games

open OracleSpec OracleComp SimOracle

noncomputable section

/-- A history per user. Repeating the same challenge output consumes another
call even if its membership in the exclusion list is unchanged. -/
structure Hist (users limit : Nat) (α : Type) where
  entries : Fin users → List α
  bounded : ∀ j, (entries j).length ≤ limit

namespace Hist
def empty : Hist users limit α := ⟨fun _ => [], fun _ => Nat.zero_le _⟩
def record (h : Hist users limit α) (j : Fin users) (x : α)
    (room : (h.entries j).length < limit) : Hist users limit α where
  entries i := if i = j then x :: h.entries j else h.entries i
  bounded i := by
    by_cases e : i = j
    · simpa only [if_pos e, List.length_cons] using Nat.succ_le_of_lt room
    · simpa only [if_neg e] using h.bounded i

@[simp] theorem record_self (h : Hist users limit α) (j : Fin users) (x : α) (room) :
    (h.record j x room).entries j = x :: h.entries j := by simp [record]
@[simp] theorem record_other (h : Hist users limit α) (i j : Fin users) (x : α)
    (room) (hij : i ≠ j) : (h.record j x room).entries i = h.entries i := by simp [record, hij]
end Hist

abbrev PublicOracles {ι : Type} (H : OracleSpec ι) := unifSpec ++ₒ H
abbrev PublicComp {ι : Type} (H : OracleSpec ι) := OracleComp (PublicOracles H)

variable {ι : Type} {H : OracleSpec ι} {PK SK C M K : Type}

/-- Run key generation separately for each user. -/
def drawKeys (g : PublicComp H (PK × SK)) : (u : Nat) → PublicComp H (Fin u → PK × SK)
  | 0 => pure Fin.elim0
  | u + 1 => do
      let k ← g
      let ks ← drawKeys g u
      return Fin.cases k ks

/-- Paper-oriented argument order for the imported monadic public-key encryption record. -/
abbrev PKE (H : OracleSpec ι) (PK SK C M : Type) := AsymmEncAlg (PublicComp H) M PK SK C

namespace PKE
abbrev enc (P : PKE H PK SK C M) := P.encrypt
abbrev dec (P : PKE H PK SK C M) := P.decrypt
end PKE

structure KEM (H : OracleSpec ι) (PK SK C K : Type) where
  keygen : PublicComp H (PK × SK)
  encaps : PK → PublicComp H (C × K)
  /-- Frodo's implicit rejection returns an ordinary key on every input. -/
  decaps : SK → C → PublicComp H K

def uniform (α : Type) [Fintype α] [Nonempty α] : ProbComp α := by
  classical
  exact $ (Finset.univ : Finset α)

/-- A private challenger state with access to public oracles, including coins. -/
abbrev Handler (H : OracleSpec ι) (s : Type) := StateT s (PublicComp H)

/-- Over-budget calls abort before drawing coins. The paper quantifies over
adversaries obeying the cap. A run with positive abort probability cannot
supply the totality premise of the IND advantage defined below. -/
def challenge {α R : Type} (j : Fin users) (sample : PublicComp H (R × α)) :
    Handler H (Hist users limit α) R := fun h => do
  if room : (h.entries j).length < limit then
    let (reply, remembered) ← sample
    return (reply, h.record j remembered room)
  else failure

@[reducible] def cpaSpec (users : Nat) (M C : Type) : OracleSpec Unit :=
  (Fin users × M × M) →ₒ C

@[reducible] def ccaSpec (users : Nat) (C K : Type) : OracleSpec (Unit ⊕ Unit) :=
  (Fin users →ₒ (C × K)) ++ₒ ((Fin users × C) →ₒ Option K)

@[reducible] def pcaSpec (users : Nat) (M C : Type) : OracleSpec (Unit ⊕ Unit) :=
  (Fin users →ₒ C) ++ₒ ((Fin users × M × C) →ₒ Bool)

/-- The attacker has its existing public oracles and private access to the
challenge interface G. This forwards the public queries untouched. -/
def play {J : Type} {G : OracleSpec J} {S R : Type}
    (handle : QueryImpl G (Handler H S))
    (attack : OracleComp (PublicOracles H ++ₒ G) R) (s : S) : PublicComp H (R × S) :=
  (simulateQ (idOracle ++ₛₒ handle : QueryImpl _ (Handler H S)) attack).run s

def cpaHandler (P : PKE H PK SK C M) (pub : Fin users → PK) (b : Bool) :
    QueryImpl (cpaSpec users M C) (Handler H (Hist users limit Unit)) where
  impl
    | query () (j, m₀, m₁) =>
        challenge j (do return (← P.enc (pub j) (if b then m₁ else m₀), ()))

/-- Definition 9 and Figure 3. The same challenge bit b governs every user
and challenge. Public-key encryption requires no decryption oracle. -/
def indCPA (P : PKE H PK SK C M) (users limit : Nat)
    (A : (Fin users → PK) → OracleComp (PublicOracles H ++ₒ cpaSpec users M C) Bool) :
    PublicComp H Bool := do
  let b ← liftM (uniform Bool)
  let keys ← drawKeys P.keygen users
  let pub := fun j => (keys j).1
  let (guess, _) ← play (cpaHandler P pub b) (A pub) (Hist.empty : Hist users limit Unit)
  return guess == b

/-- Figure 4's exclusion rule. The outer Option is the oracle's refusal.
Ordinary decapsulation, including implicit rejection, produces some key. -/
def allowedDecaps [DecidableEq C] (P : KEM H PK SK C K) (sec : Fin users → SK)
    (h : Hist users limit C) (j : Fin users) (ct : C) : PublicComp H (Option K) :=
  if ct ∈ h.entries j then pure none else some <$> P.decaps (sec j) ct

theorem refuses_recorded [DecidableEq C] (P : KEM H PK SK C K) (sec : Fin users → SK)
    (h : Hist users limit C) (j : Fin users) (ct : C) (room) :
    allowedDecaps P sec (h.record j ct room) j ct = pure none := by
  simp [allowedDecaps]

theorem decaps_other_user [DecidableEq C] (P : KEM H PK SK C K) (sec : Fin users → SK)
    (h : Hist users limit C) (i j : Fin users) (ct ci : C) (room) (hij : i ≠ j) :
    allowedDecaps P sec (h.record j ct room) i ci = allowedDecaps P sec h i ci := by
  simp [allowedDecaps, hij]

def ccaHandler [DecidableEq C] [Fintype K] [Nonempty K] (P : KEM H PK SK C K)
    (keys : Fin users → PK × SK) (b : Bool) :
    QueryImpl (ccaSpec users C K) (Handler H (Hist users limit C)) where
  impl
    | query i t => match i, t with
      | .inl (), j => challenge j (do
        let (ct, realKey) ← P.encaps (keys j).1
        let fresh ← liftM (uniform K)
        return ((ct, if b then fresh else realKey), ct))
      | .inr (), (j, ct) => fun h => do
        return (← allowedDecaps P (fun i => (keys i).2) h j ct, h)

/-- Figure 4 conditional on the challenge bit. The branch returns whether the guess equals it. -/
def indCCAFixed [DecidableEq C] [Fintype K] [Nonempty K] (P : KEM H PK SK C K) (users limit : Nat) (b : Bool)
    (A : (Fin users → PK) → OracleComp (PublicOracles H ++ₒ ccaSpec users C K) Bool) :
    PublicComp H Bool := do
  let keys ← drawKeys P.keygen users
  let pub := fun j => (keys j).1
  let (guess, _) ← play (ccaHandler P keys b) (A pub) (Hist.empty : Hist users limit C)
  return guess == b

/-- Definition 10 and Figure 4. The adversary can interleave decapsulation
with challenges at every user. The challenger blocks precisely the ciphertexts
previously issued under the queried user. -/
def indCCA [DecidableEq C] [Fintype K] [Nonempty K] (P : KEM H PK SK C K) (users limit : Nat)
    (A : (Fin users → PK) → OracleComp (PublicOracles H ++ₒ ccaSpec users C K) Bool) :
    PublicComp H Bool := do
  let b ← liftM (uniform Bool)
  indCCAFixed P users limit b A

def pcaHandler [Fintype M] [Nonempty M] [DecidableEq M] (P : PKE H PK SK C M)
    (keys : Fin users → PK × SK) :
    QueryImpl (pcaSpec users M C) (Handler H (Hist users limit M)) where
  impl
    | query i t => match i, t with
      | .inl (), j => challenge j (do
        let msg ← liftM (uniform M)
        let ct ← P.enc (keys j).1 msg
        return (ct, msg))
      | .inr (), (j, msg, ct) => fun h => do
        let decrypted ← P.dec (keys j).2 ct
        return (decide (decrypted = some msg), h)

/-- Run an OW-PCA participant against the actual challenge/checking
oracles, returning the challenger history for scoring and reductions. -/
def owPCATrace [Fintype M] [Nonempty M] [DecidableEq M] (P : PKE H PK SK C M) (users limit : Nat)
    (A : (Fin users → PK) → OracleComp (PublicOracles H ++ₒ pcaSpec users M C) α) :
    PublicComp H (α × Hist users limit M) := do
  let keys ← drawKeys P.keygen users
  let pub := fun j => (keys j).1
  play (pcaHandler P keys) (A pub) (Hist.empty : Hist users limit M)

/-- An absent result aborts a partial extraction. -/
abbrev fromOptional {J : Type} {O : OracleSpec J} : Option α → OracleComp O α := Option.getM

/-- Postprocessing the participant's output uses no additional challenger
queries, and retains precisely the same private challenge history. -/
theorem owPCATrace_post [Fintype M] [Nonempty M] [DecidableEq M] (P : PKE H PK SK C M)
    (users limit : Nat) (A : (Fin users → PK) → OracleComp (PublicOracles H ++ₒ pcaSpec users M C) α)
    (k : α → Option β) :
    owPCATrace P users limit (fun pub => A pub >>= fun a => fromOptional (k a)) =
      (do let (a,h) ← owPCATrace P users limit A
          fromOptional ((k a).map fun b => (b,h))) := by
  unfold owPCATrace play
  simp only [bind_assoc, simulateQ_bind, StateT.run_bind, Function.comp_apply]
  congr 1
  funext keys
  congr 1
  funext v
  obtain ⟨a,h⟩ := v
  cases e : k a <;> simp [fromOptional, StateT.run_failure']

/-- Definition 23 and Figure 6. The attack outputs a user and a plaintext.
The plaintext-checking oracle also accepts challenge ciphertexts. -/
def owPCA [Fintype M] [Nonempty M] [DecidableEq M] (P : PKE H PK SK C M) (users limit : Nat)
    (A : (Fin users → PK) → OracleComp (PublicOracles H ++ₒ pcaSpec users M C) (Fin users × M)) :
    PublicComp H Bool := do
  let ((j, guess), h) ← owPCATrace P users limit A
  return decide (guess ∈ h.entries j)

/-- Close the public random-oracle experiment. Uniform coin queries bypass
the cache. Every index/input pair of H is sampled once on first use, in one
cache shared by key generation, the challenger and the adversary. -/
def runROM [DecidableEq ι] [H.DecidableEq] [∀ i, SelectableType (H.range i)]
    (game : PublicComp H R) : ProbComp R :=
  (simulateQ (idOracle ++ₛₒ randomOracle :
    QueryImpl (PublicOracles H) (StateT H.QueryCache ProbComp)) game).run' ∅

/-- Closing the ROM preserves oracle-free partial postprocessing. -/
theorem runROM_post [DecidableEq ι] [H.DecidableEq] [∀ i, SelectableType (H.range i)]
    (g : PublicComp H α) (k : α → Option β) :
    runROM (g >>= fun a => fromOptional (k a)) = (runROM g >>= fun a => fromOptional (k a)) := by
  unfold runROM
  simp only [simulateQ_bind, StateT.run'_eq, StateT.run_bind, map_eq_bind_pure_comp,
    bind_assoc, Function.comp_apply, pure_bind]
  congr 1
  funext v
  obtain ⟨a,h⟩ := v
  cases e : k a <;> simp [fromOptional, StateT.run_failure']

/-- A new public random-oracle address draws a fresh uniform response
and caches it under precisely the queried index/input pair. -/
theorem lazy_fresh [DecidableEq ι] [H.DecidableEq] [∀ i, SelectableType (H.range i)]
    (cache : H.QueryCache) (i : ι) (x : H.domain i) (miss : cache i x = none) :
    (randomOracle.impl (query i x)).run cache =
      (do let y ← $ᵗ (H.range i); return (y, cache.cacheQuery i x y)) := by
  rw [randOracle.apply_eq]
  simp [miss]

/-- Any later read sees the cached response, with no further sampling. -/
theorem lazy_repeat [DecidableEq ι] [H.DecidableEq] [∀ i, SelectableType (H.range i)]
    (cache : H.QueryCache) (i : ι) (x : H.domain i) (y : H.range i) (hit : cache i x = some y) :
    (randomOracle.impl (query i x)).run cache = pure (y, cache) := by
  rw [randOracle.apply_eq]
  simp [hit]

/-! Definition 11, specialized to an underlying PKE such as Frodo whose
decryption always returns a message. The three hash functions accept *all*
bitstrings, including queries outside the encodings used by the challenger. -/

inductive HashIndex | G₁ | G₂ | F deriving DecidableEq

@[reducible] def hashSpec (Digest R K SS : Type) : OracleSpec HashIndex
  | .G₁ => (List Bool, Digest)
  | .G₂ => (List Bool, R × K)
  | .F  => (List Bool, SS)

/-- Key generation can sample arbitrary coins. Encryption exposes its coins
explicitly. These pure encryption and decryption algorithms perform no
queries to the three independent *transform* random oracles. -/
structure ExplicitPKE (PK SK C M R : Type) where
  keygen : ProbComp (PK × SK)
  encrypt : PK → M → R → C
  decrypt : SK → C → M

/-- Serializations of the separated fields in Figure 5. Salts and keys use
the specified bit lengths in concrete instantiations. -/
structure Wire (PK C M Salt Digest K Fallback : Type) where
  pk : PK → List Bool
  ct : C → List Bool
  msg : M → List Bool
  salt : Salt → List Bool
  digest : Digest → List Bool
  key : K → List Bool
  fallback : Fallback → List Bool

def hquery {D R K SS : Type} (i : HashIndex) (x : List Bool) :
    PublicComp (hashSpec D R K SS) ((hashSpec D R K SS).range i) :=
  match i with
  | .G₁ => OracleComp.lift (query (Sum.inr HashIndex.G₁) x)
  | .G₂ => OracleComp.lift (query (Sum.inr HashIndex.G₂) x)
  | .F => OracleComp.lift (query (Sum.inr HashIndex.F) x)

/-- Expand an underlying keypair and an explicit fallback secret. -/
def sfoKeyAt {D R K SS Salt S : Type} (w : Wire PK C M Salt D K S)
    (pk : PK) (sk : SK) (s : S) : PublicComp (hashSpec D R K SS) (PK × (SK × PK × S × D)) := do
  let pkh ← hquery .G₁ (w.pk pk)
  return (pk, sk, pk, s, pkh)

/-- Encapsulation at explicit, independently supplied message and salt. -/
def sfoEncAt {D R K SS Salt S : Type} (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S)
    (pk : PK) (msg : M) (salt : Salt) : PublicComp (hashSpec D R K SS) ((C × Salt) × SS) := do
  let pkh ← hquery .G₁ (w.pk pk)
  let (r, k) ← hquery .G₂ (w.digest pkh ++ w.msg msg ++ w.salt salt)
  let c := P.encrypt pk msg r
  let ss ← hquery .F (w.ct c ++ w.salt salt ++ w.key k)
  return ((c, salt), ss)

/-- Both candidate final hashes are queried, in the order in Figure 5. -/
def sfoDecAt {D R K SS Salt S : Type} [DecidableEq C]
    (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S)
    (sk : SK × PK × S × D) (ct : C × Salt) : PublicComp (hashSpec D R K SS) SS := do
  let (sk, pk, s, pkh) := sk
  let (c, salt) := ct
  let msg := P.decrypt sk c
  let (r, k) ← hquery .G₂ (w.digest pkh ++ w.msg msg ++ w.salt salt)
  let pre := w.ct c ++ w.salt salt
  let onAccept ← hquery .F (pre ++ w.key k)
  let onReject ← hquery .F (pre ++ w.fallback s)
  return if c = P.encrypt pk msg r then onAccept else onReject

/-- SFO with implicit rejection and public-key hashing as in Figure 5. -/
def saltedFO {D R K SS Salt S : Type} [DecidableEq C]
    [Fintype M] [Nonempty M] [Fintype Salt] [Nonempty Salt] [Fintype S] [Nonempty S]
    (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) :
    KEM (hashSpec D R K SS) PK (SK × PK × S × D) (C × Salt) SS where
  keygen := do
    let (pk, sk) ← liftM P.keygen
    let s ← liftM (uniform S)
    sfoKeyAt w pk sk s
  encaps pk := do
    let msg ← liftM (uniform M)
    let salt ← liftM (uniform Salt)
    sfoEncAt P w pk msg salt
  decaps := sfoDecAt P w

/-- A deterministic interpretation of the three public oracle tables. -/
structure Tables (D R K SS : Type) where
  G₁ : List Bool → D
  G₂ : List Bool → R × K
  F : List Bool → SS

def tableHandler {D R K SS : Type} (h : Tables D R K SS) :
    QueryImpl (hashSpec D R K SS) ProbComp where
  impl | query i x => match i, x with
    | .G₁, x => pure (h.G₁ x)
    | .G₂, x => pure (h.G₂ x)
    | .F, x => pure (h.F x)

def fixedTable {D R K SS : Type} (h : Tables D R K SS) (g : PublicComp (hashSpec D R K SS) α) :
    ProbComp α := simulateQ (idOracle ++ₛₒ tableHandler h : QueryImpl _ ProbComp) g

@[simp] theorem fixed_bind {D R K SS : Type} (h : Tables D R K SS)
    (g : PublicComp (hashSpec D R K SS) α) (f : α → PublicComp (hashSpec D R K SS) β) :
    fixedTable h (g >>= f) = (fixedTable h g >>= fun x => fixedTable h (f x)) :=
  simulateQ_bind ..

@[simp] theorem fixed_pure {D R K SS : Type} (h : Tables D R K SS) (x : α) :
    fixedTable h (pure x) = pure x := simulateQ_pure ..

@[simp] theorem fixed_map {D R K SS : Type} (h : Tables D R K SS)
    (g : PublicComp (hashSpec D R K SS) α) (f : α → β) :
    fixedTable h (f <$> g) = f <$> fixedTable h g := simulateQ_map ..

@[simp] theorem fixed_g1 {D R K SS : Type} (h : Tables D R K SS) (x) :
    fixedTable h (hquery .G₁ x) = pure (h.G₁ x) := by
  exact simulateQ_query (idOracle ++ₛₒ tableHandler h : QueryImpl _ ProbComp)
    (query (Sum.inr HashIndex.G₁) x)

@[simp] theorem fixed_g2 {D R K SS : Type} (h : Tables D R K SS) (x) :
    fixedTable h (hquery .G₂ x) = pure (h.G₂ x) := by
  exact simulateQ_query (idOracle ++ₛₒ tableHandler h : QueryImpl _ ProbComp)
    (query (Sum.inr HashIndex.G₂) x)

@[simp] theorem fixed_f {D R K SS : Type} (h : Tables D R K SS) (x) :
    fixedTable h (hquery .F x) = pure (h.F x) := by
  exact simulateQ_query (idOracle ++ₛₒ tableHandler h : QueryImpl _ ProbComp)
    (query (Sum.inr HashIndex.F) x)

namespace Aligned
open Frodo.Algebraic

variable {d n : Nat} {T : Domains}

/-- The serialized fields used at the inputs of G₁, G₂ and F. -/
structure Fields (d n : Nat) (T : Domains) where
  pk : Public d n T → List Bool
  body : Body d n → List Bool
  msg : T.Message → List Bool
  salt : T.Salt → List Bool
  digest : T.Digest → List Bool
  key : T.Key → List Bool

def Fields.toWire (f : Fields d n T) :
    Wire (Public d n T) (Body d n) T.Message T.Salt T.Digest T.Key T.Key :=
  ⟨f.pk, f.body, f.msg, f.salt, f.digest, f.key, f.key⟩

abbrev Hashes (T : Domains) := Tables T.Digest T.NoiseSeed T.Key T.Key

def ops (o : Ops d n T) (f : Fields d n T) (h : Hashes T) : Ops d n T := {o with
  hashPK := fun pk => h.G₁ (f.pk pk)
  derive := fun digest m salt => h.G₂ (f.digest digest ++ f.msg m ++ f.salt salt)
  finish := fun c k => h.F (f.body c.body ++ f.salt c.salt ++ f.key k)}

def pke (o : Ops d n T) (keyCoins : ProbComp (T.NoiseSeed × T.MasterSeed)) :
    ExplicitPKE (Public d n T) (Mat d n 8) (Body d n) T.Message T.NoiseSeed where
  keygen := do
    let (r, z) ← keyCoins
    return pkeKeygen o (o.matrixSeed z) r
  encrypt := encrypt o
  decrypt := decrypt o

def viewSecret (v : Mat d n 8 × Public d n T × T.Key × T.Digest) : Secret d n T :=
  ⟨v.2.2.1, v.2.1, v.1, v.2.2.2⟩

/-- Every fixed assignment of the hash tables and key-generation coins agrees
with the algebraic scheme on both generated keys. -/
theorem keygen_eq (o : Ops d n T) (f : Fields d n T) (h : Hashes T)
    (s : T.Key) (r : T.NoiseSeed) (z : T.MasterSeed) :
    let (pk, S) := pkeKeygen o (o.matrixSeed z) r
    (fun v => (v.1, viewSecret v.2)) <$>
      fixedTable h (sfoKeyAt f.toWire pk S s) =
    pure (keygen (ops o f h) s r z) := rfl

/-- Pointwise coincidence of the Figure 5 and algebraic encapsulations. -/
theorem encaps_eq (o : Ops d n T) (f : Fields d n T) (h : Hashes T)
    (coins) (pk : Public d n T) (m : T.Message) (salt : T.Salt) :
    (fun v => ((⟨v.1.1, v.1.2⟩ : Cipher d n T), v.2)) <$>
      fixedTable h (sfoEncAt (pke o coins) f.toWire pk m salt) =
    pure (encaps (ops o f h) pk m salt) := rfl

/-- The two Figure 5 F queries and the single algebraic F query yield the
same key for every fixed table, including the rejection branch. -/
theorem decaps_eq (o : Ops d n T) (f : Fields d n T) (h : Hashes T) (coins)
    (sk : Mat d n 8 × Public d n T × T.Key × T.Digest) (c : Body d n) (salt : T.Salt) :
    fixedTable h (sfoDecAt (pke o coins) f.toWire sk (c, salt)) =
      pure (decaps (ops o f h) (viewSecret sk) ⟨c, salt⟩) := by
  rcases sk with ⟨S, pk, s, pkh⟩
  simp only [sfoDecAt, pke, Fields.toWire, fixed_bind, fixed_g2, fixed_f, fixed_pure, pure_bind,
    decaps, ops, viewSecret]
  let m := decrypt o S c
  let pair := h.G₂ (f.digest pkh ++ f.msg m ++ f.salt salt)
  let expected := encrypt o pk m pair.1
  let pre := f.body c ++ f.salt salt
  change (pure (if c = expected then h.F (pre ++ f.key pair.2) else h.F (pre ++ f.key s)) : ProbComp _) =
    pure (h.F (pre ++ f.key (if expected = c then pair.2 else s)))
  by_cases hc : c = expected
  · simp [hc]
  · simp [hc, Ne.symm hc]

end Aligned

/-- The paper's normalization for a complete legal distinguishing experiment. -/
def indAdvantage (g : ProbComp Bool) (_complete : probFailure g = 0) : ℝ :=
  g.advantage'

/-- The upstream Boolean bias has exactly the paper's normalization on a total game. -/
theorem indAdvantage_eq (g : ProbComp Bool) (complete : probFailure g = 0) :
    indAdvantage g complete = 2 * |(probOutput g true).toReal - 1 / 2| := by
  have mass := sum_probOutput_eq_one g complete
  simp only [Fintype.sum_bool] at mass
  have total := congrArg ENNReal.toReal mass
  rw [ENNReal.toReal_add probOutput_ne_top probOutput_ne_top, ENNReal.toReal_one] at total
  unfold indAdvantage ProbComp.advantage'
  rw [← abs_of_nonneg (show (0 : ℝ) ≤ 2 by norm_num), ← abs_mul]
  congr 1
  linarith

/-- OW-PCA is a search game. Its advantage is the probability of winning. -/
def searchAdvantage (g : ProbComp Bool) : ℝ := (probOutput g true).toReal

end
end Frodo.Security.Games
