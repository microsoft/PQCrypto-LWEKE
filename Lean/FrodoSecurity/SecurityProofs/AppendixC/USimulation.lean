import SecurityProofs.AppendixC.STU
import SecurityProofs.Shared.DeferredSampling

/-! The classical U decapsulation simulation. After independent rejection
keys have been introduced, a successful plaintext check identifies the one
final-hash address for a ciphertext which must agree with decapsulation.
This file proves the bidirectional patch of those random-oracle entries.
The row type can be a single ciphertext or an addressed (user,ciphertext). -/
namespace Frodo.Security.USimulation
open OracleComp OracleSpec Frodo.Security.Games Frodo.Security.DeferredSampling
noncomputable section

variable {I J M C K α : Type}

/-- A public hash input with a message candidate, or the private consistent
reply cell used for this row. -/
inductive Slot (J M : Type) where
  | hash (row : J) (message : M)
  | reply (row : J)
  deriving DecidableEq

/-- A failed decryption uses the independent rejection oracle already
present in this intermediate game. A successful decryption reads F. -/
def original (dec : J → Option M) : Slot J M → Slot J M
  | .hash j m => .hash j m
  | .reply j => (dec j).elim (.reply j) (.hash j)

/-- The simulator can choose the hash slot from a single plaintext check.
Every decapsulation is answered from the reply cell, even if it precedes
the first hash query containing the valid plaintext. -/
def checkedSlot (j : J) (m : M) (ok : Bool) : Slot J M :=
  if ok then .reply j else .hash j m

def patched [DecidableEq M] (dec : J → Option M) : Slot J M → Slot J M
  | .hash j m => checkedSlot j m (decide (dec j = some m))
  | .reply j => .reply j

private def exchange [DecidableEq M] (dec : J → Option M) : Slot J M → Slot J M
  | .hash j m => checkedSlot j m (decide (dec j = some m))
  | .reply j => (dec j).elim (.reply j) (.hash j)

private theorem exchange_twice [DecidableEq M] (dec : J → Option M) (i : Slot J M) :
    exchange dec (exchange dec i) = i := by
  cases i with
  | hash j m =>
    by_cases h : dec j = some m
    · simp [exchange, checkedSlot, h]
    · simp [exchange, checkedSlot, h]
  | reply j => cases h : dec j <;> simp [exchange, checkedSlot, h]

private def exchangeEquiv [DecidableEq M] (dec : J → Option M) : Slot J M ≃ Slot J M :=
  ⟨exchange dec, exchange dec, exchange_twice dec, exchange_twice dec⟩

private theorem exchanged [DecidableEq M] (dec : J → Option M) (i : Slot J M) :
    exchangeEquiv dec (original dec i) = patched dec i := by
  cases i with
  | hash => rfl
  | reply j => cases h : dec j <;> simp [exchangeEquiv, exchange, checkedSlot, original, patched, h]

/-- Rewrite each oracle input before issuing it, preserving the adaptive
control flow and the original return type. -/
def relabel {L : Type} (f : L → I) (p : OracleComp (L →ₒ K) α) : OracleComp (I →ₒ K) α :=
  simulateQ (spec := L →ₒ K) ⟨fun | query () i => OracleComp.lift (query (spec := I →ₒ K) () (f i))⟩ p

private theorem cache_step [DecidableEq I] [DecidableEq J] [DecidableEq K] (c : Cache I K) (d : Cache J K)
    (e : I ↪ J) (matchEntries : ∀ i, c () i = d () (e i)) (x : I) (k : K) (i : I) :
    (c.cacheQuery () x k) () i = (d.cacheQuery () (e x) k) () (e i) := by
  by_cases h : i = x
  · subst i; simp [QueryCache.cacheQuery, Function.update]
  · simp [QueryCache.cacheQuery, Function.update, h, e.injective.ne h, matchEntries]

private theorem lazy_relabel {L : Type} [DecidableEq I] [DecidableEq J] [DecidableEq K] [SelectableType K]
    (e : I ↪ J) (f : L → I) (g : L → J) (route : ∀ i, e (f i) = g i)
    (p : OracleComp (L →ₒ K) α) (c : Cache I K) (d : Cache J K)
    (matchEntries : ∀ i, c () i = d () (e i)) :
    lazyGame c (relabel f p) = lazyGame d (relabel g p) := by
  induction p using OracleComp.inductionOn generalizing c d with
  | pure => simp [relabel, lazyGame]
  | failure => simp [relabel, lazyGame, StateT.run'_eq, StateT.run_failure']
  | query_bind j i k ih =>
    cases j
    change lazyGame c ((liftM (query (spec := I →ₒ K) () (f i))) >>= fun y => relabel f (k y)) =
      lazyGame d ((liftM (query (spec := J →ₒ K) () (g i))) >>= fun y => relabel g (k y))
    have h := matchEntries (f i)
    rw [route] at h
    cases hc : c () (f i) with
    | some y =>
      rw [lazy_hit c _ _ hc, lazy_hit d _ _ (h.symm.trans hc)]
      exact ih y c d matchEntries
    | none =>
      rw [lazy_miss c _ hc, lazy_miss d _ (h.symm.trans hc)]
      congr 1
      funext y
      apply ih
      simpa only [route] using cache_step c d e matchEntries (f i) y

/-- Exact equality as VCVio computations, for arbitrary adaptive programs,
including failures, any number of decapsulations, and both orders of the
matching hash and decapsulation requests. -/
theorem adaptive_patch [DecidableEq J] [DecidableEq M] [DecidableEq K] [SelectableType K]
    (dec : J → Option M) (p : OracleComp (Slot J M →ₒ K) α) :
    lazyGame ∅ (relabel (original dec) p) = lazyGame ∅ (relabel (patched dec) p) :=
  lazy_relabel (exchangeEquiv dec).toEmbedding _ _ (exchanged dec) p ∅ ∅ fun _ => rfl

/-- Figure 8's F takes a message/ciphertext input shared by every user.
Independent rejection cells are private to the indicated user. -/
inductive SharedSlot (U C M : Type) where
  | hash (m : M) (ct : C)
  | decaps (j : U) (ct : C)
  deriving DecidableEq

def sharedOriginal {U : Type} (dec : U → C → Option M) : SharedSlot U C M → SharedSlot U C M
  | .hash m c => .hash m c
  | .decaps j c => (dec j c).elim (.decaps j c) (fun m => .hash m c)

/-- An assignment of shared hash inputs to users. Each distinct shared
address is still mapped to a distinct cell, including unmatched inputs. -/
def assign {U : Type} (owner : M → C → U) : SharedSlot U C M ↪ Slot (U × C) M where
  toFun
    | .hash m c => .hash (owner m c,c) m
    | .decaps j c => .reply (j,c)
  inj' := by
    intro a b e
    cases a <;> cases b <;> simp_all

/-- With a publicly available owner that identifies every positive
decryption, the multi-user patch also holds for a shared, untagged F.
This explicitly identifies the extra hypothesis needed by this adapter. -/
theorem shared_patch {U : Type} [DecidableEq U] [DecidableEq C] [DecidableEq M]
    [DecidableEq K] [SelectableType K] (dec : U → C → Option M) (owner : M → C → U)
    (own : ∀ j c m, dec j c = some m → owner m c = j)
    (p : OracleComp (SharedSlot U C M →ₒ K) α) :
    lazyGame ∅ (relabel (sharedOriginal dec) p) =
    lazyGame ∅ (relabel (fun x => patched (fun r => dec r.1 r.2) (assign owner x)) p) := by
  let d := fun r : U × C => dec r.1 r.2
  let e := (assign owner).trans (exchangeEquiv d).toEmbedding
  apply lazy_relabel e _ _ _ p ∅ ∅ (fun _ => rfl)
  intro x
  have equal : assign owner (sharedOriginal dec x) = original d (assign owner x) := by
    cases x with
    | hash => rfl
    | decaps j c =>
      cases h : dec j c with
      | none =>
        change assign owner ((dec j c).elim (.decaps j c) (fun m => .hash m c)) =
          original d (Slot.reply (j, c))
        simp only [h, Option.elim, original, d]; rfl
      | some m =>
        change assign owner ((dec j c).elim (.decaps j c) (fun m => .hash m c)) =
          original d (Slot.reply (j, c))
        simp only [h, Option.elim, original, d]
        change Slot.hash (owner m c, c) m = Slot.hash (j, c) m
        rw [own j c m h]
  change exchangeEquiv d (assign owner (sharedOriginal dec x)) = _
  rw [equal, exchanged]

/-- Every positive check under the honest single user has the same owner. -/
theorem untagged_single_user_patch [DecidableEq C] [DecidableEq M]
    [DecidableEq K] [SelectableType K] (dec : Fin 1 → C → Option M)
    (p : OracleComp (SharedSlot (Fin 1) C M →ₒ K) α) :
    lazyGame ∅ (relabel (sharedOriginal dec) p) =
    lazyGame ∅ (relabel (fun x => patched (fun r => dec r.1 r.2)
      (assign (fun _ _ => (0 : Fin 1)) x)) p) :=
  shared_patch dec _ (fun _ _ _ _ => Subsingleton.elim ..) p

/-- If two different users can both decrypt the same row to the same
message, no function of the shared F input can identify every positive
user. This is a concrete obstruction for the addressed simulator. -/
theorem overlapping_rows_no_owner {U : Type} (dec : U → C → Option M) (j k : U) (c : C) (m : M)
    (distinct : j ≠ k) (hj : dec j c = some m) (hk : dec k c = some m) :
    ¬ ∃ owner : M → C → U, ∀ u ct msg, dec u ct = some msg → owner msg ct = u := by
  rintro ⟨owner,h⟩
  exact distinct ((h j c m hj).symm.trans (h k c m hk))

/-- Challenge ciphertexts and all positive plaintext checks are retained.
Intersecting the histories at the end also detects a hash query made before
a later challenge returns the same ciphertext. -/
structure Log (J M : Type) where
  issued : List J := []
  confirmed : List (J × M) := []

def Log.onChallenge (l : Log J M) (j : J) : Log J M :=
  {l with issued := j :: l.issued}

def Log.onHash (l : Log J M) (j : J) (m : M) (ok : Bool) : Log J M :=
  if ok then {l with confirmed := (j, m) :: l.confirmed} else l

def Log.pick [DecidableEq J] (l : Log J M) : Option (J × M) :=
  l.confirmed.find? fun p => decide (p.1 ∈ l.issued)

theorem pick_iff [DecidableEq J] (l : Log J M) :
    l.pick.isSome ↔ ∃ p ∈ l.confirmed, p.1 ∈ l.issued := by
  simp [Log.pick]

theorem hash_challenge_commute (l : Log J M) (r j : J) (m : M) (ok : Bool) :
    (l.onHash r m ok).onChallenge j = (l.onChallenge j).onHash r m ok := by
  cases ok <;> rfl

theorem both_orders_find [DecidableEq J] (l : Log J M) (j : J) (m : M) :
    ((l.onHash j m true).onChallenge j).pick = some (j, m) ∧
      ((l.onChallenge j).onHash j m true).pick = some (j, m) := by
  simp [Log.pick, Log.onHash, Log.onChallenge]

/-- If every recorded challenge has an honestly sampled message and every
positive PCO reply agrees with decryption, a returned candidate is either
the sampled message for its own row or that row suffered a correctness
error. No injectivity assumption on encryption is required. -/
theorem extracted_challenge [DecidableEq J] (l : Log J M) (dec : J → Option M)
    (hidden : List (J × M))
    (covers : ∀ j ∈ l.issued, ∃ orig, (j, orig) ∈ hidden)
    (checked : ∀ r ∈ l.confirmed, dec r.1 = some r.2)
    (j : J) (m : M) (picked : l.pick = some (j,m)) :
    (j,m) ∈ hidden ∨ ∃ orig, (j,orig) ∈ hidden ∧ dec j ≠ some orig := by
  have issued : j ∈ l.issued := of_decide_eq_true (List.find?_some (p := fun r : J × M => decide
    (r.1 ∈ l.issued)) picked)
  have actual : dec j = some m := checked _ (List.mem_of_find?_eq_some picked)
  obtain ⟨orig, recorded⟩ := covers j issued
  by_cases eq : m = orig
  · exact Or.inl (eq ▸ recorded)
  · exact Or.inr ⟨orig, recorded, fun e => eq (Option.some.inj (actual.symm.trans e))⟩

section Reduction
variable {ι : Type} {H : OracleSpec ι} {users : Nat} {PK : Type}

abbrev Row (users : Nat) (C : Type) := Fin users × C

/-- The source reduction addresses a final-hash query by the user, message
and ciphertext. For one user, that label carries no information. -/
abbrev AddressedSource (H : OracleSpec ι) (users : Nat) (M C K : Type) :=
  (PublicOracles H ++ₒ ((Fin users × M × C) →ₒ K)) ++ₒ ccaSpec users C K

abbrev Target (H : OracleSpec ι) (users : Nat) (M C : Type) :=
  PublicOracles H ++ₒ pcaSpec users M C

abbrev Internal (H : OracleSpec ι) (users : Nat) (M C K : Type) :=
  Target H users M C ++ₒ (Slot (Row users C) M →ₒ K)

private def internalCoins (p : ProbComp α) : OracleComp (Internal H users M C K) α :=
  simulateQ ⟨fun | query i t => OracleComp.lift (query (Sum.inl (Sum.inl (Sum.inl i))) t)⟩ p

private def targetCoins (p : ProbComp α) : OracleComp (Target H users M C) α :=
  simulateQ ⟨fun | query i t => OracleComp.lift (query (Sum.inl (Sum.inl i)) t)⟩ p

private def cell (s : Slot (Row users C) M) : OracleComp (Internal H users M C K) K :=
  OracleComp.lift (query (Sum.inr ()) s)

private def privateDraw [SelectableType K] :
    QueryImpl (Slot (Row users C) M →ₒ K) (OracleComp (Target H users M C)) where
  impl | query () _ => targetCoins ($ᵗ K)

/-- The two private tables are cached by VCVio, with one fresh coin draw
per new address. The reduction forwards all OW-PCA queries unchanged. -/
def closeCells [DecidableEq C] [DecidableEq M] [DecidableEq K] [SelectableType K]
    (p : OracleComp (Internal H users M C K) α) : OracleComp (Target H users M C) α :=
  (simulateQ (idOracle ++ₛₒ (privateDraw (H := H) (users := users) (M := M) (C := C) (K := K)).withCaching :
    QueryImpl _ (StateT (Cache (Slot (Row users C) M) K) (OracleComp (Target H users M C)))) p).run' ∅

/-- Exactly one PCO request for this public final-hash query. A positive
answer routes the hash to the same cell that decapsulation uses. -/
def simulateHash (j : Fin users) (m : M) (c : C) (l : Log (Row users C) M) :
    OracleComp (Internal H users M C K) (K × Log (Row users C) M) := do
  let ok ← OracleComp.lift (query (Sum.inl (Sum.inr (Sum.inr ()))) (j, m, c))
  let k ← cell (checkedSlot (j,c) m ok)
  return (k, l.onHash (j,c) m ok)

/-- Refuse previously issued ciphertexts for precisely the queried user.
An allowed call consults one private cell, without making any PCO query. -/
def simulateDecaps [DecidableEq C] (j : Fin users) (c : C) (l : Log (Row users C) M) :
    OracleComp (Internal H users M C K) (Option K × Log (Row users C) M) := do
  if (j,c) ∈ l.issued then return (none, l)
  else return (some (← cell (.reply (j,c))), l)

theorem refuses_recorded [DecidableEq C] (j : Fin users) (c : C) (l : Log (Row users C) M) :
    simulateDecaps (H := H) (K := K) j c (l.onChallenge (j,c)) =
      pure (none, l.onChallenge (j,c)) := by simp [simulateDecaps, Log.onChallenge]

private def handle [DecidableEq C] [SelectableType K] :
    QueryImpl (AddressedSource H users M C K)
      (StateT (Log (Row users C) M) (OracleComp (Internal H users M C K))) where
  impl | query i t => match i, t with
  | .inl (.inl h), x => fun l => do
    return (← OracleComp.lift (query (Sum.inl (Sum.inl h)) x), l)
  | .inl (.inr ()), (j,m,c) => simulateHash j m c
  | .inr (.inl ()), j => fun l => do
    let ct ← OracleComp.lift (query (Sum.inl (Sum.inr (Sum.inl ()))) j)
    let key ← internalCoins ($ᵗ K)
    return ((ct, key), l.onChallenge (j,ct))
  | .inr (.inr ()), (j,ct) => simulateDecaps j ct

/-- The final independent-key challenge game run by the OW-PCA reduction.
Each challenge is supplied by the actual target challenger and therefore
carries its unknown plaintext and uses that challenger's per-user cap. -/
def simulate [DecidableEq C] [DecidableEq M] [DecidableEq K] [SelectableType K]
    (a : OracleComp (AddressedSource H users M C K) α) :
    OracleComp (Target H users M C) (α × Log (Row users C) M) :=
  closeCells ((simulateQ handle a).run {})

/-- The candidate user and message, in the output format of Figure 6. -/
def guess [DecidableEq C] (r : Bool × Log (Row users C) M) : Option (Fin users × M) :=
  r.2.pick.map fun ((j,_), m) => (j,m)

/-- An operational black-box OW-PCA adversary for the addressed U
intermediate game. Abort if the two histories have no intersection. -/
def toOW [DecidableEq C] [DecidableEq M] [DecidableEq K] [SelectableType K]
    (A : (Fin users → PK) → OracleComp (AddressedSource H users M C K) Bool)
    (pub : Fin users → PK) : OracleComp (Target H users M C) (Fin users × M) := do
  let r ← simulate (A pub)
  fromOptional (guess r)

/-- The postprocessed search score on the actual simulated transcript
and the private challenge messages in the OW-PCA challenger. -/
def score [DecidableEq C] [DecidableEq M]
    (r : (Bool × Log (Row users C) M) × Hist users limit M) : Option Bool :=
  (guess r.1).map fun (j,m) => decide (m ∈ r.2.entries j)

/-- The success of the black-box adversary is exactly the success of
scoring its simulated history with the Figure 6 challenger's secret list. -/
theorem ow_score [DecidableEq C] [DecidableEq M] [DecidableEq K] [SelectableType K]
    [Fintype M] [Nonempty M] {SK : Type} (P : PKE H PK SK C M) (limit : Nat)
    (A : (Fin users → PK) → OracleComp (AddressedSource H users M C K) Bool) :
    owPCA P users limit (toOW A) =
    (owPCATrace P users limit (fun pub => simulate (A pub)) >>= fun r => fromOptional (score r)) := by
  unfold owPCA toOW
  rw [owPCATrace_post, bind_assoc]
  congr 1
  funext r
  rcases r with ⟨v,h⟩
  cases e : guess v with
  | none => simp [score, e, fromOptional]
  | some pair => rcases pair with ⟨j,m⟩; simp [score, e, fromOptional]

private theorem hit_split (p : ProbComp α) (k : α → Option Bool) :
    probEvent p (fun x => (k x).isSome) =
    probOutput (p >>= fun x => fromOptional (k x)) true + probEvent p (fun x => k x = some false) := by
  classical
  rw [probEvent_eq_tsum_ite, probOutput_bind_eq_tsum, probEvent_eq_tsum_ite, ← ENNReal.tsum_add]
  apply tsum_congr
  intro x
  cases e : k x with
  | none => simp [fromOptional]
  | some b => cases b <;> simp [fromOptional]

/-- Quantitative extraction for the actual OW-PCA game. The probability
of selecting any positive hash query on an issued (user,ciphertext) row
equals the reduction's true winning probability plus exactly the chance
that the selected message fails the target challenger's membership test. -/
theorem extraction_probability [DecidableEq ι] [H.DecidableEq] [∀ i, SelectableType (H.range i)]
    [DecidableEq C] [DecidableEq M] [DecidableEq K] [SelectableType K]
    [Fintype M] [Nonempty M] {SK : Type} (P : PKE H PK SK C M) (limit : Nat)
    (A : (Fin users → PK) → OracleComp (AddressedSource H users M C K) Bool) :
    let t := runROM (owPCATrace P users limit (fun pub => simulate (A pub)))
    probEvent t (fun r => r.1.2.pick.isSome) =
      probOutput (runROM (owPCA P users limit (toOW A))) true + probEvent t (fun r => score r = some false) := by
  intro t
  rw [ow_score, runROM_post]
  have e := hit_split t score
  convert e using 2
  funext r
  simp [score, guess]

/-- For one user this adapter handles the untagged F in Figure 8 exactly.
It keeps the original private coins, forwards Figure 7's G and both CCA
interfaces, and assigns the sole user to every (message,ciphertext) query. -/
def singleUser {Salt R : Type}
    (a : OracleComp (PublicOracles (STU.Oracles M Salt C R K) ++ₒ ccaSpec 1 (C × Salt) K) α) :
    OracleComp (AddressedSource (STU.Oracles M Salt C R K) 1 M (C × Salt) K) α :=
  simulateQ ⟨fun | query i t => match i, t with
    | .inl (.inl n), v => OracleComp.lift (query (Sum.inl (Sum.inl (Sum.inl n))) v)
    | .inl (.inr (.inl ())), v => OracleComp.lift (query (Sum.inl (Sum.inl (Sum.inr (Sum.inl ())))) v)
    | .inl (.inr (.inr ())), (m,ct) => OracleComp.lift (query (Sum.inl (Sum.inr ())) (0,m,ct))
    | .inr q, v => OracleComp.lift (query (Sum.inr q) v)⟩ a

/-- The resulting search adversary in the actual Figure 6 experiment,
attacking the Figure 7 ST scheme with the Figure 8 CCA adversary. -/
def singleUserSearch {Salt R SK : Type} [DecidableEq C] [DecidableEq M]
    [DecidableEq Salt] [DecidableEq K] [SelectableType K]
    [Fintype M] [Nonempty M] [Fintype Salt] [Nonempty Salt]
    (P : STU.Base PK SK C M R) (limit : Nat)
    (A : (Fin 1 → PK) → OracleComp
      (PublicOracles (STU.Oracles M Salt C R K) ++ₒ ccaSpec 1 (C × Salt) K) Bool) :
    PublicComp (STU.Oracles M Salt C R K) Bool :=
  owPCA (STU.st P) 1 limit (toOW (fun pub => singleUser (A pub)))

/-- Maximum query cost along every path of the VCVio syntax tree,
including prefixes ending at an abort. An oracle index with cost zero
can be queried arbitrarily often. -/
private def withinTree {V : Type} {O : OracleSpec.{0,0} V} (w : V → Nat) :
    FreeMonad (OracleQuery O) α → Nat → Prop
  | .pure _, _ => True
  | .roll (.query j _) k, n => w j ≤ n ∧ ∀ y, withinTree w (k y) (n - w j)

def Within {V : Type} {O : OracleSpec.{0,0} V} (w : V → Nat) (p : OracleComp O α) (n : Nat) : Prop :=
  withinTree w p.run n

namespace Within
variable {V W : Type} {O : OracleSpec.{0,0} V} {O' : OracleSpec.{0,0} W} {w : V → Nat}

theorem mono {p : OracleComp O α} {n m : Nat} (h : Within w p n) (le : n ≤ m) : Within w p m := by
  induction p using OracleComp.inductionOn generalizing n m with
  | pure => trivial
  | failure => trivial
  | query_bind j x k ih =>
    obtain ⟨hw,hk⟩ := h
    exact ⟨hw.trans le, fun y => ih y (hk y) (Nat.sub_le_sub_right le _)⟩

theorem bind {p : OracleComp O α} {f : α → OracleComp O β} {n m : Nat}
    (h : Within w p n) (hf : ∀ x, Within w (f x) m) : Within w (p >>= f) (n + m) := by
  induction p using OracleComp.inductionOn generalizing n with
  | pure x => rw [pure_bind]; exact mono (hf x) (Nat.le_add_left _ _)
  | failure => rw [failure_bind]; trivial
  | query_bind j x k ih =>
    rw [bind_assoc]
    obtain ⟨hw,hk⟩ := h
    refine ⟨by omega, fun y => ?_⟩
    exact mono (ih y (hk y)) (by omega)

theorem one (j : V) (x : O.domain j) :
    Within w (OracleComp.lift (query (spec := O) j x)) (w j) := ⟨by omega, fun _ => trivial⟩

theorem map {p : OracleComp O α} {n : Nat} (h : Within w p n) (f : α → β) :
    Within w (f <$> p) n := by
  rw [map_eq_bind_pure_comp]
  exact bind (m := 0) h fun _ => trivial

theorem simulateState {S : Type} (inner : W → Nat) (h : QueryImpl O (StateT S (OracleComp O')))
    (step : ∀ i (x : O.domain i) s, Within inner ((h.impl (query i x)).run s) (w i))
    {p : OracleComp O α} {n : Nat} (hp : Within w p n) (s : S) :
    Within inner ((simulateQ h p).run s) n := by
  induction p using OracleComp.inductionOn generalizing s n with
  | pure => simp only [simulateQ_pure, StateT.run_pure]; trivial
  | failure => simp only [simulateQ_failure, StateT.run_failure']; trivial
  | query_bind j x k ih =>
    obtain ⟨hw,hk⟩ := hp
    rw [simulateQ_query_bind, StateT.run_bind]
    apply mono (n := w j + (n - w j)) _ (by omega)
    exact bind (step j x s) fun ⟨y,t⟩ => ih y (hk y) t

end Within

/-- One unit for each public F query, and one for each target PCO query. -/
def hashCost : (((Nat ⊕ ι) ⊕ Unit) ⊕ (Unit ⊕ Unit)) → Nat
  | .inl (.inr ()) => 1
  | _ => 0

def pcoCost : ((Nat ⊕ ι) ⊕ (Unit ⊕ Unit)) → Nat
  | .inr (.inr ()) => 1
  | _ => 0

private def internalCost : (((Nat ⊕ ι) ⊕ (Unit ⊕ Unit)) ⊕ Unit) → Nat
  | .inl i => pcoCost (ι := ι) i
  | .inr () => 0

private theorem internalCoins_free (p : ProbComp α) :
    Within (internalCost (ι := ι)) (internalCoins (H := H) (users := users) (M := M) (C := C) (K := K) p) 0 := by
  induction p using OracleComp.inductionOn with
  | pure => trivial
  | failure => trivial
  | query_bind j x k ih => exact ⟨by rfl, fun y => ih y⟩

private theorem targetCoins_free (p : ProbComp α) :
    Within (pcoCost (ι := ι)) (targetCoins (H := H) (users := users) (M := M) (C := C) p) 0 := by
  induction p using OracleComp.inductionOn with
  | pure => trivial
  | failure => trivial
  | query_bind j x k ih => exact ⟨by rfl, fun y => ih y⟩

private theorem handle_cost [DecidableEq C] [SelectableType K] (i : (((Nat ⊕ ι) ⊕ Unit) ⊕ (Unit ⊕ Unit)))
    (x : (AddressedSource H users M C K).domain i) (s : Log (Row users C) M) :
    Within (internalCost (ι := ι))
      (((handle (H := H) (users := users) (M := M) (C := C) (K := K)).impl (query i x)).run s)
      (hashCost (ι := ι) i) := by
  cases i with
  | inl i =>
    cases i with
    | inl h => exact ⟨by rfl, fun _ => trivial⟩
    | inr j =>
      cases j
      obtain ⟨u,m,c⟩ := x
      exact ⟨by rfl, fun ok => ⟨by rfl, fun k => trivial⟩⟩
  | inr i =>
    cases i with
    | inl j =>
      cases j
      refine ⟨by rfl, fun ct => ?_⟩
      exact Within.bind (m := 0) (internalCoins_free ($ᵗ K)) fun _ => trivial
    | inr j =>
      cases j
      obtain ⟨u,c⟩ := x
      change Within _ (simulateDecaps (H := H) (K := K) u c s) 0
      unfold simulateDecaps
      split
      · trivial
      · exact ⟨by rfl, fun _ => trivial⟩

private theorem close_cost [DecidableEq C] [DecidableEq M] [DecidableEq K] [SelectableType K]
    (p : OracleComp (Internal H users M C K) α) {n : Nat}
    (h : Within (internalCost (ι := ι)) p n) :
    Within (pcoCost (ι := ι)) (closeCells p) n := by
  unfold closeCells
  rw [StateT.run'_eq]
  apply Within.map
  apply Within.simulateState _ _ _ h
  intro i x cache
  cases i with
  | inl i =>
    change Within _ ((fun y => (y, cache)) <$> OracleComp.lift (query (spec := Target H users M C) i x)) _
    exact Within.map (Within.one _ _) _
  | inr j =>
    cases j
    change Within _ (((privateDraw (H := H) (M := M) (C := C) (K := K) (users := users)).withCaching.impl
      (query () x)).run cache) 0
    simp only [QueryImpl.withCaching_apply]
    cases e : cache () x with
    | some k => simpa [StateT.run_bind, e] using (show Within _ (pure (k,cache)) 0 by trivial)
    | none =>
      simp [StateT.run_bind, e, privateDraw, StateT.run_monadLift]
      apply Within.map (targetCoins_free _)

/-- The number of calls the reduction makes to the real plaintext-checking
oracle is bounded by the adversary's number of public F calls. This counts
every query, including repeated guesses, without a loss depending on the
number of users or the number/timing of decapsulation calls. -/
theorem pco_budget [DecidableEq C] [DecidableEq M] [DecidableEq K] [SelectableType K]
    (A : (Fin users → PK) → OracleComp (AddressedSource H users M C K) Bool) (q : Nat)
    (bound : ∀ pk, Within (hashCost (ι := ι)) (A pk) q)
    (pk : Fin users → PK) :
    Within (pcoCost (ι := ι)) (toOW A pk) q := by
  unfold toOW
  apply Within.bind (m := 0)
  · apply close_cost
    exact Within.simulateState _ handle handle_cost (bound pk) {}
  · intro r; cases guess r <;> trivial

end Reduction

end
end Frodo.Security.USimulation
