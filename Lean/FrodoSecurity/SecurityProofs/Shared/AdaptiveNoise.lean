import SecurityProofs.Shared.Renyi
import SecurityProofs.Shared.Hybrid
import SecurityProofs.Shared.SHAKEMatrix
import SecurityProofs.Shared.SampleBudget
import VCVio.OracleComp.QueryTracking.CachingOracle

/-! Adaptive ideal noise expansion. An address is a domain tag and a seed. A first
request samples one independent coefficient per matrix slot and remembers the reply.
Repeated requests cost no coefficients. Public random choices are independent of the
noise law. All pathwise budgets count the coefficients actually allocated. -/

namespace Frodo.Security.AdaptiveNoise
open OracleSpec OracleComp
noncomputable section
open scoped Classical ENNReal

inductive Raw (X R : Type) where
  | pure (r : R)
  | noise (next : X → Raw X R)
  | coin (n : ℕ) (next : Fin (n+1) → Raw X R)

variable {X R : Type}

/-- Evaluate a noise/coincall tree, drawing each requested coefficient on demand. -/
def lazyLaw (μ : PMF X) : Raw X R → PMF R
  | .pure r => .pure r
  | .noise k => μ.bind fun x => lazyLaw μ (k x)
  | .coin n k => (PMF.uniformOfFintype (Fin (n+1))).bind fun x => lazyLaw μ (k x)

/-- Pathwise bound on coefficient draws. Independent uniform choices do not cost noise. -/
def Within : Raw X R → ℕ → Prop
  | .pure _, _ => True
  | .noise _, 0 => False
  | .noise k, s+1 => ∀ x, Within (k x) s
  | .coin _ k, s => ∀ y, Within (k y) s

/-- Interpret a bounded noise tree using a fixed coefficient tape; coins remain live. -/
def replay (fallback : R) : Raw X R → (s : ℕ) → (Fin s → X) → PMF R
  | .pure r, _, _ => .pure r
  | .noise _, 0, _ => .pure fallback
  | .noise k, s+1, xs => replay fallback (k (xs 0)) s (Fin.tail xs)
  | .coin n k, s, xs =>
    (PMF.uniformOfFintype (Fin (n+1))).bind fun y => replay fallback (k y) s xs

/-- Equality of the whole output distribution, including failure when R is an Option. -/
theorem eager_eq_lazy (μ : PMF X) (fallback : R) (p : Raw X R) (s : ℕ) (bound : Within p s) :
    (Hybrid.inds s (fun _ => μ)).bind (replay fallback p s) = lazyLaw μ p := by
  induction p generalizing s with
  | pure r => simp [replay, lazyLaw]
  | noise k ih =>
    cases s with
    | zero => exact bound.elim
    | succ s =>
      simp only [Hybrid.inds, lazyLaw, PMF.bind_bind, PMF.bind_map]
      apply congrArg (μ.bind)
      funext x
      exact ih x s (bound x)
  | coin n k ih =>
    simp only [replay, lazyLaw]
    rw [PMF.bind_comm]
    apply congrArg ((PMF.uniformOfFintype (Fin (n+1))).bind)
    funext y
    exact ih y s (bound y)

/-- A request for a tuple performs one coefficient draw per slot, in order. -/
def block : (w : ℕ) → ((Fin w → X) → Raw X R) → Raw X R
  | 0, next => next Fin.elim0
  | w+1, next => .noise fun x =>
    block w (fun xs => next (Fin.cons x xs))

theorem lazy_block (μ : PMF X) (w : ℕ) (next : (Fin w → X) → Raw X R) :
    lazyLaw μ (block w next) = (Hybrid.inds w (fun _ => μ)).bind (fun xs => lazyLaw μ (next xs)) := by
  induction w with
  | zero => simp [block, Hybrid.inds]
  | succ w ih =>
    simp only [block, lazyLaw, Hybrid.inds, PMF.bind_bind, PMF.bind_map]
    apply congrArg (μ.bind)
    funext x
    exact ih _

theorem within_block (w s : ℕ) (next : (Fin w → X) → Raw X R)
    (h : ∀ xs, Within (next xs) s) : Within (block w next) (s+w) := by
  induction w with
  | zero => exact h _
  | succ w ih =>
    intro x
    exact ih _ (fun xs => h (Fin.cons x xs))

variable {D : Type} (Seed Slot : D → Type)
/-- Seed expansion returns a dependent tuple indexed by that domain's actual matrix slots. -/
abbrev Expansion (X : Type) : OracleSpec D := fun d => (Seed d, Slot d → X)
abbrev Interface (X : Type) := Expansion Seed Slot X ++ₒ unifSpec
abbrev Cache (X : Type) := (Expansion Seed Slot X).QueryCache
abbrev Program (X R : Type) := FreeMonad (OracleQuery (Interface Seed Slot X)) R

instance : (Expansion Seed Slot X).DecidableEq where
  domain_decidableEq' := fun _ => Classical.decEq _
  range_decidableEq' := fun _ => Classical.decEq _

variable [∀ d, Fintype (Slot d)]

def asSlots (d : D) (xs : Fin (Fintype.card (Slot d)) → X) : Slot d → X :=
  fun i => xs (Fintype.equivFin _ i)

private def expandQuery : (j : D ⊕ ℕ) → (Interface Seed Slot X).domain j →
    ((Interface Seed Slot X).range j → Cache Seed Slot X → Raw X R) → Cache Seed Slot X → Raw X R
  | .inr n, _, k, c => .coin n (fun y => k y c)
  | .inl d, seed, k, c =>
    match c d seed with
    | some y => k y c
    | none => block (Fintype.card (Slot d)) fun xs =>
      let y := asSlots Slot d xs
      k y (c.cacheQuery d seed y)

/-- Compile a VCVio tree to coefficient draws and independent coins, carrying its
dependent query cache through each continuation. -/
def expand : Program Seed Slot X R → Cache Seed Slot X → Raw X R
  | .pure r, _ => .pure r
  | .roll (.query j t) k, c => expandQuery Seed Slot j t (fun y => expand (k y)) c

private def costQuery : (j : D ⊕ ℕ) → (Interface Seed Slot X).domain j →
    ((Interface Seed Slot X).range j → Cache Seed Slot X → ℕ → Prop) → Cache Seed Slot X → ℕ → Prop
  | .inr _, _, k, c, s => ∀ y, k y c s
  | .inl d, seed, k, c, s =>
    match c d seed with
    | some y => k y c s
    | none => Fintype.card (Slot d) ≤ s ∧ ∀ y, k y (c.cacheQuery d seed y) (s - Fintype.card (Slot d))

/-- Each possible uncached request charges its domain's full width. Cache hits and
public coin queries leave the budget unchanged. The path can depend on all previous replies. -/
def Budget : Program Seed Slot X R → Cache Seed Slot X → ℕ → Prop
  | .pure _, _, _ => True
  | .roll (.query j t) k, c, s => costQuery Seed Slot j t (fun y => Budget (k y)) c s

theorem within_expand (p : Program Seed Slot X R) (c : Cache Seed Slot X) (s : ℕ)
    (h : Budget Seed Slot p c s) : Within (expand Seed Slot p c) s := by
  induction p generalizing c s with
  | pure _ => trivial
  | roll q k ih =>
    cases q with
    | query j t =>
      cases j with
      | inr n => exact fun y => ih y c s (h y)
      | inl d =>
        change (match c d t with
          | some y => Budget Seed Slot (k y) c s
          | none => Fintype.card (Slot d) ≤ s ∧ ∀ y,
            Budget Seed Slot (k y) (c.cacheQuery d t y) (s - Fintype.card (Slot d))) at h
        change Within (match c d t with
          | some y => expand Seed Slot (k y) c
          | none => block (Fintype.card (Slot d)) fun xs =>
              let y := asSlots Slot d xs
              expand Seed Slot (k y) (c.cacheQuery d t y)) s
        cases hc : c d t with
        | some y =>
          rw [hc] at h
          exact ih y _ _ h
        | none =>
          rw [hc] at h
          have hw := within_block (Fintype.card (Slot d)) (s - Fintype.card (Slot d))
            (fun xs => expand Seed Slot (k (asSlots Slot d xs)) (c.cacheQuery d t (asSlots Slot d xs)))
            (fun xs => ih _ _ _ (h.2 (asSlots Slot d xs)))
          simpa only [Nat.sub_add_cancel h.1] using hw

/-- On a miss, the direct oracle allocates an independent typed matrix tuple.
On a hit, it invokes the continuation on the same answer and cache. -/
def runQuery (μ : PMF X) : (j : D ⊕ ℕ) → (Interface Seed Slot X).domain j →
    ((Interface Seed Slot X).range j → Cache Seed Slot X → PMF R) → Cache Seed Slot X → PMF R
  | .inr n, _, k, c => (PMF.uniformOfFintype (Fin (n+1))).bind (fun u => k u c)
  | .inl d, seed, k, c =>
    match c d seed with
    | some y => k y c
    | none => (Hybrid.inds (Fintype.card (Slot d)) (fun _ => μ)).bind fun xs =>
      let y := asSlots Slot d xs
      k y (c.cacheQuery d seed y)

def runTree (μ : PMF X) : Program Seed Slot X R → Cache Seed Slot X → PMF R
  | .pure r, _ => .pure r
  | .roll (.query j t) k, c => runQuery Seed Slot μ j t (fun y => runTree μ (k y)) c

/-- Distribution of outputs, including explicit VCVio failure, from the ideal seed expander. -/
def game (μ : PMF X) (p : OracleComp (Interface Seed Slot X) R) : PMF (Option R) :=
  runTree Seed Slot μ p.run ∅

theorem runTree_eq (μ : PMF X) (p : Program Seed Slot X R) (c : Cache Seed Slot X) :
    runTree Seed Slot μ p c = lazyLaw μ (expand Seed Slot p c) := by
  induction p generalizing c with
  | pure _ => rfl
  | roll q k ih =>
    cases q with
    | query j t =>
      cases j with
      | inr n =>
        change (PMF.uniformOfFintype (Fin (n+1))).bind _ = (PMF.uniformOfFintype _).bind _
        apply congrArg ((PMF.uniformOfFintype (Fin (n+1))).bind)
        exact funext (fun y => ih y c)
      | inl d =>
        simp only [runTree, expand, runQuery, expandQuery]
        cases hc : c d t with
        | some y => exact ih y c
        | none =>
          rw [lazy_block]
          apply congrArg ((Hybrid.inds (Fintype.card (Slot d)) (fun _ => μ)).bind)
          exact funext (fun xs => ih _ _)

/-- The same fixed-tape experiment works for any coefficient law. Private/public
uniform coins remain live in the conditional distribution on each tape. -/
theorem game_eq_eager (μ : PMF X) (p : OracleComp (Interface Seed Slot X) R) (s : ℕ)
    (bound : Budget Seed Slot p.run ∅ s) :
    game Seed Slot μ p = (Hybrid.inds s (fun _ => μ)).bind
      (replay none (expand Seed Slot p.run ∅) s) :=
  (runTree_eq Seed Slot μ p.run ∅).trans (eager_eq_lazy μ none _ s (within_expand Seed Slot _ _ _ bound)).symm

def mass (μ : PMF X) (x : X) : ℝ := (μ x).toReal

theorem mass_sum (μ : PMF X) : HasSum (mass μ) 1 := by
  have h := ENNReal.hasSum_toReal μ.tsum_coe_ne_top
  rwa [← ENNReal.tsum_toReal_eq μ.apply_ne_top, μ.tsum_coe, ENNReal.toReal_one] at h

private theorem bind_tape_mass {Y : Type} (μ : PMF X) (s : ℕ) (f : (Fin s → X) → PMF Y) (y : Y) :
    (((Hybrid.inds s (fun _ => μ)).bind f) y).toReal =
    ∑' xs, Renyi.tapeMass s (mass μ) xs * (f xs y).toReal := by
  rw [PMF.bind_apply, ENNReal.tsum_toReal_eq (fun xs =>
    ENNReal.mul_ne_top ((Hybrid.inds s (fun _ => μ)).apply_ne_top xs) ((f xs).apply_ne_top y))]
  simp only [ENNReal.toReal_mul, Hybrid.inds_apply, ENNReal.toReal_prod, Renyi.tapeMass, mass]

/-- Appendix C, Lemma 3 for the concrete lazy expansion interpreter. The two games
share the VCVio program and independent coins. Neither a common kernel nor an
equivalence to iid sampling is an assumption. -/
theorem adaptive_substitution (P Q : PMF X) (p : OracleComp (Interface Seed Slot X) R)
    (s : ℕ) (bound : Budget Seed Slot p.run ∅ s) (target : Option R)
    (a : ℝ) (ha : 1 < a) (ac : ∀ x, mass Q x = 0 → mass P x = 0)
    (moment : Summable (fun x => mass Q x * (mass P x / mass Q x) ^ a)) :
    ((game Seed Slot P p) target).toReal ≤ (((game Seed Slot Q p) target).toReal *
      Real.exp ((s : ℝ) * Renyi.fullDivergence (mass P) (mass Q) a)) ^ (1 - 1/a) := by
  rw [game_eq_eager Seed Slot P p s bound, game_eq_eager Seed Slot Q p s bound,
    bind_tape_mass, bind_tape_mass]
  apply Renyi.lemma3 s (mass P) (mass Q) a ha (fun _ => ENNReal.toReal_nonneg)
    (fun _ => ENNReal.toReal_nonneg) (mass_sum P) (mass_sum Q) ac moment
  · exact fun _ => ENNReal.toReal_nonneg
  · intro xs
    simpa using ENNReal.toReal_mono (by simp)
      ((replay none (expand Seed Slot p.run ∅) s xs).coe_le_one target)

/-- A pathwise cap on the number of fresh expansions in each tagged domain. -/
private def capQuery : (j : D ⊕ ℕ) → (Interface Seed Slot X).domain j →
    ((Interface Seed Slot X).range j → Cache Seed Slot X → (D → ℕ) → Prop) →
    Cache Seed Slot X → (D → ℕ) → Prop
  | .inr _, _, k, c, b => ∀ y, k y c b
  | .inl d, seed, k, c, b =>
    match c d seed with
    | some y => k y c b
    | none => 0 < b d ∧ ∀ y, k y (c.cacheQuery d seed y) (Function.update b d (b d - 1))

def FreshCaps : Program Seed Slot X R → Cache Seed Slot X → (D → ℕ) → Prop
  | .pure _, _, _ => True
  | .roll (.query j t) k, c, b => capQuery Seed Slot j t (fun y => FreshCaps (k y)) c b

def cost [Fintype D] (b : D → ℕ) : ℕ := ∑ d, b d * Fintype.card (Slot d)

private theorem cost_pay [Fintype D] (b : D → ℕ) (d : D) (hf : 0 < b d) :
    cost Slot (Function.update b d (b d - 1)) + Fintype.card (Slot d) = cost Slot b := by
  unfold cost
  rw [← Finset.add_sum_erase Finset.univ _ (Finset.mem_univ d),
    ← Finset.add_sum_erase Finset.univ (fun j => b j * Fintype.card (Slot j)) (Finset.mem_univ d)]
  have he : (∑ j ∈ Finset.univ.erase d, Function.update b d (b d - 1) j * Fintype.card (Slot j)) =
      ∑ j ∈ Finset.univ.erase d, b j * Fintype.card (Slot j) := by
    apply Finset.sum_congr rfl
    intro j hj
    rw [Function.update_of_ne (Finset.mem_erase.mp hj).1]
  rw [he, Function.update_self]
  have hb : b d - 1 + 1 = b d := by omega
  calc
    _ = ((b d - 1) + 1) * Fintype.card (Slot d) +
        ∑ j ∈ Finset.univ.erase d, b j * Fintype.card (Slot j) := by ring
    _ = _ := by rw [hb]

/-- B_d distinct expansions of width w_d cost at most ∑_d B_d w_d.
Repeated addresses and arbitrarily many independent uniform queries cost zero. -/
theorem budget_of_caps [Fintype D] (p : Program Seed Slot X R) (c : Cache Seed Slot X)
    (b : D → ℕ) (h : FreshCaps Seed Slot p c b) : Budget Seed Slot p c (cost Slot b) := by
  induction p generalizing c b with
  | pure _ => trivial
  | roll q k ih =>
    cases q with
    | query j t =>
      cases j with
      | inr n => exact fun y => ih y c b (h y)
      | inl d =>
        simp only [FreshCaps, capQuery] at h
        simp only [Budget, costQuery]
        cases hc : c d t with
        | some y => rw [hc] at h; exact ih y c b h
        | none =>
          rw [hc] at h
          have hpay := cost_pay Slot b d h.1
          constructor
          · omega
          · intro y
            have := ih y _ _ (h.2 y)
            have subeq : cost Slot b - Fintype.card (Slot d) =
                cost Slot (Function.update b d (b d - 1)) := by omega
            simpa only [subeq] using this

/-- Observing one seed twice yields the very same matrix tuple. The first query can
be a cache miss under any law, including an infinite-support coefficient law. -/
theorem repeat_fresh (μ : PMF X) (d : D) (seed : Seed d) (c : Cache Seed Slot X)
    (miss : c d seed = none) :
    runQuery Seed Slot μ (.inl d) seed (fun y c' =>
      runQuery Seed Slot μ (.inl d) seed (fun y' _ => PMF.pure (decide (y' = y))) c') c =
        PMF.pure true := by
  simp only [runQuery, miss, QueryCache.cacheQuery, Function.update, ↓reduceDIte, ↓reduceIte]
  trans ((Hybrid.inds (Fintype.card (Slot d)) fun _ => μ).bind fun _ => PMF.pure true)
  · apply congrArg (Hybrid.inds (Fintype.card (Slot d)) fun _ => μ).bind
    funext xs; simp
  · exact PMF.bind_const _ _

inductive Domain where | key | enc

instance : Fintype Domain := ⟨{.key, .enc}, by intro i; cases i <;> simp⟩

def tag : Domain → UInt8 | .key => 0x5F | .enc => 0x96

/-- The two typed cache addresses agree with the distinct byte prefixes of
IETF pkeKeygen and encryptMatrices. -/
def address {n : ℕ} (v : Domain × Frodo.Ietf.Bytes n) : List UInt8 :=
  tag v.1 :: Frodo.Ietf.octets v.2

theorem address_injective (n : ℕ) : Function.Injective (address (n := n)) := by
  rintro ⟨d,s⟩ ⟨e,t⟩ h
  obtain ⟨ht, hs⟩ := List.cons.inj h
  have he : d = e := by
    cases d <;> cases e <;> first | rfl | exact False.elim ((by decide : (0x5f : UInt8) ≠ 0x96) ht) | exact False.elim ((by decide : (0x96 : UInt8) ≠ 0x5f) ht)
  have hst : s = t := Vector.toArray_inj.mp (Array.toList_inj.mp hs)
  subst e
  subst t
  rfl

/-- S/E versus S′/E′/E″ slots from the Frodo matrix definitions. -/
abbrev slots (n : ℕ) : Domain → Type
  | .key => SampleBudget.KeySlot n
  | .enc => SampleBudget.EncSlot n

instance (n : ℕ) : (d : Domain) → Fintype (slots n d)
  | .key => inferInstanceAs (Fintype (SampleBudget.KeySlot n))
  | .enc => inferInstanceAs (Fintype (SampleBudget.EncSlot n))

theorem slot_counts (n : ℕ) :
    Fintype.card (slots n .key) = 16*n ∧ Fintype.card (slots n .enc) = 16*n + 64 :=
  ⟨SampleBudget.card_key n, SampleBudget.card_enc n⟩

def frodoCaps (keys encryptions : ℕ) : Domain → ℕ
  | .key => keys
  | .enc => encryptions

theorem frodo_width_budget (n keys encryptions : ℕ) :
    cost (slots n) (frodoCaps keys encryptions) = keys * (16*n) + encryptions * (16*n+64) := by
  change (∑ d ∈ ({Domain.key, Domain.enc} : Finset _), _) = _
  simp [frodoCaps, (slot_counts n).1, (slot_counts n).2]

open Frodo.KEM (Profile)
def signedLaw (p : Profile) : PMF ℤ :=
  (Spreadness.tableLaw (SamplerLaw.level p)).map (SamplerLaw.signed (SamplerLaw.level p))

/-- On an ideal fresh expansion, applying the IETF sampler to each independent
16-bit word yields precisely the typed matrix distribution used above. -/
theorem sample_matrix_law (p : Profile) (d : Domain) :
    (Hybrid.inds (Fintype.card (slots p.n d)) (fun _ => SamplerLaw.uniformWord)).map
       (fun words => asSlots (slots p.n) d (fun i => Frodo.Ietf.Sample p (words i))) =
    (Hybrid.inds (Fintype.card (slots p.n d)) (fun _ => signedLaw p)).map (asSlots (slots p.n) d) := by
  unfold signedLaw
  rw [← SamplerLaw.sample_law p]
  rw [← Hybrid.inds_map _ (fun _ => SamplerLaw.uniformWord) (fun _ => Frodo.Ietf.Sample p), PMF.map_comp]
  rfl

abbrev profileSeed (p : Profile) (_ : Domain) := Frodo.Ietf.Bytes p.seedSEBytes
abbrev profileOracle (p : Profile) := Interface (profileSeed p) (slots p.n) ℤ

/-- Instantiation on the actual seed type, the signed Table 3 law, and the two Frodo
noise domains. The pathwise premise states separate fresh key/encryption budgets.
It covers any adaptive ideal-expander game satisfying those caps. -/
theorem frodo_substitution (p : Profile) (A : OracleComp (profileOracle p) Bool)
    (Q : PMF ℤ) (keys encryptions : ℕ)
    (caps : FreshCaps (profileSeed p) (slots p.n) A.run ∅ (frodoCaps keys encryptions))
    (a : ℝ) (ha : 1 < a) (ac : ∀ x, mass Q x = 0 → mass (signedLaw p) x = 0)
    (hm : Summable (fun x => mass Q x * (mass (signedLaw p) x / mass Q x) ^ a)) :
    ((game (profileSeed p) (slots p.n) (signedLaw p) A) (some true)).toReal ≤
      (((game (profileSeed p) (slots p.n) Q A) (some true)).toReal *
        Real.exp (((keys * (16*p.n) + encryptions * (16*p.n+64) : ℕ) : ℝ) *
          Renyi.fullDivergence (mass (signedLaw p)) (mass Q) a)) ^ (1 - 1/a) := by
  have hb := budget_of_caps (profileSeed p) (slots p.n) _ _ _ caps
  rw [frodo_width_budget] at hb
  exact adaptive_substitution _ _ (signedLaw p) Q A _ hb (some true) a ha ac hm

/-- Row-major word offsets in the IETF expansion buffers. The first key block
stores S transposed. Each remaining matrix is stored in its usual orientation. -/
def wordIndex (n : ℕ) : (d : Domain) → slots n d ≃ Fin (Fintype.card (slots n d))
  | .key =>
    ((Equiv.sumCongr ((Equiv.prodComm _ _).trans finProdFinEquiv) finProdFinEquiv).trans
      finSumFinEquiv).trans (finCongr (by rw [(slot_counts n).1]; ring))
  | .enc =>
    ((Equiv.sumCongr finProdFinEquiv ((Equiv.sumCongr finProdFinEquiv finProdFinEquiv).trans
      finSumFinEquiv)).trans finSumFinEquiv).trans (finCongr (by rw [(slot_counts n).2]; ring))

/-- The signed coefficient tuple obtained by reading the concrete little-endian buffer. -/
def readSlots (p : Profile) (d : Domain)
    (buf : Frodo.Ietf.Bytes (2 * Fintype.card (slots p.n d))) : slots p.n d → ℤ :=
  fun i => Frodo.Ietf.Sample p (BitVec.ofNat 16 (Frodo.Ietf.read16 buf (wordIndex p.n d i).val))

theorem key_entries (p : Profile) (buf : Frodo.Ietf.Bytes (2 * Fintype.card (slots p.n .key)))
    (i : Fin p.n) (j : Fin 8) :
    BitVec.ofInt 16 (readSlots p .key buf (SampleBudget.keyS i j)) =
        Frodo.Ietf.SampleMatrix p buf 0 16 8 p.n j i ∧
    BitVec.ofInt p.d (readSlots p .key buf (SampleBudget.keyE i j)) =
        Frodo.Ietf.SampleMatrix p buf (p.n * 8) p.d p.n 8 i j := by
  constructor
  · change BitVec.ofInt _ (Frodo.Ietf.Sample _ (BitVec.ofNat _ (Frodo.Ietf.read16 buf (i.val + p.n * j.val)))) = _
    simp only [Frodo.Ietf.SampleMatrix, zero_add, Nat.mul_comm p.n j.val, Nat.add_comm i.val]
  · change BitVec.ofInt _ (Frodo.Ietf.Sample _ (BitVec.ofNat _ (Frodo.Ietf.read16 buf (8 * p.n + (j.val + 8 * i.val))))) = _
    simp only [Frodo.Ietf.SampleMatrix, show 8*p.n + (j.val + 8*i.val) = p.n*8 + i.val*8 + j.val by ring]

theorem enc_entries (p : Profile) (buf : Frodo.Ietf.Bytes (2 * Fintype.card (slots p.n .enc)))
    (i j : Fin 8) (h : Fin p.n) :
    BitVec.ofInt p.d (readSlots p .enc buf (SampleBudget.encS' i h)) =
        Frodo.Ietf.SampleMatrix p buf 0 p.d 8 p.n i h ∧
    BitVec.ofInt p.d (readSlots p .enc buf (SampleBudget.encE' i h)) =
        Frodo.Ietf.SampleMatrix p buf (p.n*8) p.d 8 p.n i h ∧
    BitVec.ofInt p.d (readSlots p .enc buf (SampleBudget.encE'' i j)) =
        Frodo.Ietf.SampleMatrix p buf (2*(p.n*8)) p.d 8 8 i j := by
  refine ⟨?_, ?_, ?_⟩
  · change BitVec.ofInt _ (Frodo.Ietf.Sample _ (BitVec.ofNat _ (Frodo.Ietf.read16 buf (h.val + p.n*i.val)))) = _
    simp only [Frodo.Ietf.SampleMatrix, zero_add, Nat.mul_comm p.n i.val, Nat.add_comm h.val]
  · change BitVec.ofInt _ (Frodo.Ietf.Sample _ (BitVec.ofNat _ (Frodo.Ietf.read16 buf (8*p.n+(h.val+p.n*i.val))))) = _
    simp only [Frodo.Ietf.SampleMatrix, show 8*p.n+(h.val+p.n*i.val) = p.n*8+i.val*p.n+h.val by ring]
  · change BitVec.ofInt _ (Frodo.Ietf.Sample _ (BitVec.ofNat _ (Frodo.Ietf.read16 buf (8*p.n+(8*p.n+(j.val+8*i.val)))))) = _
    simp only [Frodo.Ietf.SampleMatrix, show 8*p.n+(8*p.n+(j.val+8*i.val)) = 2*(p.n*8)+i.val*8+j.val by ring]

/-- Independent coefficients keep their product mass under any index enumeration. -/
theorem reindexed_atom {I : Type} [Fintype I] {w : ℕ} (e : I ≃ Fin w) (μ : PMF X) (y : I → X) :
    ((Hybrid.inds w (fun _ => μ)).map (fun xs i => xs (e i)) y) = ∏ i, μ (y i) := by
  let T := e.symm.arrowCongr (Equiv.refl X)
  change ((Hybrid.inds w (fun _ => μ)).map T y) = _
  rw [PMF.map_apply, tsum_eq_single (T.symm y), if_pos (T.apply_symm_apply _).symm, Hybrid.inds_apply]
  · exact e.symm.prod_comp (fun i => μ (y i))
  · intro xs h
    exact if_neg (fun he => h (T.injective (he.symm.trans (T.apply_symm_apply y).symm)))

theorem typed_atom (μ : PMF X) (d : D) (ys : Slot d → X) :
    ((Hybrid.inds (Fintype.card (Slot d)) (fun _ => μ)).map (asSlots Slot d) ys) =
      ∏ i, μ (ys i) := reindexed_atom (Fintype.equivFin (Slot d)) μ ys

/-- Uniform ideal bytes decoded with IETF read16, its exact row offsets and Sample
have the same law as all independent Table 3 matrix entries in the expansion oracle. -/
theorem ideal_buffer_law (p : Profile) (d : Domain) :
    (SeededEncryption.coins (2 * Fintype.card (slots p.n d))).map (readSlots p d) =
    (Hybrid.inds (Fintype.card (slots p.n d)) (fun _ => signedLaw p)).map (asSlots (slots p.n) d) := by
  let w := Fintype.card (slots p.n d)
  let e := wordIndex p.n d
  let transform := fun v : Fin w → SHAKEMatrix.W => fun i => Frodo.Ietf.Sample p (BitVec.ofFin (v i))
  have hp : (readSlots p d ∘ SeededEncryption.bytesEquiv (2*w)) ∘ SHAKEMatrix.packEquiv w =
        (fun ys i => ys (e i)) ∘ transform := by
    funext v i
    change Frodo.Ietf.Sample p (BitVec.ofNat 16 (Frodo.Ietf.read16
      (SeededEncryption.bytesEquiv (2*w) (SHAKEMatrix.pack v)) (e i).val)) = _
    rw [SHAKEMatrix.read_pack]
    apply congrArg (Frodo.Ietf.Sample p)
    exact BitVec.eq_of_toNat_eq (by simp [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (v (e i)).isLt])
  have ht : (SHAKEMatrix.flat (Fin w → SHAKEMatrix.W)).map transform = Hybrid.inds w (fun _ => signedLaw p) := by
    change (PMF.uniformOfFintype (Fin w → SHAKEMatrix.W)).map
      (fun v i => Frodo.Ietf.Sample p (BitVec.ofFin (v i))) = _
    rw [← Hybrid.inds_uniform w, Hybrid.inds_map _ _ (fun _ v => Frodo.Ietf.Sample p (BitVec.ofFin v))]
    apply congrArg (Hybrid.inds w)
    funext i
    have hs := SamplerLaw.sample_law p
    rw [SamplerLaw.uniformWord, PMF.map_comp] at hs
    exact hs
  unfold SeededEncryption.coins
  rw [PMF.map_comp]
  change (SHAKEMatrix.flat (SHAKEMatrix.Raw w)).map (readSlots p d ∘ SeededEncryption.bytesEquiv (2*w)) = _
  rw [← SHAKEMatrix.flat_equiv (SHAKEMatrix.packEquiv w), PMF.map_comp, hp, ← PMF.map_comp, ht]
  ext ys
  exact (reindexed_atom e (signedLaw p) ys).trans
    (reindexed_atom (Fintype.equivFin (slots p.n d)) (signedLaw p) ys).symm

/-- Direct ideal-byte oracle: on a fresh address select a uniform byte vector of the
specified length, then use IETF decoding to answer and cache its signed coefficient tuple. -/
def byteQuery (p : Profile) : (j : Domain ⊕ ℕ) → (profileOracle p).domain j →
    ((profileOracle p).range j → Cache (profileSeed p) (slots p.n) ℤ → PMF R) →
    Cache (profileSeed p) (slots p.n) ℤ → PMF R
  | .inr n, _, k, c => (PMF.uniformOfFintype (Fin (n+1))).bind (fun y => k y c)
  | .inl d, seed, k, c =>
    match c d seed with
    | some y => k y c
    | none => (SeededEncryption.coins (2 * Fintype.card (slots p.n d))).bind fun buf =>
      let y := readSlots p d buf
      k y (c.cacheQuery d seed y)

def byteTree (p : Profile) : Program (profileSeed p) (slots p.n) ℤ R →
    Cache (profileSeed p) (slots p.n) ℤ → PMF R
  | .pure r, _ => .pure r
  | .roll (.query j t) k, c => byteQuery p j t (fun y => byteTree p (k y)) c

theorem byteQuery_eq (p : Profile) (j : Domain ⊕ ℕ) (t : (profileOracle p).domain j)
    (k : (profileOracle p).range j → Cache (profileSeed p) (slots p.n) ℤ → PMF R) (c) :
    byteQuery p j t k c = runQuery (profileSeed p) (slots p.n) (signedLaw p) j t k c := by
  cases j with
  | inr _ => rfl
  | inl d =>
    simp only [byteQuery, runQuery]
    cases hc : c d t with
    | some _ => rfl
    | none =>
      let next := fun y => k y (c.cacheQuery d t y)
      change ((SeededEncryption.coins _).bind (next ∘ readSlots p d)) =
        (Hybrid.inds _ (fun _ => signedLaw p)).bind (next ∘ asSlots (slots p.n) d)
      exact (PMF.bind_map _ _ _).symm.trans
        ((congrArg (fun ν => ν.bind next) (ideal_buffer_law p d)).trans (PMF.bind_map _ _ _))

theorem byteTree_eq (p : Profile) (A : Program (profileSeed p) (slots p.n) ℤ R) (c) :
    byteTree p A c = runTree (profileSeed p) (slots p.n) (signedLaw p) A c := by
  induction A generalizing c with
  | pure _ => rfl
  | roll q k ih =>
    cases q with
    | query j t =>
      rw [byteTree, runTree, byteQuery_eq]
      exact congrArg (fun f => runQuery (profileSeed p) (slots p.n) (signedLaw p) j t f c)
        (funext (fun y => funext (fun cache => ih y cache)))

/-- Rényi change of law starting from the specified ideal-byte expansion experiment. -/
theorem frodo_ideal_bytes_substitution (p : Profile) (A : OracleComp (profileOracle p) Bool)
    (Q : PMF ℤ) (keys encryptions : ℕ)
    (caps : FreshCaps (profileSeed p) (slots p.n) A.run ∅ (frodoCaps keys encryptions))
    (a : ℝ) (ha : 1 < a) (ac : ∀ x, mass Q x = 0 → mass (signedLaw p) x = 0)
    (hm : Summable (fun x => mass Q x * (mass (signedLaw p) x / mass Q x) ^ a)) :
    ((byteTree p A.run ∅) (some true)).toReal ≤
      (((game (profileSeed p) (slots p.n) Q A) (some true)).toReal *
        Real.exp (((keys * (16*p.n) + encryptions * (16*p.n+64) : ℕ) : ℝ) *
          Renyi.fullDivergence (mass (signedLaw p)) (mass Q) a)) ^ (1 - 1/a) := by
  rw [byteTree_eq]
  exact frodo_substitution p A Q keys encryptions caps a ha ac hm

end
end Frodo.Security.AdaptiveNoise
