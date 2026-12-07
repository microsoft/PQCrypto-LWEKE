import SecurityProofs.Figure5.Profile
import SecurityProofs.Shared.JointROM
import SecurityProofs.AppendixC.USimulation

/-! # Section 7.3: Robustness (`SCFR-CCA`) and All Ten `[CDM24]` Binding Properties

Formalizes and proves all eleven robustness and binding claims from Section 7.3
(p. 27) of Glabush et al. (ePrint 2025/1861) directly on the concrete Figure 5
`saltedFO (pke p h) (wire p)` KEM for all twelve FrodoKEM / eFrodoKEM profiles
(including all six `eFrodoKEM` profiles with `saltBytes = 0` and all six salted
`FrodoKEM` profiles), in the random-oracle model for `(G₁, G₂, F)`:

- **Robustness (`[GMP22]`):** `scfr_cca_bound` (`SCFR-CCA` with adaptive
  decapsulation oracles for both keys `(sk₀, sk₁)` and ROM access to `G₁, G₂, F`).
- **Four positive `[CDM24]` binding theorems:**
  - `mal_bind_k_ct` & `leak_bind_k_ct` (`MAL-BIND-K-CT` ⇒ `LEAK-BIND-K-CT`)
  - `leak_bind_k_pk` (`LEAK-BIND-K-PK`, plus `mal_bind_k_pk_attack` proving
    why `MAL-BIND-K-PK` fails with probability `1`)
  - `leak_bind_k_ct_pk` (`LEAK-BIND-K,CT-PK`)
  - `leak_bind_k_pk_ct` (`LEAK-BIND-K,PK-CT`, also `MAL-BIND-K,PK-CT`)
- **Six negative `[CDM24]` binding counterexamples (explicit 0-query attacks):**
  - `hon_bind_ct_pk_attack`, `leak_bind_ct_pk_attack`, `mal_bind_ct_pk_attack`
  - `hon_bind_ct_k_attack`, `leak_bind_ct_k_attack`, `mal_bind_ct_k_attack`
  showing why every implicitly rejecting KEM (`Decaps` never returns `⊥`) breaks
  `X-BIND-CT-PK` and `X-BIND-CT-K` for all `X ∈ {HON, LEAK, MAL}` with
  probability `1 - O(2^{-8·secBytes})`.
-/
namespace Frodo.Security.Section73.RobustnessBinding
open Frodo Ietf Games OracleSpec OracleComp SimOracle Figure5Profile Figure5Wire
open Frodo.KEM (Profile)
open scoped Classical ENNReal BigOperators
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1200000

local instance bytesSampler (n : ℕ) : SelectableType (Bytes n) := STChallenge.finiteSampler _
local instance pairSampler (p : Profile) : SelectableType (Seed p × Field p) := STChallenge.finiteSampler _

/-- The three Figure 5 random oracles `(G₁, G₂, F)` for profile `p`. -/
abbrev HSpec (p : Profile) : OracleSpec HashIndex :=
  hashSpec (Field p) (Seed p) (Field p) (Field p)

local instance hspecSampler (p : Profile) (i : HashIndex) : SelectableType ((HSpec p).range i) := by
  cases i <;> exact STChallenge.finiteSampler _

/-- Concrete Figure 5 KEM (`saltedFO (pke p h) (wire p)`) for profile `p`. -/
abbrev kem (p : Profile) (h : Primitives) :=
  saltedFO (SS := Field p) (pke p h) (wire p)

/-- Stored secret-key tuple `(S, pk, fallback, pkh)` of Figure 5. -/
abbrev SK (p : Profile) := Algebraic.Mat p.d p.n 8 × Pub p × Field p × Field p

/-- Ciphertext `(body, salt)` of Figure 5 (with `Salt p = Bytes 0` for eFrodoKEM). -/
abbrev CT (p : Profile) := Body p × Salt p

/-- Helper: `Fintype.card (Field p) = 2^(8 * p.secBytes)`. -/
theorem card_field (p : Profile) : Fintype.card (Field p) = 2 ^ (8 * p.secBytes) := by
  have h1 : Fintype.card (Field p) = Fintype.card (Fin p.secBytes → Fin 256) :=
    Fintype.card_congr (SeededEncryption.bytesEquiv p.secBytes).symm
  rw [h1, Fintype.card_fun, Fintype.card_fin, Fintype.card_fin]
  have h256 : (256 : ℕ) = 2 ^ 8 := by norm_num
  rw [h256, ← pow_mul]

/-- Exact Figure 5 decapsulation output selector (`k` on accept, `s` on reject). -/
def decBranch (p : Profile) (h : Primitives) (sk : SK p) (ct : CT p) (rk : Seed p × Field p) : Field p :=
  let (S, pk, s, _) := sk
  let msg := (pke p h).decrypt S ct.1
  if ct.1 = (pke p h).encrypt pk msg rk.1 then rk.2 else s

/-! ### Part 1: Finite-List Lazy ROM with Exact Collision & Target-Hit Accounting -/

/-- Explicit finite-list cache for the three Figure 5 random oracles `(G₁, G₂, F)`. -/
structure Cache (p : Profile) where
  g1 : List (List Bool × Field p) := []
  g2 : List (List Bool × (Seed p × Field p)) := []
  f  : List (List Bool × Field p) := []

def Cache.lookupG1 {p : Profile} (c : Cache p) (x : List Bool) : Option (Field p) :=
  (c.g1.find? (fun e => decide (e.1 = x))).map Prod.snd

def Cache.lookupG2 {p : Profile} (c : Cache p) (x : List Bool) : Option (Seed p × Field p) :=
  (c.g2.find? (fun e => decide (e.1 = x))).map Prod.snd

def Cache.lookupF {p : Profile} (c : Cache p) (x : List Bool) : Option (Field p) :=
  (c.f.find? (fun e => decide (e.1 = x))).map Prod.snd

/-- Convert a finite list cache into a `QueryCache` for `HSpec p`. -/
def Cache.toQueryCache {p : Profile} (c : Cache p) : (HSpec p).QueryCache
  | .G₁, x => c.lookupG1 x
  | .G₂, x => c.lookupG2 x
  | .F,  x => c.lookupF x

/-- Execute a `PublicComp (HSpec p) α` with our explicit finite-list lazy ROM,
returning both the output and the final finite cache. -/
def runLazy {p : Profile} {α : Type} (c : Cache p) (prog : PublicComp (HSpec p) α) :
    ProbComp (α × Cache p) :=
  prog.construct' (C := fun _ => Cache p → ProbComp (α × Cache p))
    (fun a c => pure (a, c))
    (fun i => match i with
      | .inl n => fun x _ k c => (liftM (query (spec := unifSpec) n x) : ProbComp _) >>= fun y => k y c
      | .inr .G₁ => fun x _ k c =>
          match c.lookupG1 x with
          | some y => k y c
          | none => do
              let y ← Games.uniform (Field p)
              k y { c with g1 := (x, y) :: c.g1 }
      | .inr .G₂ => fun x _ k c =>
          match c.lookupG2 x with
          | some y => k y c
          | none => do
              let y ← Games.uniform (Seed p × Field p)
              k y { c with g2 := (x, y) :: c.g2 }
      | .inr .F => fun x _ k c =>
          match c.lookupF x with
          | some y => k y c
          | none => do
              let y ← Games.uniform (Field p)
              k y { c with f := (x, y) :: c.f })
    (fun _ => failure) c

private theorem cache_upd_g1 {p : Profile} (c : Cache p) (x : List Bool) (y : Field p) :
    ({ c with g1 := (x, y) :: c.g1 }).toQueryCache = c.toQueryCache.cacheQuery .G₁ x y := by
  funext j a
  cases j with
  | G₁ =>
    by_cases ha : a = x
    · subst ha; simp [Cache.toQueryCache, Cache.lookupG1]
    · rw [QueryCache.cacheQuery_apply_of_ne_input c.toQueryCache .G₁ y ha]
      simp [Cache.toQueryCache, Cache.lookupG1, Ne.symm ha]
  | G₂ =>
    exact (QueryCache.cacheQuery_apply_of_ne_index c.toQueryCache (i := .G₁) (i' := .G₂) x a y
      (by decide)).symm
  | F =>
    exact (QueryCache.cacheQuery_apply_of_ne_index c.toQueryCache (i := .G₁) (i' := .F) x a y
      (by decide)).symm

private theorem cache_upd_g2 {p : Profile} (c : Cache p) (x : List Bool) (y : Seed p × Field p) :
    ({ c with g2 := (x, y) :: c.g2 }).toQueryCache = c.toQueryCache.cacheQuery .G₂ x y := by
  funext j a
  cases j with
  | G₁ =>
    exact (QueryCache.cacheQuery_apply_of_ne_index c.toQueryCache (i := .G₂) (i' := .G₁) x a y
      (by decide)).symm
  | G₂ =>
    by_cases ha : a = x
    · subst ha; simp [Cache.toQueryCache, Cache.lookupG2]
    · rw [QueryCache.cacheQuery_apply_of_ne_input c.toQueryCache .G₂ y ha]
      simp [Cache.toQueryCache, Cache.lookupG2, Ne.symm ha]
  | F =>
    exact (QueryCache.cacheQuery_apply_of_ne_index c.toQueryCache (i := .G₂) (i' := .F) x a y
      (by decide)).symm

private theorem cache_upd_f {p : Profile} (c : Cache p) (x : List Bool) (y : Field p) :
    ({ c with f := (x, y) :: c.f }).toQueryCache = c.toQueryCache.cacheQuery .F x y := by
  funext j a
  cases j with
  | G₁ =>
    exact (QueryCache.cacheQuery_apply_of_ne_index c.toQueryCache (i := .F) (i' := .G₁) x a y
      (by decide)).symm
  | G₂ =>
    exact (QueryCache.cacheQuery_apply_of_ne_index c.toQueryCache (i := .F) (i' := .G₂) x a y
      (by decide)).symm
  | F =>
    by_cases ha : a = x
    · subst ha; simp [Cache.toQueryCache, Cache.lookupF]
    · rw [QueryCache.cacheQuery_apply_of_ne_input c.toQueryCache .F y ha]
      simp [Cache.toQueryCache, Cache.lookupF, Ne.symm ha]

/-- Exact equivalence between `runLazy` (first projection) and standard VCVio
`JointROM.close` (and hence `Games.runROM`). -/
theorem runLazy_eq_close {p : Profile} {α : Type} (c : Cache p) (prog : PublicComp (HSpec p) α) :
    evalDist (Prod.fst <$> runLazy c prog) = evalDist (JointROM.close c.toQueryCache prog) := by
  induction prog using OracleComp.inductionOn generalizing c with
  | pure a =>
    simp [runLazy, JointROM.close, OracleComp.construct']
  | failure =>
    simp [runLazy, JointROM.close, OracleComp.construct', StateT.run'_eq, StateT.run_failure']
  | query_bind i x k ih =>
    rcases i with n | h
    · cases x
      change evalDist (Prod.fst <$> ((liftM (query (spec := unifSpec) n ()) : ProbComp _) >>= fun y => runLazy c (k y))) =
        evalDist (JointROM.close c.toQueryCache (liftM (query (spec := PublicOracles (HSpec p)) (.inl n) ()) >>= k))
      rw [JointROM.private_step, map_bind, evalDist_bind, evalDist_bind]
      congr 1; funext y; exact ih y c
    · cases h with
      | G₁ =>
        cases hlook : c.lookupG1 x with
        | some y =>
          have hq : c.toQueryCache .G₁ x = some y := hlook
          change evalDist (Prod.fst <$> (match c.lookupG1 x with | some y => runLazy c (k y) | none => _)) =
            evalDist (JointROM.close c.toQueryCache (liftM (query (spec := PublicOracles (HSpec p)) (.inr .G₁) x) >>= k))
          rw [hlook, JointROM.hit_step c.toQueryCache .G₁ x y hq k]
          exact ih y c
        | none =>
          have hq : c.toQueryCache .G₁ x = none := hlook
          change evalDist (Prod.fst <$> (match c.lookupG1 x with | some y => _ | none => _)) =
            evalDist (JointROM.close c.toQueryCache (liftM (query (spec := PublicOracles (HSpec p)) (.inr .G₁) x) >>= k))
          rw [hlook, JointROM.miss_step c.toQueryCache .G₁ x hq k, map_bind, evalDist_bind, evalDist_bind]
          congr 1; funext y
          have h := ih y { c with g1 := (x, y) :: c.g1 }
          refine h.trans ?_
          exact congrArg (fun q => evalDist (JointROM.close q (k y))) (cache_upd_g1 c x y)
      | G₂ =>
        cases hlook : c.lookupG2 x with
        | some y =>
          have hq : c.toQueryCache .G₂ x = some y := hlook
          change evalDist (Prod.fst <$> (match c.lookupG2 x with | some y => runLazy c (k y) | none => _)) =
            evalDist (JointROM.close c.toQueryCache (liftM (query (spec := PublicOracles (HSpec p)) (.inr .G₂) x) >>= k))
          rw [hlook, JointROM.hit_step c.toQueryCache .G₂ x y hq k]
          exact ih y c
        | none =>
          have hq : c.toQueryCache .G₂ x = none := hlook
          change evalDist (Prod.fst <$> (match c.lookupG2 x with | some y => _ | none => _)) =
            evalDist (JointROM.close c.toQueryCache (liftM (query (spec := PublicOracles (HSpec p)) (.inr .G₂) x) >>= k))
          rw [hlook, JointROM.miss_step c.toQueryCache .G₂ x hq k, map_bind, evalDist_bind, evalDist_bind]
          congr 1; funext y
          have h := ih y { c with g2 := (x, y) :: c.g2 }
          refine h.trans ?_
          exact congrArg (fun q => evalDist (JointROM.close q (k y))) (cache_upd_g2 c x y)
      | F =>
        cases hlook : c.lookupF x with
        | some y =>
          have hq : c.toQueryCache .F x = some y := hlook
          change evalDist (Prod.fst <$> (match c.lookupF x with | some y => runLazy c (k y) | none => _)) =
            evalDist (JointROM.close c.toQueryCache (liftM (query (spec := PublicOracles (HSpec p)) (.inr .F) x) >>= k))
          rw [hlook, JointROM.hit_step c.toQueryCache .F x y hq k]
          exact ih y c
        | none =>
          have hq : c.toQueryCache .F x = none := hlook
          change evalDist (Prod.fst <$> (match c.lookupF x with | some y => _ | none => _)) =
            evalDist (JointROM.close c.toQueryCache (liftM (query (spec := PublicOracles (HSpec p)) (.inr .F) x) >>= k))
          rw [hlook, JointROM.miss_step c.toQueryCache .F x hq k, map_bind, evalDist_bind, evalDist_bind]
          congr 1; funext y
          have h := ih y { c with f := (x, y) :: c.f }
          refine h.trans ?_
          exact congrArg (fun q => evalDist (JointROM.close q (k y))) (cache_upd_f c x y)

/-- Query-counting weight functions for `G₁`, `G₂`, `F`. -/
def wG1 : ℕ ⊕ HashIndex → ℕ | .inr .G₁ => 1 | _ => 0
def wG2 : ℕ ⊕ HashIndex → ℕ | .inr .G₂ => 1 | _ => 0
def wF  : ℕ ⊕ HashIndex → ℕ | .inr .F  => 1 | _ => 0

/-- Bad event on a finite cache:
- `badF`: collision among distinct `F` inputs;
- `badAll (targets)`: collision in `G₁`, collision in `G₂`'s `k`-component,
  collision in `F`, OR a `G₂` output whose `k`-component lands in `targets`. -/
def listCollision {A B : Type} (l : List (A × B)) : Prop :=
  ∃ e₁ ∈ l, ∃ e₂ ∈ l, e₁.1 ≠ e₂.1 ∧ e₁.2 = e₂.2

def g2Bad {p : Profile} (targets : Finset (Field p)) (l : List (List Bool × (Seed p × Field p))) : Prop :=
  (∃ e₁ ∈ l, ∃ e₂ ∈ l, e₁.1 ≠ e₂.1 ∧ e₁.2.2 = e₂.2.2) ∨ (∃ e ∈ l, e.2.2 ∈ targets)

def badF {p : Profile} (c : Cache p) : Prop := listCollision c.f

def badAll {p : Profile} (targets : Finset (Field p)) (c : Cache p) : Prop :=
  listCollision c.g1 ∨ g2Bad targets c.g2 ∨ listCollision c.f

/-- Helper: real probability of an event `E` on a `ProbComp`. -/
def probE {α : Type} (d : ProbComp α) (E : α → Prop) : ℝ :=
  (probEvent d E).toReal

private theorem probE_le_one {α : Type} (d : ProbComp α) (E : α → Prop) : probE d E ≤ 1 := by
  unfold probE
  exact ENNReal.toReal_le_of_le_ofReal zero_le_one (by simp [probEvent_le_one])

private theorem pe_ne_top {α : Type} (d : ProbComp α) (E : α → Prop) : probEvent d E ≠ ⊤ :=
  ne_top_of_le_ne_top ENNReal.one_ne_top probEvent_le_one

private theorem po_ne_top {α : Type} (d : ProbComp α) (a : α) : probOutput d a ≠ ⊤ :=
  ne_top_of_le_ne_top ENNReal.one_ne_top probOutput_le_one

private theorem probE_pure_false {α : Type} (a : α) {E : α → Prop} (h : ¬ E a) :
    probE (pure a : ProbComp α) E = 0 := by
  unfold probE; simp [h]

private theorem probE_failure {α : Type} (E : α → Prop) :
    probE (failure : ProbComp α) E = 0 := by
  unfold probE; simp

private theorem probE_bind_le {α β : Type} [Fintype α] (d : ProbComp α) (k : α → ProbComp β)
    (E : β → Prop) (B : α → ℝ) (hB : ∀ a, probE (k a) E ≤ B a) :
    probE (d >>= k) E ≤ ∑ a : α, (probOutput d a).toReal * B a := by
  unfold probE
  rw [probEvent_bind_eq_tsum, tsum_fintype,
    ENNReal.toReal_sum (fun a _ => ENNReal.mul_ne_top (po_ne_top d a) (pe_ne_top (k a) E))]
  apply Finset.sum_le_sum; intro a _
  rw [ENNReal.toReal_mul]
  exact mul_le_mul_of_nonneg_left (hB a) ENNReal.toReal_nonneg

private theorem probE_uniform_bind_split {α β : Type} [Fintype α] [Nonempty α]
    (bad : Finset α) (k : α → ProbComp β) (E : β → Prop) {r : ℝ} (hr : 0 ≤ r)
    (hgood : ∀ a ∉ bad, probE (k a) E ≤ r) :
    probE (Games.uniform α >>= k) E ≤ (bad.card : ℝ) / Fintype.card α + r := by
  have h1 := probE_bind_le (Games.uniform α) k E
    (fun a => if a ∈ bad then 1 else r)
    (fun a => by by_cases ha : a ∈ bad <;> simp [ha, probE_le_one, hgood])
  refine h1.trans ?_
  have hunif : ∀ a : α, (probOutput (Games.uniform α) a).toReal = (Fintype.card α : ℝ)⁻¹ := fun a => by
    unfold Games.uniform
    rw [probOutput_uniformSelectFinset]
    simp
  simp_rw [hunif, ← Finset.mul_sum]
  have hsplit : (∑ a : α, if a ∈ bad then (1 : ℝ) else r) ≤ (bad.card : ℝ) + (Fintype.card α : ℝ) * r := by
    calc
      ∑ a : α, (if a ∈ bad then (1 : ℝ) else r)
          ≤ ∑ a : α, ((if a ∈ bad then (1 : ℝ) else 0) + r) := by
            apply Finset.sum_le_sum; intro a _; split_ifs <;> linarith
      _ = (bad.card : ℝ) + (Fintype.card α : ℝ) * r := by
            rw [Finset.sum_add_distrib, Finset.sum_boole, Finset.sum_const, Finset.card_univ, nsmul_eq_mul]
            simp
  have hpos : (0 : ℝ) < Fintype.card α := Nat.cast_pos.mpr Fintype.card_pos
  calc
    (Fintype.card α : ℝ)⁻¹ * ∑ a : α, (if a ∈ bad then (1 : ℝ) else r)
        ≤ (Fintype.card α : ℝ)⁻¹ * ((bad.card : ℝ) + (Fintype.card α : ℝ) * r) :=
          mul_le_mul_of_nonneg_left hsplit (inv_nonneg.mpr hpos.le)
    _ = (bad.card : ℝ) / Fintype.card α + r := by field_simp [hpos.ne']

private theorem probE_uniform_bind_const {α β : Type} [Fintype α] [Nonempty α]
    (k : α → ProbComp β) (E : β → Prop) {r : ℝ} (hr : 0 ≤ r)
    (hgood : ∀ a, probE (k a) E ≤ r) :
    probE (Games.uniform α >>= k) E ≤ r := by
  have hb := probE_uniform_bind_split (∅ : Finset α) k E hr (fun a _ => hgood a)
  simpa using hb

private theorem probE_uniform_pair_bind_split {S K β : Type} [Fintype S] [Nonempty S]
    [Fintype K] [Nonempty K] (bad : Finset K) (k : S × K → ProbComp β) (E : β → Prop)
    {r : ℝ} (hr : 0 ≤ r) (hgood : ∀ x : S × K, x.2 ∉ bad → probE (k x) E ≤ r) :
    probE (Games.uniform (S × K) >>= k) E ≤ (bad.card : ℝ) / Fintype.card K + r := by
  let badProd : Finset (S × K) := Finset.univ ×ˢ bad
  have hcard : (badProd.card : ℝ) / Fintype.card (S × K) = (bad.card : ℝ) / Fintype.card K := by
    rw [Finset.card_product, Finset.card_univ, Fintype.card_prod]
    push_cast
    have hs : (Fintype.card S : ℝ) ≠ 0 := Nat.cast_ne_zero.mpr Fintype.card_pos.ne'
    field_simp [hs]
  rw [← hcard]
  exact probE_uniform_bind_split badProd k E hr (fun x hx => hgood x (by simpa [badProd] using hx))

/-- Pure real arithmetic collision sum `q * (2c + q - 1) / 2`. -/
private def collSum (c q : ℕ) : ℝ := (q : ℝ) * (2 * (c : ℝ) + (q : ℝ) - 1) / 2

private theorem collSum_succ (c q : ℕ) :
    (c : ℝ) + collSum (c + 1) q = collSum c (q + 1) := by
  unfold collSum; push_cast; ring

private theorem collSum_zero_start (q : ℕ) : collSum 0 q = (Nat.choose q 2 : ℝ) := by
  unfold collSum
  rw [Nat.choose_two_right]
  have heven : 2 ∣ q * (q - 1) := (Nat.even_mul_pred_self q).two_dvd
  have hcast : ((q * (q - 1) / 2 : ℕ) : ℝ) = ((q * (q - 1) : ℕ) : ℝ) / 2 :=
    Nat.cast_div heven (by norm_num)
  rw [hcast]
  cases q with
  | zero => simp
  | succ m => push_cast; ring

private theorem collSum_nonneg (c q : ℕ) : 0 ≤ collSum c q := by
  cases q with
  | zero => simp [collSum]
  | succ m => unfold collSum; push_cast; nlinarith [Nat.cast_nonneg (α := ℝ) c, Nat.cast_nonneg (α := ℝ) m]

private theorem collSum_mono_c {c₁ c₂ : ℕ} (h : c₁ ≤ c₂) (q : ℕ) : collSum c₁ q ≤ collSum c₂ q := by
  unfold collSum
  have hc : (c₁ : ℝ) ≤ (c₂ : ℝ) := Nat.cast_le.mpr h
  nlinarith [Nat.cast_nonneg (α := ℝ) q]

/-- **Core Lazy-ROM Collision Lemma for `F` alone:**
Starting from a collision-free `F`-cache of size `c.f.length`, any program making
at most `qF` queries to `F` produces a collision in `c'.f` with probability at most
`collSum c.f.length qF / |Field p|` (equals `C(qF, 2) / |Field p|` from empty cache). -/
theorem lazy_badF_prob {p : Profile} {α : Type} (c : Cache p) (hc : ¬ badF c)
    (prog : PublicComp (HSpec p) α) (qF : ℕ) (hF : USimulation.Within wF prog qF) :
    probE (runLazy c prog) (fun r => badF r.2) ≤ collSum c.f.length qF / Fintype.card (Field p) := by
  induction prog using OracleComp.inductionOn generalizing c qF with
  | pure a =>
    rw [runLazy]; change probE (pure (a, c)) _ ≤ _
    rw [probE_pure_false (a, c) hc]
    exact div_nonneg (collSum_nonneg _ _) (Nat.cast_nonneg _)
  | failure =>
    rw [runLazy]; change probE (failure : ProbComp _) _ ≤ _
    rw [probE_failure]
    exact div_nonneg (collSum_nonneg _ _) (Nat.cast_nonneg _)
  | query_bind i x k ih =>
    rcases i with n | h
    · cases x
      change probE ((liftM (query (spec := unifSpec) n ()) : ProbComp _) >>= fun y => runLazy c (k y)) _ ≤ _
      have hb := probE_bind_le (liftM (query (spec := unifSpec) n ()) : ProbComp _)
        (fun y => runLazy c (k y)) (fun r => badF r.2)
        (fun _ => collSum c.f.length qF / Fintype.card (Field p))
        (fun y => ih y c hc qF (hF.2 y))
      refine hb.trans_eq ?_
      rw [← Finset.sum_mul]
      have hsum : (∑ y : Fin (n + 1), (probOutput (liftM (query (spec := unifSpec) n ()) : ProbComp _) y).toReal) = 1 := by
        simp only [probOutput_query, ENNReal.toReal_inv, ENNReal.toReal_natCast, Finset.sum_const,
          Finset.card_univ, Fintype.card_fin, nsmul_eq_mul]
        have hcard : Fintype.card (unifSpec.range n) = n + 1 := Fintype.card_fin (n + 1)
        rw [hcard]
        have hn : ((n + 1 : ℕ) : ℝ) ≠ 0 := Nat.cast_ne_zero.mpr (Nat.succ_ne_zero n)
        exact mul_inv_cancel₀ hn
      rw [hsum, one_mul]
    · cases h with
      | G₁ =>
        change probE (match c.lookupG1 x with | some y => runLazy c (k y) | none => _) _ ≤ _
        cases hlook : c.lookupG1 x with
        | some y => exact ih y c hc qF (hF.2 y)
        | none =>
          exact probE_uniform_bind_const
            (fun y => runLazy { c with g1 := (x, y) :: c.g1 } (k y))
            (fun r => badF r.2) (div_nonneg (collSum_nonneg _ _) (Nat.cast_nonneg _))
            (fun y => ih y { c with g1 := (x, y) :: c.g1 } hc qF (hF.2 y))
      | G₂ =>
        change probE (match c.lookupG2 x with | some y => runLazy c (k y) | none => _) _ ≤ _
        cases hlook : c.lookupG2 x with
        | some y => exact ih y c hc qF (hF.2 y)
        | none =>
          exact probE_uniform_bind_const
            (fun y => runLazy { c with g2 := (x, y) :: c.g2 } (k y))
            (fun r => badF r.2) (div_nonneg (collSum_nonneg _ _) (Nat.cast_nonneg _))
            (fun y => ih y { c with g2 := (x, y) :: c.g2 } hc qF (hF.2 y))
      | F =>
        have hq : 1 ≤ qF := hF.1
        obtain ⟨q', rfl⟩ := Nat.exists_eq_add_of_le' hq
        change probE (match c.lookupF x with | some y => runLazy c (k y) | none => _) _ ≤ _
        cases hlook : c.lookupF x with
        | some y =>
          have h1 := ih y c hc q' (hF.2 y)
          refine h1.trans ?_
          apply div_le_div_of_nonneg_right _ (Nat.cast_nonneg _)
          rw [← collSum_succ]
          have hmono := collSum_mono_c (Nat.le_succ c.f.length) q'
          linarith [Nat.cast_nonneg (α := ℝ) c.f.length]
        | none =>
          let used : Finset (Field p) := (c.f.map Prod.snd).toFinset
          have hcard : used.card ≤ c.f.length := by
            calc used.card ≤ (c.f.map Prod.snd).length := List.toFinset_card_le _
              _ = c.f.length := List.length_map ..
          have hfresh : ∀ y ∉ used, ¬ badF { c with f := (x, y) :: c.f } := by
            intro y hy hbad
            obtain ⟨e₁, he₁, e₂, he₂, hne, heq⟩ := hbad
            rcases List.mem_cons.mp he₁ with rfl | h1 <;> rcases List.mem_cons.mp he₂ with rfl | h2
            · exact hne rfl
            · exact hy (List.mem_toFinset.mpr (List.mem_map.mpr ⟨e₂, h2, heq.symm⟩))
            · exact hy (List.mem_toFinset.mpr (List.mem_map.mpr ⟨e₁, h1, heq⟩))
            · exact hc ⟨e₁, h1, e₂, h2, hne, heq⟩
          have hb := probE_uniform_bind_split used
            (fun y => runLazy { c with f := (x, y) :: c.f } (k y))
            (fun r => badF r.2) (div_nonneg (collSum_nonneg _ _) (Nat.cast_nonneg _))
            (fun y hy => ih y { c with f := (x, y) :: c.f } (hfresh y hy) q' (hF.2 y))
          refine hb.trans ?_
          have hcR : (used.card : ℝ) ≤ (c.f.length : ℝ) := Nat.cast_le.mpr hcard
          have hpos : (0 : ℝ) ≤ Fintype.card (Field p) := Nat.cast_nonneg _
          have hlen : ({ c with f := (x, default) :: c.f }.f).length = c.f.length + 1 := rfl
          calc
            (used.card : ℝ) / Fintype.card (Field p) + collSum (c.f.length + 1) q' / Fintype.card (Field p)
                ≤ (c.f.length : ℝ) / Fintype.card (Field p) + collSum (c.f.length + 1) q' / Fintype.card (Field p) :=
                  add_le_add_left (div_le_div_of_nonneg_right hcR hpos) _
            _ = ((c.f.length : ℝ) + collSum (c.f.length + 1) q') / Fintype.card (Field p) := (add_div ..).symm
            _ = collSum c.f.length (q' + 1) / Fintype.card (Field p) := by rw [collSum_succ]

/-- **Core Joint Lazy-ROM Collision & Target-Hit Lemma for `(G₁, G₂, F)`:**
Starting from a clean cache `c`, any program making at most `(q1, q2, qF)` queries
to `(G₁, G₂, F)` triggers `badAll targets` (collision in `G₁`, `k`-collision in `G₂`,
collision in `F`, or any `G₂`-output `k ∈ targets`) with probability at most
`(collSum c.g1.length q1 + collSum c.g2.length q2 + q2 * targets.card + collSum c.f.length qF) / |Field p|`. -/
theorem lazy_badAll_prob {p : Profile} {α : Type} (targets : Finset (Field p))
    (c : Cache p) (hc : ¬ badAll targets c)
    (prog : PublicComp (HSpec p) α) (q1 q2 qF : ℕ)
    (h1 : USimulation.Within wG1 prog q1) (h2 : USimulation.Within wG2 prog q2)
    (hF : USimulation.Within wF prog qF) :
    probE (runLazy c prog) (fun r => badAll targets r.2) ≤
      (collSum c.g1.length q1 + collSum c.g2.length q2 + (q2 : ℝ) * targets.card + collSum c.f.length qF) /
        Fintype.card (Field p) := by
  induction prog using OracleComp.inductionOn generalizing c q1 q2 qF with
  | pure a =>
    rw [runLazy]; change probE (pure (a, c)) _ ≤ _
    rw [probE_pure_false (a, c) hc]
    have hnum : 0 ≤ collSum c.g1.length q1 + collSum c.g2.length q2 + (q2 : ℝ) * targets.card + collSum c.f.length qF := by
      have h1 := collSum_nonneg c.g1.length q1
      have h2 := collSum_nonneg c.g2.length q2
      have h3 := collSum_nonneg c.f.length qF
      have h4 : (0 : ℝ) ≤ (q2 : ℝ) * targets.card := mul_nonneg (Nat.cast_nonneg _) (Nat.cast_nonneg _)
      linarith
    exact div_nonneg hnum (Nat.cast_nonneg _)
  | failure =>
    rw [runLazy]; change probE (failure : ProbComp _) _ ≤ _
    rw [probE_failure]
    have hnum : 0 ≤ collSum c.g1.length q1 + collSum c.g2.length q2 + (q2 : ℝ) * targets.card + collSum c.f.length qF := by
      have h1 := collSum_nonneg c.g1.length q1
      have h2 := collSum_nonneg c.g2.length q2
      have h3 := collSum_nonneg c.f.length qF
      have h4 : (0 : ℝ) ≤ (q2 : ℝ) * targets.card := mul_nonneg (Nat.cast_nonneg _) (Nat.cast_nonneg _)
      linarith
    exact div_nonneg hnum (Nat.cast_nonneg _)
  | query_bind i x k ih =>
    have hbound0 (c' : Cache p) (a b d : ℕ) :
        0 ≤ (collSum c'.g1.length a + collSum c'.g2.length b + (b : ℝ) * targets.card + collSum c'.f.length d) /
          Fintype.card (Field p) := by
      have hnum : 0 ≤ collSum c'.g1.length a + collSum c'.g2.length b + (b : ℝ) * targets.card + collSum c'.f.length d := by
        have h1 := collSum_nonneg c'.g1.length a
        have h2 := collSum_nonneg c'.g2.length b
        have h3 := collSum_nonneg c'.f.length d
        have h4 : (0 : ℝ) ≤ (b : ℝ) * targets.card := mul_nonneg (Nat.cast_nonneg _) (Nat.cast_nonneg _)
        linarith
      exact div_nonneg hnum (Nat.cast_nonneg _)
    rcases i with n | h
    · cases x
      change probE ((liftM (query (spec := unifSpec) n ()) : ProbComp _) >>= fun y => runLazy c (k y)) _ ≤ _
      have hb := probE_bind_le (liftM (query (spec := unifSpec) n ()) : ProbComp _)
        (fun y => runLazy c (k y)) (fun r => badAll targets r.2)
        (fun _ => (collSum c.g1.length q1 + collSum c.g2.length q2 + (q2 : ℝ) * targets.card + collSum c.f.length qF) /
          Fintype.card (Field p))
        (fun y => ih y c hc q1 q2 qF (h1.2 y) (h2.2 y) (hF.2 y))
      refine hb.trans_eq ?_
      rw [← Finset.sum_mul]
      have hsum : (∑ y : Fin (n + 1), (probOutput (liftM (query (spec := unifSpec) n ()) : ProbComp _) y).toReal) = 1 := by
        simp only [probOutput_query, ENNReal.toReal_inv, ENNReal.toReal_natCast, Finset.sum_const,
          Finset.card_univ, Fintype.card_fin, nsmul_eq_mul]
        have hcard : Fintype.card (unifSpec.range n) = n + 1 := Fintype.card_fin (n + 1)
        rw [hcard]
        have hn : ((n + 1 : ℕ) : ℝ) ≠ 0 := Nat.cast_ne_zero.mpr (Nat.succ_ne_zero n)
        exact mul_inv_cancel₀ hn
      rw [hsum, one_mul]
    · cases h with
      | G₁ =>
        obtain ⟨q1', rfl⟩ := Nat.exists_eq_succ_of_ne_zero (by have := h1.1; dsimp [wG1] at this; omega : q1 ≠ 0)
        change probE (match c.lookupG1 x with | some y => runLazy c (k y) | none => _) _ ≤ _
        cases hlook : c.lookupG1 x with
        | some y =>
          refine (ih y c hc q1' q2 qF (h1.2 y) (h2.2 y) (hF.2 y)).trans ?_
          apply div_le_div_of_nonneg_right _ (Nat.cast_nonneg _)
          rw [← collSum_succ]
          have hmono := collSum_mono_c (Nat.le_succ c.g1.length) q1'
          linarith [Nat.cast_nonneg (α := ℝ) c.g1.length]
        | none =>
          let used : Finset (Field p) := (c.g1.map Prod.snd).toFinset
          have hcard : used.card ≤ c.g1.length :=
            (List.toFinset_card_le _).trans_eq (List.length_map ..)
          have hfresh : ∀ y ∉ used, ¬ badAll targets { c with g1 := (x, y) :: c.g1 } := by
            intro y hy hbad
            rcases hbad with hcol | hg2 | hf
            · obtain ⟨e₁, he₁, e₂, he₂, hne, heq⟩ := hcol
              rcases List.mem_cons.mp he₁ with rfl | h1m <;> rcases List.mem_cons.mp he₂ with rfl | h2m
              · exact hne rfl
              · exact hy (List.mem_toFinset.mpr (List.mem_map.mpr ⟨e₂, h2m, heq.symm⟩))
              · exact hy (List.mem_toFinset.mpr (List.mem_map.mpr ⟨e₁, h1m, heq⟩))
              · exact hc (Or.inl ⟨e₁, h1m, e₂, h2m, hne, heq⟩)
            · exact hc (Or.inr (Or.inl hg2))
            · exact hc (Or.inr (Or.inr hf))
          have hb := probE_uniform_bind_split used
            (fun y => runLazy { c with g1 := (x, y) :: c.g1 } (k y))
            (fun r => badAll targets r.2) (hbound0 { c with g1 := (x, default) :: c.g1 } q1' q2 qF)
            (fun y hy => ih y { c with g1 := (x, y) :: c.g1 } (hfresh y hy) q1' q2 qF (h1.2 y) (h2.2 y) (hF.2 y))
          refine hb.trans ?_
          have hcR : (used.card : ℝ) ≤ (c.g1.length : ℝ) := Nat.cast_le.mpr hcard
          have hpos : (0 : ℝ) ≤ Fintype.card (Field p) := Nat.cast_nonneg _
          calc
            (used.card : ℝ) / Fintype.card (Field p) + _
                ≤ (c.g1.length : ℝ) / Fintype.card (Field p) + _ :=
                  add_le_add_left (div_le_div_of_nonneg_right hcR hpos) _
            _ = _ := by
                  rw [← add_div]; congr 1
                  have hs := collSum_succ c.g1.length q1'
                  change (c.g1.length : ℝ) + (collSum (c.g1.length + 1) q1' + collSum c.g2.length q2 +
                    (q2 : ℝ) * targets.card + collSum c.f.length qF) = _
                  linarith
      | G₂ =>
        obtain ⟨q2', rfl⟩ := Nat.exists_eq_succ_of_ne_zero (by have := h2.1; dsimp [wG2] at this; omega : q2 ≠ 0)
        change probE (match c.lookupG2 x with | some y => runLazy c (k y) | none => _) _ ≤ _
        cases hlook : c.lookupG2 x with
        | some y =>
          refine (ih y c hc q1 q2' qF (h1.2 y) (h2.2 y) (hF.2 y)).trans ?_
          apply div_le_div_of_nonneg_right _ (Nat.cast_nonneg _)
          have hs := collSum_succ c.g2.length q2'
          have hmono := collSum_mono_c (Nat.le_succ c.g2.length) q2'
          have hcast : ((q2'.succ : ℕ) : ℝ) = (q2' : ℝ) + 1 := Nat.cast_succ q2'
          rw [hcast]
          linarith [Nat.cast_nonneg (α := ℝ) c.g2.length, Nat.cast_nonneg (α := ℝ) targets.card]
        | none =>
          let used : Finset (Field p) := (c.g2.map (fun e => e.2.2)).toFinset ∪ targets
          have hcard : used.card ≤ c.g2.length + targets.card := by
            calc
              used.card ≤ (c.g2.map (fun e => e.2.2)).toFinset.card + targets.card := Finset.card_union_le ..
              _ ≤ (c.g2.map (fun e => e.2.2)).length + targets.card := Nat.add_le_add_right (List.toFinset_card_le _) _
              _ = c.g2.length + targets.card := by rw [List.length_map]
          have hfresh : ∀ y : Seed p × Field p, y.2 ∉ used → ¬ badAll targets { c with g2 := (x, y) :: c.g2 } := by
            intro y hy hbad
            rcases hbad with hg1 | (hcol | hhit) | hf
            · exact hc (Or.inl hg1)
            · obtain ⟨e₁, he₁, e₂, he₂, hne, heq⟩ := hcol
              rcases List.mem_cons.mp he₁ with rfl | h1m <;> rcases List.mem_cons.mp he₂ with rfl | h2m
              · exact hne rfl
              · exact hy (Finset.mem_union_left _ (List.mem_toFinset.mpr (List.mem_map.mpr ⟨e₂, h2m, heq.symm⟩)))
              · exact hy (Finset.mem_union_left _ (List.mem_toFinset.mpr (List.mem_map.mpr ⟨e₁, h1m, heq⟩)))
              · exact hc (Or.inr (Or.inl (Or.inl ⟨e₁, h1m, e₂, h2m, hne, heq⟩)))
            · obtain ⟨e, he, hmem⟩ := hhit
              rcases List.mem_cons.mp he with rfl | hm
              · exact hy (Finset.mem_union_right _ hmem)
              · exact hc (Or.inr (Or.inl (Or.inr ⟨e, hm, hmem⟩)))
            · exact hc (Or.inr (Or.inr hf))
          have hb := probE_uniform_pair_bind_split used
            (fun y => runLazy { c with g2 := (x, y) :: c.g2 } (k y))
            (fun r => badAll targets r.2) (hbound0 { c with g2 := (x, default) :: c.g2 } q1 q2' qF)
            (fun y hy => ih y { c with g2 := (x, y) :: c.g2 } (hfresh y hy) q1 q2' qF (h1.2 y) (h2.2 y) (hF.2 y))
          refine hb.trans ?_
          have hcR : (used.card : ℝ) ≤ (c.g2.length : ℝ) + (targets.card : ℝ) := by exact_mod_cast hcard
          have hpos : (0 : ℝ) ≤ Fintype.card (Field p) := Nat.cast_nonneg _
          calc
            (used.card : ℝ) / Fintype.card (Field p) + _
                ≤ ((c.g2.length : ℝ) + (targets.card : ℝ)) / Fintype.card (Field p) + _ :=
                  add_le_add_left (div_le_div_of_nonneg_right hcR hpos) _
            _ = _ := by
                  rw [← add_div]; congr 1
                  have hs := collSum_succ c.g2.length q2'
                  have hcast : ((q2'.succ : ℕ) : ℝ) = (q2' : ℝ) + 1 := Nat.cast_succ q2'
                  change ((c.g2.length : ℝ) + targets.card) +
                    (collSum c.g1.length q1 + collSum (c.g2.length + 1) q2' +
                      (q2' : ℝ) * targets.card + collSum c.f.length qF) = _
                  rw [hcast]; linarith
      | F =>
        obtain ⟨qF', rfl⟩ := Nat.exists_eq_succ_of_ne_zero (by have := hF.1; dsimp [wF] at this; omega : qF ≠ 0)
        change probE (match c.lookupF x with | some y => runLazy c (k y) | none => _) _ ≤ _
        cases hlook : c.lookupF x with
        | some y =>
          refine (ih y c hc q1 q2 qF' (h1.2 y) (h2.2 y) (hF.2 y)).trans ?_
          apply div_le_div_of_nonneg_right _ (Nat.cast_nonneg _)
          have hs := collSum_succ c.f.length qF'
          have hmono := collSum_mono_c (Nat.le_succ c.f.length) qF'
          linarith [Nat.cast_nonneg (α := ℝ) c.f.length]
        | none =>
          let used : Finset (Field p) := (c.f.map Prod.snd).toFinset
          have hcard : used.card ≤ c.f.length :=
            (List.toFinset_card_le _).trans_eq (List.length_map ..)
          have hfresh : ∀ y ∉ used, ¬ badAll targets { c with f := (x, y) :: c.f } := by
            intro y hy hbad
            rcases hbad with hg1 | hg2 | hcol
            · exact hc (Or.inl hg1)
            · exact hc (Or.inr (Or.inl hg2))
            · obtain ⟨e₁, he₁, e₂, he₂, hne, heq⟩ := hcol
              rcases List.mem_cons.mp he₁ with rfl | h1m <;> rcases List.mem_cons.mp he₂ with rfl | h2m
              · exact hne rfl
              · exact hy (List.mem_toFinset.mpr (List.mem_map.mpr ⟨e₂, h2m, heq.symm⟩))
              · exact hy (List.mem_toFinset.mpr (List.mem_map.mpr ⟨e₁, h1m, heq⟩))
              · exact hc (Or.inr (Or.inr ⟨e₁, h1m, e₂, h2m, hne, heq⟩))
          have hb := probE_uniform_bind_split used
            (fun y => runLazy { c with f := (x, y) :: c.f } (k y))
            (fun r => badAll targets r.2) (hbound0 { c with f := (x, default) :: c.f } q1 q2 qF')
            (fun y hy => ih y { c with f := (x, y) :: c.f } (hfresh y hy) q1 q2 qF' (h1.2 y) (h2.2 y) (hF.2 y))
          refine hb.trans ?_
          have hcR : (used.card : ℝ) ≤ (c.f.length : ℝ) := Nat.cast_le.mpr hcard
          have hpos : (0 : ℝ) ≤ Fintype.card (Field p) := Nat.cast_nonneg _
          calc
            (used.card : ℝ) / Fintype.card (Field p) + _
                ≤ (c.f.length : ℝ) / Fintype.card (Field p) + _ :=
                  add_le_add_left (div_le_div_of_nonneg_right hcR hpos) _
            _ = _ := by
                  rw [← add_div]; congr 1
                  have hs := collSum_succ c.f.length qF'
                  change (c.f.length : ℝ) + (collSum c.g1.length q1 + collSum c.g2.length q2 +
                    (q2 : ℝ) * targets.card + collSum (c.f.length + 1) qF') = _
                  linarith

/-- Helper: every query answered by `runLazy` is recorded in the final cache. -/
private theorem runLazy_mono_g1 {p : Profile} {α : Type} (c : Cache p) (prog : PublicComp (HSpec p) α)
    (e : List Bool × Field p) (he : e ∈ c.g1) (r : α × Cache p) (hr : r ∈ (runLazy c prog).support) :
    e ∈ r.2.g1 := by
  induction prog using OracleComp.inductionOn generalizing c with
  | pure a => simp [runLazy, OracleComp.construct'] at hr; rcases hr with ⟨_, rfl⟩; exact he
  | failure => simp [runLazy, OracleComp.construct'] at hr
  | query_bind i x k ih =>
    rcases i with n | h
    · cases x
      change r ∈ ((liftM (query (spec := unifSpec) n ()) : ProbComp _) >>= fun y => runLazy c (k y)).support at hr
      obtain ⟨y, _, hy⟩ := (mem_support_bind_iff ..).mp hr
      change r ∈ (runLazy c (k y)).support at hy
      exact ih y c he hy
    · cases h with
      | G₁ =>
        change r ∈ (match c.lookupG1 x with | some y => runLazy c (k y) | none => _).support at hr
        cases hlook : c.lookupG1 x with
        | some y => rw [hlook] at hr; exact ih y c he hr
        | none =>
          rw [hlook] at hr; dsimp only at hr
          obtain ⟨y, _, hy⟩ := (mem_support_bind_iff ..).mp hr
          exact ih y _ (List.mem_cons_of_mem _ he) hy
      | G₂ =>
        change r ∈ (match c.lookupG2 x with | some y => runLazy c (k y) | none => _).support at hr
        cases hlook : c.lookupG2 x with
        | some y => rw [hlook] at hr; exact ih y c he hr
        | none =>
          rw [hlook] at hr; dsimp only at hr
          obtain ⟨y, _, hy⟩ := (mem_support_bind_iff ..).mp hr
          exact ih y { c with g2 := (x, y) :: c.g2 } he hy
      | F =>
        change r ∈ (match c.lookupF x with | some y => runLazy c (k y) | none => _).support at hr
        cases hlook : c.lookupF x with
        | some y => rw [hlook] at hr; exact ih y c he hr
        | none =>
          rw [hlook] at hr; dsimp only at hr
          obtain ⟨y, _, hy⟩ := (mem_support_bind_iff ..).mp hr
          exact ih y { c with f := (x, y) :: c.f } he hy

private theorem runLazy_mono_g2 {p : Profile} {α : Type} (c : Cache p) (prog : PublicComp (HSpec p) α)
    (e : List Bool × (Seed p × Field p)) (he : e ∈ c.g2) (r : α × Cache p) (hr : r ∈ (runLazy c prog).support) :
    e ∈ r.2.g2 := by
  induction prog using OracleComp.inductionOn generalizing c with
  | pure a => simp [runLazy, OracleComp.construct'] at hr; rcases hr with ⟨_, rfl⟩; exact he
  | failure => simp [runLazy, OracleComp.construct'] at hr
  | query_bind i x k ih =>
    rcases i with n | h
    · cases x
      change r ∈ ((liftM (query (spec := unifSpec) n ()) : ProbComp _) >>= fun y => runLazy c (k y)).support at hr
      obtain ⟨y, _, hy⟩ := (mem_support_bind_iff ..).mp hr
      change r ∈ (runLazy c (k y)).support at hy
      exact ih y c he hy
    · cases h with
      | G₁ =>
        change r ∈ (match c.lookupG1 x with | some y => runLazy c (k y) | none => _).support at hr
        cases hlook : c.lookupG1 x with
        | some y => rw [hlook] at hr; exact ih y c he hr
        | none =>
          rw [hlook] at hr; dsimp only at hr
          obtain ⟨y, _, hy⟩ := (mem_support_bind_iff ..).mp hr
          exact ih y { c with g1 := (x, y) :: c.g1 } he hy
      | G₂ =>
        change r ∈ (match c.lookupG2 x with | some y => runLazy c (k y) | none => _).support at hr
        cases hlook : c.lookupG2 x with
        | some y => rw [hlook] at hr; exact ih y c he hr
        | none =>
          rw [hlook] at hr; dsimp only at hr
          obtain ⟨y, _, hy⟩ := (mem_support_bind_iff ..).mp hr
          exact ih y { c with g2 := (x, y) :: c.g2 } (List.mem_cons_of_mem _ he) hy
      | F =>
        change r ∈ (match c.lookupF x with | some y => runLazy c (k y) | none => _).support at hr
        cases hlook : c.lookupF x with
        | some y => rw [hlook] at hr; exact ih y c he hr
        | none =>
          rw [hlook] at hr; dsimp only at hr
          obtain ⟨y, _, hy⟩ := (mem_support_bind_iff ..).mp hr
          exact ih y { c with f := (x, y) :: c.f } he hy

private theorem runLazy_mono_f {p : Profile} {α : Type} (c : Cache p) (prog : PublicComp (HSpec p) α)
    (e : List Bool × Field p) (he : e ∈ c.f) (r : α × Cache p) (hr : r ∈ (runLazy c prog).support) :
    e ∈ r.2.f := by
  induction prog using OracleComp.inductionOn generalizing c with
  | pure a => simp [runLazy, OracleComp.construct'] at hr; rcases hr with ⟨_, rfl⟩; exact he
  | failure => simp [runLazy, OracleComp.construct'] at hr
  | query_bind i x k ih =>
    rcases i with n | h
    · cases x
      change r ∈ ((liftM (query (spec := unifSpec) n ()) : ProbComp _) >>= fun y => runLazy c (k y)).support at hr
      obtain ⟨y, _, hy⟩ := (mem_support_bind_iff ..).mp hr
      change r ∈ (runLazy c (k y)).support at hy
      exact ih y c he hy
    · cases h with
      | G₁ =>
        change r ∈ (match c.lookupG1 x with | some y => runLazy c (k y) | none => _).support at hr
        cases hlook : c.lookupG1 x with
        | some y => rw [hlook] at hr; exact ih y c he hr
        | none =>
          rw [hlook] at hr; dsimp only at hr
          obtain ⟨y, _, hy⟩ := (mem_support_bind_iff ..).mp hr
          exact ih y { c with g1 := (x, y) :: c.g1 } he hy
      | G₂ =>
        change r ∈ (match c.lookupG2 x with | some y => runLazy c (k y) | none => _).support at hr
        cases hlook : c.lookupG2 x with
        | some y => rw [hlook] at hr; exact ih y c he hr
        | none =>
          rw [hlook] at hr; dsimp only at hr
          obtain ⟨y, _, hy⟩ := (mem_support_bind_iff ..).mp hr
          exact ih y { c with g2 := (x, y) :: c.g2 } he hy
      | F =>
        change r ∈ (match c.lookupF x with | some y => runLazy c (k y) | none => _).support at hr
        cases hlook : c.lookupF x with
        | some y => rw [hlook] at hr; exact ih y c he hr
        | none =>
          rw [hlook] at hr; dsimp only at hr
          obtain ⟨y, _, hy⟩ := (mem_support_bind_iff ..).mp hr
          exact ih y { c with f := (x, y) :: c.f } (List.mem_cons_of_mem _ he) hy

private theorem runLazy_bind {p : Profile} {α β : Type} (c : Cache p)
    (m : PublicComp (HSpec p) α) (f : α → PublicComp (HSpec p) β) :
    runLazy c (m >>= f) = runLazy c m >>= fun r => runLazy r.2 (f r.1) := by
  induction m using OracleComp.inductionOn generalizing c with
  | pure a => simp [runLazy, OracleComp.construct']
  | failure => simp [runLazy, OracleComp.construct']
  | query_bind i x k ih =>
    rcases i with n | h
    · cases x
      change ((liftM (query (spec := unifSpec) n ()) : ProbComp _) >>= fun y => runLazy c (k y >>= f)) =
        (((liftM (query (spec := unifSpec) n ()) : ProbComp _) >>= fun y => runLazy c (k y)) >>= fun r => runLazy r.2 (f r.1))
      rw [bind_assoc]; congr 1; funext y; exact ih y c
    · cases h with
      | G₁ =>
        change (match c.lookupG1 x with | some y => runLazy c (k y >>= f) | none => _) =
          (match c.lookupG1 x with | some y => runLazy c (k y) | none => _) >>= fun r => runLazy r.2 (f r.1)
        cases hlook : c.lookupG1 x with
        | some y => exact ih y c
        | none => dsimp only; rw [bind_assoc]; congr 1; funext y; exact ih y _
      | G₂ =>
        change (match c.lookupG2 x with | some y => runLazy c (k y >>= f) | none => _) =
          (match c.lookupG2 x with | some y => runLazy c (k y) | none => _) >>= fun r => runLazy r.2 (f r.1)
        cases hlook : c.lookupG2 x with
        | some y => exact ih y c
        | none => dsimp only; rw [bind_assoc]; congr 1; funext y; exact ih y _
      | F =>
        change (match c.lookupF x with | some y => runLazy c (k y >>= f) | none => _) =
          (match c.lookupF x with | some y => runLazy c (k y) | none => _) >>= fun r => runLazy r.2 (f r.1)
        cases hlook : c.lookupF x with
        | some y => exact ih y c
        | none => dsimp only; rw [bind_assoc]; congr 1; funext y; exact ih y _

private theorem lookup_mem {A B : Type} [DecidableEq A] {l : List (A × B)} {x : A} {y : B}
    (h : (l.find? (fun e => decide (e.1 = x))).map Prod.snd = some y) : (x, y) ∈ l := by
  cases hf : l.find? (fun e => decide (e.1 = x)) with
  | none => simp [hf] at h
  | some e =>
    simp [hf] at h
    have hm := List.mem_of_find?_eq_some hf
    have hp := List.find?_some (p := fun e : A × B => decide (e.1 = x)) hf
    have heq : e.1 = x := of_decide_eq_true hp
    rcases e with ⟨a, b⟩
    dsimp only at heq h; subst heq; subst h; exact hm

private theorem hquery_g1_mem {p : Profile} (c : Cache p) (x : List Bool) (r : Field p × Cache p)
    (hr : r ∈ (runLazy c (hquery (D := Field p) (R := Seed p) (K := Field p) (SS := Field p) .G₁ x)).support) :
    (x, r.1) ∈ r.2.g1 := by
  change r ∈ (match c.lookupG1 x with | some y => pure (y, c) | none => Games.uniform (Field p) >>= fun y => pure (y, { c with g1 := (x, y) :: c.g1 })).support at hr
  cases hlook : c.lookupG1 x with
  | some y =>
    rw [hlook] at hr; simp at hr; rcases hr with ⟨rfl, rfl⟩
    unfold Cache.lookupG1 at hlook; exact lookup_mem hlook
  | none =>
    rw [hlook] at hr; dsimp only at hr
    obtain ⟨y, _, hy⟩ := (mem_support_bind_iff ..).mp hr
    simp at hy; rcases hy with ⟨rfl, rfl⟩; simp

private theorem hquery_g2_mem {p : Profile} (c : Cache p) (x : List Bool) (r : (Seed p × Field p) × Cache p)
    (hr : r ∈ (runLazy c (hquery (D := Field p) (R := Seed p) (K := Field p) (SS := Field p) .G₂ x)).support) :
    (x, r.1) ∈ r.2.g2 := by
  change r ∈ (match c.lookupG2 x with | some y => pure (y, c) | none => Games.uniform (Seed p × Field p) >>= fun y => pure (y, { c with g2 := (x, y) :: c.g2 })).support at hr
  cases hlook : c.lookupG2 x with
  | some y =>
    rw [hlook] at hr; simp at hr; rcases hr with ⟨rfl, rfl⟩
    unfold Cache.lookupG2 at hlook; exact lookup_mem hlook
  | none =>
    rw [hlook] at hr; dsimp only at hr
    obtain ⟨y, _, hy⟩ := (mem_support_bind_iff ..).mp hr
    simp at hy; rcases hy with ⟨rfl, rfl⟩; simp

private theorem hquery_f_mem {p : Profile} (c : Cache p) (x : List Bool) (r : Field p × Cache p)
    (hr : r ∈ (runLazy c (hquery (D := Field p) (R := Seed p) (K := Field p) (SS := Field p) .F x)).support) :
    (x, r.1) ∈ r.2.f := by
  change r ∈ (match c.lookupF x with | some y => pure (y, c) | none => Games.uniform (Field p) >>= fun y => pure (y, { c with f := (x, y) :: c.f })).support at hr
  cases hlook : c.lookupF x with
  | some y =>
    rw [hlook] at hr; simp at hr; rcases hr with ⟨rfl, rfl⟩
    unfold Cache.lookupF at hlook; exact lookup_mem hlook
  | none =>
    rw [hlook] at hr; dsimp only at hr
    obtain ⟨y, _, hy⟩ := (mem_support_bind_iff ..).mp hr
    simp at hy; rcases hy with ⟨rfl, rfl⟩; simp

/-- Every call to `sfoDecAt` records `(g2Addr, (r, k))` in `c'.g2` and
`(fAddr, K)` in `c'.f` where `fAddr = body ++ salt ++ field (decBranch ...)`. -/
private theorem sfoDecAt_mem_cache {p : Profile} (h : Primitives) (c : Cache p) (sk : SK p) (ct : CT p)
    (r : Field p × Cache p) (hr : r ∈ (runLazy c (sfoDecAt (SS := Field p) (pke p h) (wire p) sk ct)).support) :
    ∃ rk : Seed p × Field p,
      ((wire p).digest sk.2.2.2 ++ (wire p).msg ((pke p h).decrypt sk.1 ct.1) ++ (wire p).salt ct.2, rk) ∈ r.2.g2 ∧
      ((wire p).ct ct.1 ++ (wire p).salt ct.2 ++ field (decBranch p h sk ct rk), r.1) ∈ r.2.f := by
  rcases sk with ⟨S, pk, s, pkh⟩
  rcases ct with ⟨body, salt⟩
  rcases r with ⟨val, cEnd⟩
  unfold sfoDecAt at hr
  dsimp only at hr
  rw [runLazy_bind] at hr
  obtain ⟨⟨⟨r_s, k_s⟩, c1⟩, h1, hr1⟩ := (mem_support_bind_iff ..).mp hr
  dsimp only at hr1; rw [runLazy_bind] at hr1
  obtain ⟨⟨kAcc, c2⟩, h2, hr2⟩ := (mem_support_bind_iff ..).mp hr1
  dsimp only at hr2; rw [runLazy_bind] at hr2
  obtain ⟨⟨kRej, c3⟩, h3, hr3⟩ := (mem_support_bind_iff ..).mp hr2
  change (val, cEnd) ∈ (pure (_, c3) : ProbComp _).support at hr3
  simp only [support_pure, Set.mem_singleton_iff] at hr3
  obtain ⟨rfl, rfl⟩ := Prod.mk.inj hr3
  have hg2_1 := hquery_g2_mem c _ _ h1
  have hg2_2 := runLazy_mono_g2 c1 _ _ hg2_1 _ h2
  have hg2_3 := runLazy_mono_g2 c2 _ _ hg2_2 _ h3
  have hf_acc := runLazy_mono_f c2 _ _ (hquery_f_mem c1 _ _ h2) _ h3
  have hf_rej := hquery_f_mem c2 _ _ h3
  refine ⟨(r_s, k_s), hg2_3, ?_⟩
  unfold decBranch
  dsimp only
  split_ifs with heq
  · exact hf_acc
  · exact hf_rej

private theorem sfoDecAt_within {p : Profile} (h : Primitives) (sk : SK p) (ct : CT p) :
    USimulation.Within wG1 (sfoDecAt (SS := Field p) (pke p h) (wire p) sk ct) 0 ∧
    USimulation.Within wG2 (sfoDecAt (SS := Field p) (pke p h) (wire p) sk ct) 1 ∧
    USimulation.Within wF  (sfoDecAt (SS := Field p) (pke p h) (wire p) sk ct) 2 := by
  refine ⟨?_, ?_, ?_⟩ <;>
  · unfold sfoDecAt hquery
    exact ⟨by decide, fun _ => ⟨by decide, fun _ => ⟨by decide, fun _ => trivial⟩⟩⟩

private theorem sfoKeyAt_within {p : Profile} (pk : Pub p) (S : Algebraic.Mat p.d p.n 8) (s : Field p) :
    USimulation.Within wG1 (sfoKeyAt (R := Seed p) (SS := Field p) (wire p) pk S s) 1 ∧
    USimulation.Within wG2 (sfoKeyAt (R := Seed p) (SS := Field p) (wire p) pk S s) 0 ∧
    USimulation.Within wF  (sfoKeyAt (R := Seed p) (SS := Field p) (wire p) pk S s) 0 := by
  refine ⟨?_, ?_, ?_⟩ <;>
  · unfold sfoKeyAt hquery; exact ⟨by decide, fun _ => trivial⟩

private theorem free_probComp_within {p : Profile} {α : Type} (w : ℕ ⊕ HashIndex → ℕ)
    (hw : ∀ n, w (.inl n) = 0) (d : ProbComp α) :
    USimulation.Within w (liftM d : PublicComp (HSpec p) α) 0 := by
  induction d using OracleComp.inductionOn with
  | pure _ | failure => trivial
  | query_bind n t k ih =>
    change USimulation.Within w
      ((liftM (query (spec := PublicOracles (HSpec p)) (.inl n) t) : PublicComp (HSpec p) _) >>=
        fun y => (liftM (k y) : PublicComp (HSpec p) α)) 0
    refine ⟨Nat.le_of_eq (hw n), fun y => ?_⟩
    change USimulation.Within w (liftM (k y) : PublicComp (HSpec p) α) (0 - w (.inl n))
    simpa only [hw n, Nat.sub_zero] using ih y

/-! ### Part 2: Positive `[CDM24]` Binding Theorems (All 12 Profiles) -/

/-- **`MAL-BIND-K-CT` game (`[CDM24]`):**
Malicious adversary outputs two keypairs and two ciphertexts `(sk₀, ct₀, sk₁, ct₁)`.
Wins iff `ct₀ ≠ ct₁` and `Decaps(sk₀, ct₀) = Decaps(sk₁, ct₁)`. -/
def malBindKCTGame (p : Profile) (h : Primitives)
    (A : PublicComp (HSpec p) (SK p × CT p × SK p × CT p)) : PublicComp (HSpec p) Bool := do
  let (sk₀, ct₀, sk₁, ct₁) ← A
  let k₀ ← (kem p h).decaps sk₀ ct₀
  let k₁ ← (kem p h).decaps sk₁ ct₁
  return decide (ct₀ ≠ ct₁ ∧ k₀ = k₁)

private theorem runLazy_probE_eq_close {p : Profile} {α : Type} (prog : PublicComp (HSpec p) α)
    (E : α → Prop) :
    probE (JointROM.close (fun _ _ => none) prog) E =
      probE (runLazy ({} : Cache p) prog) (fun r => E r.1) := by
  have hEq := runLazy_eq_close ({} : Cache p) prog
  have h0 : ({} : Cache p).toQueryCache = (fun _ _ => none) := by funext i x; cases i <;> rfl
  rw [h0] at hEq
  unfold probE
  have h1 : probEvent (JointROM.close (fun _ _ => none) prog) E =
      probEvent (Prod.fst <$> runLazy ({} : Cache p) prog) E := by
    rw [probEvent_eq_tsum_ite, probEvent_eq_tsum_ite]
    apply tsum_congr; intro a
    simp only [probOutput_def, hEq]
  rw [h1, probEvent_map]; rfl

private theorem runLazy_liftM {p : Profile} {α β : Type} (c : Cache p) (d : ProbComp α)
    (k : α → PublicComp (HSpec p) β) :
    runLazy c ((liftM d : PublicComp (HSpec p) α) >>= k) = d >>= fun a => runLazy c (k a) := by
  induction d using OracleComp.inductionOn generalizing c with
  | pure a => rfl
  | failure => rfl
  | query_bind n t r ih =>
    cases t
    have hl : (liftM ((liftM (query (spec := unifSpec) n ()) : ProbComp _) >>= r) : PublicComp (HSpec p) α) =
        (liftM (query (spec := PublicOracles (HSpec p)) (.inl n) ()) : PublicComp (HSpec p) _) >>=
          fun y => (liftM (r y) : PublicComp (HSpec p) α) := OracleComp.liftComp_bind _ _ _
    rw [hl, bind_assoc]
    change ((liftM (query (spec := unifSpec) n ()) : ProbComp _) >>= fun y =>
      runLazy c ((liftM (r y) : PublicComp (HSpec p) α) >>= k)) =
      ((liftM (query (spec := unifSpec) n ()) : ProbComp _) >>= fun y => r y >>= fun a => runLazy c (k a))
    congr 1; funext y; exact ih y c

private theorem wire_finish_inj (p : Profile) {ct₀ ct₁ : CT p} {b₀ b₁ : Field p}
    (h : (wire p).ct ct₀.1 ++ (wire p).salt ct₀.2 ++ field b₀ =
         (wire p).ct ct₁.1 ++ (wire p).salt ct₁.2 ++ field b₁) :
    ct₀ = ct₁ ∧ b₀ = b₁ := by
  simp only [wire, Games.Aligned.Fields.toWire] at h
  have hinj := finish_address_inj p (a₁ := (ct₀.1, ct₀.2, b₀)) (a₂ := (ct₁.1, ct₁.2, b₁)) h
  rcases Prod.mk.inj hinj with ⟨h1, h2⟩
  rcases Prod.mk.inj h2 with ⟨h2a, h2b⟩
  exact ⟨Prod.ext h1 h2a, h2b⟩

private theorem wire_deriv_inj (p : Profile) {d₀ d₁ m₀ m₁ : Field p} {s₀ s₁ : Salt p}
    (h : (wire p).digest d₀ ++ (wire p).msg m₀ ++ (wire p).salt s₀ =
         (wire p).digest d₁ ++ (wire p).msg m₁ ++ (wire p).salt s₁) :
    d₀ = d₁ := by
  simp only [wire, Games.Aligned.Fields.toWire, fields] at h
  exact (Prod.mk.inj (derivation_address_inj p (a₁ := (d₀, m₀, s₀)) (a₂ := (d₁, m₁, s₁)) h)).1

private theorem wire_pk_inj (p : Profile) {pk₀ pk₁ : Pub p}
    (h : (wire p).pk pk₀ = (wire p).pk pk₁) : pk₀ = pk₁ := by
  simp only [wire, Games.Aligned.Fields.toWire] at h
  exact pk_field_inj p h

private theorem probE_bind_comm {α β γ : Type} (d₁ : ProbComp α) (d₂ : ProbComp β)
    (f : α → β → ProbComp γ) (E : γ → Prop) :
    probE (d₁ >>= fun a => d₂ >>= fun b => f a b) E =
    probE (d₂ >>= fun b => d₁ >>= fun a => f a b) E := by
  unfold probE
  have h : probEvent (d₁ >>= fun a => d₂ >>= fun b => f a b) E =
      probEvent (d₂ >>= fun b => d₁ >>= fun a => f a b) E := by
    simp only [probEvent_bind_eq_tsum, ← ENNReal.tsum_mul_left]
    rw [ENNReal.tsum_comm]
    apply tsum_congr; intro b; apply tsum_congr; intro a; ring
  rw [h]

private theorem runLazy_comm_probE {p : Profile} {α β γ : Type} (c : Cache p) (d : ProbComp α)
    (m : PublicComp (HSpec p) β) (k : α → β → PublicComp (HSpec p) γ) (E : γ → Prop) :
    probE (runLazy c (m >>= fun b => (liftM d : PublicComp (HSpec p) α) >>= fun a => k a b)) (fun r => E r.1) =
    probE (d >>= fun a => runLazy c (m >>= fun b => k a b)) (fun r => E r.1) := by
  rw [runLazy_bind]
  have h1 : ∀ x : β × Cache p,
      runLazy x.2 ((liftM d : PublicComp (HSpec p) α) >>= fun a => k a x.1) =
      d >>= fun a => runLazy x.2 (k a x.1) := fun x => runLazy_liftM x.2 d (fun a => k a x.1)
  simp_rw [h1]
  rw [probE_bind_comm]
  congr 1; congr 1; funext a
  rw [runLazy_bind]

/-- **`MAL-BIND-K-CT` (`[CDM24]`):** Even a malicious adversary choosing both
secret keys freely cannot find two distinct ciphertexts decapsulating to the
same shared secret without finding a collision in `F`. -/
theorem mal_bind_k_ct (p : Profile) (h : Primitives)
    (A : PublicComp (HSpec p) (SK p × CT p × SK p × CT p)) (qF : ℕ)
    (hF : USimulation.Within wF A qF) :
    probE (JointROM.close (fun _ _ => none) (malBindKCTGame p h A)) (fun b => b = true) ≤
      (Nat.choose (qF + 4) 2 : ℝ) / 2 ^ (8 * p.secBytes) := by
  rw [runLazy_probE_eq_close]
  -- Any winning run must have `badF r.2`!
  have himp : probE (runLazy ({} : Cache p) (malBindKCTGame p h A)) (fun r => r.1 = true) ≤
      probE (runLazy ({} : Cache p) (malBindKCTGame p h A)) (fun r => badF r.2) := by
    unfold probE
    apply ENNReal.toReal_mono (pe_ne_top _ _)
    simp only [probEvent_eq_tsum_ite]
    apply ENNReal.tsum_le_tsum
    rintro ⟨b, cEnd⟩
    by_cases hsup : (b, cEnd) ∈ (runLazy ({} : Cache p) (malBindKCTGame p h A)).support
    · by_cases hb : b = true
      · subst hb
        have hbad : badF cEnd := by
          unfold malBindKCTGame at hsup
          rw [runLazy_bind] at hsup
          obtain ⟨⟨⟨sk₀, ct₀, sk₁, ct₁⟩, c1⟩, _, h2⟩ := (mem_support_bind_iff ..).mp hsup
          dsimp only at h2; rw [runLazy_bind] at h2
          obtain ⟨⟨k₀, c2⟩, hdec0, h3⟩ := (mem_support_bind_iff ..).mp h2
          dsimp only at h3; rw [runLazy_bind] at h3
          obtain ⟨⟨k₁, c3⟩, hdec1, h4⟩ := (mem_support_bind_iff ..).mp h3
          change (true, cEnd) ∈ (pure (decide (ct₀ ≠ ct₁ ∧ k₀ = k₁), c3) : ProbComp _).support at h4
          simp only [support_pure, Set.mem_singleton_iff] at h4
          obtain ⟨hwin, hce⟩ := Prod.mk.inj h4
          have hwin' : ct₀ ≠ ct₁ ∧ k₀ = k₁ := of_decide_eq_true hwin.symm
          obtain ⟨rk₀, _, hf0⟩ := sfoDecAt_mem_cache h c1 sk₀ ct₀ (k₀, c2) hdec0
          obtain ⟨rk₁, _, hf1⟩ := sfoDecAt_mem_cache h c2 sk₁ ct₁ (k₁, c3) hdec1
          have hf0' := runLazy_mono_f c2 _ _ hf0 _ hdec1
          rw [hce]
          refine ⟨_, hf0', _, hf1, ?_, hwin'.2⟩
          intro heq
          exact hwin'.1 (wire_finish_inj p heq).1
        rw [if_pos rfl, if_pos hbad]
      · rw [if_neg hb]; exact zero_le
    · have hz : probOutput (runLazy ({} : Cache p) (malBindKCTGame p h A)) (b, cEnd) = 0 :=
        (probOutput_eq_zero_iff _ _).mpr hsup
      rw [hz]; split_ifs <;> exact zero_le
  refine himp.trans ?_
  have hw : USimulation.Within wF (malBindKCTGame p h A) (qF + 4) := by
    unfold malBindKCTGame kem saltedFO
    have h0 := USimulation.Within.bind hF fun (x : SK p × CT p × SK p × CT p) =>
      USimulation.Within.bind (sfoDecAt_within h x.1 x.2.1).2.2 fun (k₀ : Field p) =>
        USimulation.Within.bind (sfoDecAt_within h x.2.2.1 x.2.2.2).2.2 fun (k₁ : Field p) =>
          (show USimulation.Within wF (pure (decide (x.2.1 ≠ x.2.2.2 ∧ k₀ = k₁)) : PublicComp (HSpec p) Bool) 0 from trivial)
    exact h0.mono (by omega)
  have hbd := lazy_badF_prob ({} : Cache p) (by intro ⟨_, hm, _⟩; cases hm) (malBindKCTGame p h A) (qF + 4) hw
  simpa [collSum_zero_start, card_field] using hbd

/-- **`LEAK-BIND-P-Q` honest-keygen wrapper (`[CDM24]`):**
Generates two honest Figure 5 keypairs `(pk₀, sk₀), (pk₁, sk₁)`, leaks BOTH
`(pk₀, sk₀, pk₁, sk₁)` to `A`, runs `K₀ ← Decaps(sk₀, ct₀)` and
`K₁ ← Decaps(sk₁, ct₁)`, and checks `pred (K₀, ct₀, pk₀) (K₁, ct₁, pk₁)`. -/
def leakBindGame (p : Profile) (h : Primitives)
    (pred : (Field p × CT p × Pub p) → (Field p × CT p × Pub p) → Bool)
    (A : Pub p → SK p → Pub p → SK p → PublicComp (HSpec p) (CT p × CT p)) :
    PublicComp (HSpec p) Bool := do
  let (pk₀, sk₀) ← (kem p h).keygen
  let (pk₁, sk₁) ← (kem p h).keygen
  let (ct₀, ct₁) ← A pk₀ sk₀ pk₁ sk₁
  let k₀ ← (kem p h).decaps sk₀ ct₀
  let k₁ ← (kem p h).decaps sk₁ ct₁
  return pred (k₀, ct₀, pk₀) (k₁, ct₁, pk₁)

/-- **`LEAK-BIND-K-CT` (`[CDM24]`):** Direct corollary of `mal_bind_k_ct`. -/
theorem leak_bind_k_ct (p : Profile) (h : Primitives)
    (A : Pub p → SK p → Pub p → SK p → PublicComp (HSpec p) (CT p × CT p)) (qF : ℕ)
    (hF : ∀ pk₀ sk₀ pk₁ sk₁, USimulation.Within wF (A pk₀ sk₀ pk₁ sk₁) qF) :
    probE (JointROM.close (fun _ _ => none)
      (leakBindGame p h (fun a b => decide (a.1 = b.1 ∧ a.2.1 ≠ b.2.1)) A)) (fun b => b = true) ≤
      (Nat.choose (qF + 4) 2 : ℝ) / 2 ^ (8 * p.secBytes) := by
  let A_mal : PublicComp (HSpec p) (SK p × CT p × SK p × CT p) := do
    let (pk₀, sk₀) ← (kem p h).keygen
    let (pk₁, sk₁) ← (kem p h).keygen
    let (ct₀, ct₁) ← A pk₀ sk₀ pk₁ sk₁
    return (sk₀, ct₀, sk₁, ct₁)
  have heq : leakBindGame p h (fun a b => decide (a.1 = b.1 ∧ a.2.1 ≠ b.2.1)) A =
      malBindKCTGame p h A_mal := by
    unfold leakBindGame malBindKCTGame A_mal
    simp only [bind_assoc, pure_bind]
    congr 1; funext ⟨pk₀, sk₀⟩; congr 1; funext ⟨pk₁, sk₁⟩; congr 1; funext ⟨ct₀, ct₁⟩
    congr 1; funext k₀; congr 1; funext k₁
    simp [and_comm]
  rw [heq]
  have hw : USimulation.Within wF A_mal qF := by
    have hkg : USimulation.Within wF (kem p h).keygen 0 := by
      change USimulation.Within wF ((liftM (pke p h).keygen : PublicComp (HSpec p) _) >>= fun x =>
        (liftM (Games.uniform (Field p)) : PublicComp (HSpec p) _) >>= fun s =>
          sfoKeyAt (R := Seed p) (SS := Field p) (wire p) x.1 x.2 s) 0
      have h1 := USimulation.Within.bind (free_probComp_within (p := p) wF (fun _ => rfl) (pke p h).keygen) fun x =>
        USimulation.Within.bind (free_probComp_within (p := p) wF (fun _ => rfl) (Games.uniform (Field p))) fun s =>
          (sfoKeyAt_within x.1 x.2 s).2.2
      exact h1.mono (by omega)
    have h1 := USimulation.Within.bind hkg fun u0 => USimulation.Within.bind hkg fun u1 =>
      USimulation.Within.bind (hF u0.1 u0.2 u1.1 u1.2) fun ct =>
        (show USimulation.Within wF (pure (u0.2, ct.1, u1.2, ct.2) : PublicComp (HSpec p) _) 0 from trivial)
    exact h1.mono (by omega)
  exact mal_bind_k_ct p h A_mal qF hw

/-- **`LEAK-BIND-K,PK-CT` (`[CDM24]`):** Same `(K, pk)` with distinct `ct₀ ≠ ct₁`
is immediately implied by `LEAK-BIND-K-CT` (in fact holds even for `MAL`). -/
theorem leak_bind_k_pk_ct (p : Profile) (h : Primitives)
    (A : Pub p → SK p → Pub p → SK p → PublicComp (HSpec p) (CT p × CT p)) (qF : ℕ)
    (hF : ∀ pk₀ sk₀ pk₁ sk₁, USimulation.Within wF (A pk₀ sk₀ pk₁ sk₁) qF) :
    probE (JointROM.close (fun _ _ => none)
      (leakBindGame p h (fun a b => decide (a.1 = b.1 ∧ a.2.2 = b.2.2 ∧ a.2.1 ≠ b.2.1)) A))
      (fun b => b = true) ≤
      (Nat.choose (qF + 4) 2 : ℝ) / 2 ^ (8 * p.secBytes) := by
  have hle : probE (JointROM.close (fun _ _ => none)
        (leakBindGame p h (fun a b => decide (a.1 = b.1 ∧ a.2.2 = b.2.2 ∧ a.2.1 ≠ b.2.1)) A)) (fun b => b = true) ≤
      probE (JointROM.close (fun _ _ => none)
        (leakBindGame p h (fun a b => decide (a.1 = b.1 ∧ a.2.1 ≠ b.2.1)) A)) (fun b => b = true) := by
    have hfun : leakBindGame p h (fun a b => decide (a.1 = b.1 ∧ a.2.2 = b.2.2 ∧ a.2.1 ≠ b.2.1)) A =
        (do let (pk₀, sk₀) ← (kem p h).keygen
            let (pk₁, sk₁) ← (kem p h).keygen
            let (ct₀, ct₁) ← A pk₀ sk₀ pk₁ sk₁
            let k₀ ← (kem p h).decaps sk₀ ct₀
            let k₁ ← (kem p h).decaps sk₁ ct₁
            return (k₀, ct₀, pk₀, k₁, ct₁, pk₁)) >>= fun t =>
          pure (decide (t.1 = t.2.2.2.1 ∧ t.2.2.1 = t.2.2.2.2.2 ∧ t.2.1 ≠ t.2.2.2.2.1)) := by
      unfold leakBindGame; simp [bind_assoc]
    have hfun2 : leakBindGame p h (fun a b => decide (a.1 = b.1 ∧ a.2.1 ≠ b.2.1)) A =
        (do let (pk₀, sk₀) ← (kem p h).keygen
            let (pk₁, sk₁) ← (kem p h).keygen
            let (ct₀, ct₁) ← A pk₀ sk₀ pk₁ sk₁
            let k₀ ← (kem p h).decaps sk₀ ct₀
            let k₁ ← (kem p h).decaps sk₁ ct₁
            return (k₀, ct₀, pk₀, k₁, ct₁, pk₁)) >>= fun t =>
          pure (decide (t.1 = t.2.2.2.1 ∧ t.2.1 ≠ t.2.2.2.2.1)) := by
      unfold leakBindGame; simp [bind_assoc]
    rw [hfun, hfun2]
    have hclose (P : PublicComp (HSpec p) (Field p × CT p × Pub p × Field p × CT p × Pub p))
        (f : Field p × CT p × Pub p × Field p × CT p × Pub p → Bool) :
        JointROM.close (fun _ _ => none) (P >>= fun t => pure (f t)) = JointROM.close (fun _ _ => none) P >>= fun t => pure (f t) := by
      simp only [bind_pure_comp, JointROM.close, simulateQ_map]
      let M : StateT (HSpec p).QueryCache ProbComp _ := simulateQ (idOracle ++ₛₒ randomOracle) P
      let c : (HSpec p).QueryCache := fun _ _ => none
      change Prod.fst <$> (f <$> M).run c = f <$> (Prod.fst <$> M.run c)
      rw [StateT.run_map f M c, Functor.map_map, Functor.map_map]
    rw [hclose, hclose]
    unfold probE
    apply ENNReal.toReal_mono (pe_ne_top _ _)
    simp only [probEvent_bind_eq_tsum, probEvent_pure]
    apply ENNReal.tsum_le_tsum; intro t
    by_cases hcond : t.1 = t.2.2.2.1 ∧ t.2.2.1 = t.2.2.2.2.2 ∧ t.2.1 ≠ t.2.2.2.2.1
    · simp [hcond, hcond.1, hcond.2.2]
    · simp [hcond]
  exact hle.trans (leak_bind_k_ct p h A qF hF)

/-- Pull the four independent ProbComp keygen draws outside the lazy ROM. -/
private def leakBindBody (p : Profile) (h : Primitives)
    (A : Pub p → SK p → Pub p → SK p → PublicComp (HSpec p) (CT p × CT p))
    (pk₀ : Pub p) (S₀ : Algebraic.Mat p.d p.n 8) (s₀ : Field p)
    (pk₁ : Pub p) (S₁ : Algebraic.Mat p.d p.n 8) (s₁ : Field p) : PublicComp (HSpec p) Bool := do
  let (_, sk₀) ← sfoKeyAt (R := Seed p) (SS := Field p) (wire p) pk₀ S₀ s₀
  let (_, sk₁) ← sfoKeyAt (R := Seed p) (SS := Field p) (wire p) pk₁ S₁ s₁
  let (ct₀, ct₁) ← A pk₀ sk₀ pk₁ sk₁
  let k₀ ← (kem p h).decaps sk₀ ct₀
  let k₁ ← (kem p h).decaps sk₁ ct₁
  return decide (k₀ = k₁ ∧ pk₀ ≠ pk₁)

private theorem probE_bind_eq {α β : Type} (d : ProbComp α) (f g : α → ProbComp β) (E : β → Prop)
    (h : ∀ a, probE (f a) E = probE (g a) E) :
    probE (d >>= f) E = probE (d >>= g) E := by
  unfold probE
  rw [probEvent_bind_eq_tsum, probEvent_bind_eq_tsum]
  congr 1; apply tsum_congr; intro a
  have ha := h a; unfold probE at ha
  rw [(ENNReal.toReal_eq_toReal_iff' (pe_ne_top _ _) (pe_ne_top _ _)).mp ha]

private theorem leakBind_pull_probE (p : Profile) (h : Primitives)
    (A : Pub p → SK p → Pub p → SK p → PublicComp (HSpec p) (CT p × CT p)) :
    probE (JointROM.close (fun _ _ => none)
      (leakBindGame p h (fun a b => decide (a.1 = b.1 ∧ a.2.2 ≠ b.2.2)) A)) (fun b => b = true) =
    probE (do
      let (pk₀, S₀) ← (pke p h).keygen
      let s₀ ← Games.uniform (Field p)
      let (pk₁, S₁) ← (pke p h).keygen
      let s₁ ← Games.uniform (Field p)
      runLazy ({} : Cache p) (leakBindBody p h A pk₀ S₀ s₀ pk₁ S₁ s₁)) (fun r => r.1 = true) := by
  rw [runLazy_probE_eq_close]
  unfold leakBindGame kem saltedFO leakBindBody
  simp only [bind_assoc, pure_bind]
  change probE (runLazy {} ((liftM (pke p h).keygen : PublicComp (HSpec p) _) >>= _)) _ = _
  rw [runLazy_liftM]
  apply probE_bind_eq; rintro ⟨pk₀, S₀⟩
  change probE (runLazy {} ((liftM (Games.uniform (Field p)) : PublicComp (HSpec p) _) >>= _)) _ = _
  rw [runLazy_liftM]
  apply probE_bind_eq; intro s₀
  have h1 := runLazy_comm_probE ({} : Cache p) (pke p h).keygen
    (sfoKeyAt (R := Seed p) (SS := Field p) (wire p) pk₀ S₀ s₀)
    (fun p1 u0 => (liftM (Games.uniform (Field p)) : PublicComp (HSpec p) (Field p)) >>= fun s1 =>
      sfoKeyAt (R := Seed p) (SS := Field p) (wire p) p1.1 p1.2 s1 >>= fun u1 =>
        A u0.1 u0.2 u1.1 u1.2 >>= fun ct =>
          sfoDecAt (SS := Field p) (pke p h) (wire p) u0.2 ct.1 >>= fun k0 =>
            sfoDecAt (SS := Field p) (pke p h) (wire p) u1.2 ct.2 >>= fun k1 =>
              pure (decide (k0 = k1 ∧ u0.1 ≠ u1.1))) (fun b => b = true)
  refine h1.trans ?_
  apply probE_bind_eq; rintro ⟨pk₁, S₁⟩
  have h2 := runLazy_comm_probE ({} : Cache p) (Games.uniform (Field p))
    (sfoKeyAt (R := Seed p) (SS := Field p) (wire p) pk₀ S₀ s₀)
    (fun s1 u0 => sfoKeyAt (R := Seed p) (SS := Field p) (wire p) pk₁ S₁ s1 >>= fun u1 =>
      A u0.1 u0.2 u1.1 u1.2 >>= fun ct =>
        sfoDecAt (SS := Field p) (pke p h) (wire p) u0.2 ct.1 >>= fun k0 =>
          sfoDecAt (SS := Field p) (pke p h) (wire p) u1.2 ct.2 >>= fun k1 =>
            pure (decide (k0 = k1 ∧ u0.1 ≠ u1.1))) (fun b => b = true)
  refine h2.trans ?_
  apply probE_bind_eq; intro s₁
  congr 2

private theorem leak_bind_k_pk_inner (p : Profile) (h : Primitives)
    (A : Pub p → SK p → Pub p → SK p → PublicComp (HSpec p) (CT p × CT p)) (q1 q2 qF : ℕ)
    (h1 : ∀ pk₀ sk₀ pk₁ sk₁, USimulation.Within wG1 (A pk₀ sk₀ pk₁ sk₁) q1)
    (h2 : ∀ pk₀ sk₀ pk₁ sk₁, USimulation.Within wG2 (A pk₀ sk₀ pk₁ sk₁) q2)
    (hF : ∀ pk₀ sk₀ pk₁ sk₁, USimulation.Within wF  (A pk₀ sk₀ pk₁ sk₁) qF)
    (pk₀ : Pub p) (S₀ : Algebraic.Mat p.d p.n 8) (s₀ : Field p)
    (pk₁ : Pub p) (S₁ : Algebraic.Mat p.d p.n 8) (s₁ : Field p) (hne_s : s₀ ≠ s₁) :
    probE (runLazy ({} : Cache p) (leakBindBody p h A pk₀ S₀ s₀ pk₁ S₁ s₁)) (fun r => r.1 = true) ≤
      ((Nat.choose (q1 + 2) 2 : ℝ) + (Nat.choose (q2 + 2) 2 : ℝ) + (Nat.choose (qF + 4) 2 : ℝ) +
        2 * ((q2 + 2 : ℕ) : ℝ)) / Fintype.card (Field p) := by
  let targets : Finset (Field p) := {s₀, s₁}
  have htcard : (targets.card : ℝ) ≤ 2 := by
    have : targets.card ≤ 2 := Finset.card_le_two
    exact_mod_cast this
  have himp : probE (runLazy ({} : Cache p) (leakBindBody p h A pk₀ S₀ s₀ pk₁ S₁ s₁)) (fun r => r.1 = true) ≤
      probE (runLazy ({} : Cache p) (leakBindBody p h A pk₀ S₀ s₀ pk₁ S₁ s₁)) (fun r => badAll targets r.2) := by
    unfold probE
    apply ENNReal.toReal_mono (pe_ne_top _ _)
    simp only [probEvent_eq_tsum_ite]
    apply ENNReal.tsum_le_tsum
    rintro ⟨b, cEnd⟩
    by_cases hmem : (b, cEnd) ∈ (runLazy ({} : Cache p) (leakBindBody p h A pk₀ S₀ s₀ pk₁ S₁ s₁)).support
    · by_cases hb : b = true
      · subst hb
        have hbad : badAll targets cEnd := by
          unfold leakBindBody at hmem
          rw [runLazy_bind] at hmem
          obtain ⟨⟨⟨_, sk₀⟩, c1⟩, hkg0, hm1⟩ := (mem_support_bind_iff ..).mp hmem
          dsimp only at hm1; rw [runLazy_bind] at hm1
          obtain ⟨⟨⟨_, sk₁⟩, c2⟩, hkg1, hm2⟩ := (mem_support_bind_iff ..).mp hm1
          dsimp only at hm2; rw [runLazy_bind] at hm2
          obtain ⟨⟨⟨ct₀, ct₁⟩, c3⟩, hA, hm3⟩ := (mem_support_bind_iff ..).mp hm2
          dsimp only at hm3; rw [runLazy_bind] at hm3
          obtain ⟨⟨k₀, c4⟩, hdec0, hm4⟩ := (mem_support_bind_iff ..).mp hm3
          dsimp only at hm4; rw [runLazy_bind] at hm4
          obtain ⟨⟨k₁, c5⟩, hdec1, hm5⟩ := (mem_support_bind_iff ..).mp hm4
          change (true, cEnd) ∈ (pure (decide (k₀ = k₁ ∧ pk₀ ≠ pk₁), c5) : ProbComp _).support at hm5
          simp only [support_pure, Set.mem_singleton_iff] at hm5
          obtain ⟨hwin, hce⟩ := Prod.mk.inj hm5
          rw [hce]
          have hwin' : k₀ = k₁ ∧ pk₀ ≠ pk₁ := of_decide_eq_true hwin.symm
          have hg1_0 : ((wire p).pk pk₀, sk₀.2.2.2) ∈ c5.g1 ∧ sk₀.1 = S₀ ∧ sk₀.2.1 = pk₀ ∧ sk₀.2.2.1 = s₀ := by
            unfold sfoKeyAt at hkg0; rw [runLazy_bind] at hkg0
            obtain ⟨⟨pkh0, c0'⟩, hq0, hp0⟩ := (mem_support_bind_iff ..).mp hkg0
            change (_, c1) ∈ (pure ((pk₀, (S₀, pk₀, s₀, pkh0)), c0') : ProbComp _).support at hp0
            simp only [support_pure, Set.mem_singleton_iff] at hp0
            obtain ⟨hsk0, hce0⟩ := Prod.mk.inj hp0; subst hce0
            obtain ⟨_, hsk0'⟩ := Prod.mk.inj hsk0; subst hsk0'
            have hm := hquery_g1_mem {} _ _ hq0
            have hm' := runLazy_mono_g1 _ _ _ hm _ hkg1
            have hm'' := runLazy_mono_g1 _ _ _ hm' _ hA
            have hm''' := runLazy_mono_g1 _ _ _ hm'' _ hdec0
            exact ⟨runLazy_mono_g1 _ _ _ hm''' _ hdec1, rfl, rfl, rfl⟩
          have hg1_1 : ((wire p).pk pk₁, sk₁.2.2.2) ∈ c5.g1 ∧ sk₁.1 = S₁ ∧ sk₁.2.1 = pk₁ ∧ sk₁.2.2.1 = s₁ := by
            unfold sfoKeyAt at hkg1; rw [runLazy_bind] at hkg1
            obtain ⟨⟨pkh1, c1'⟩, hq1, hp1⟩ := (mem_support_bind_iff ..).mp hkg1
            change (_, c2) ∈ (pure ((pk₁, (S₁, pk₁, s₁, pkh1)), c1') : ProbComp _).support at hp1
            simp only [support_pure, Set.mem_singleton_iff] at hp1
            obtain ⟨hsk1, hce1⟩ := Prod.mk.inj hp1; subst hce1
            obtain ⟨_, hsk1'⟩ := Prod.mk.inj hsk1; subst hsk1'
            have hm := hquery_g1_mem _ _ _ hq1
            have hm'' := runLazy_mono_g1 _ _ _ hm _ hA
            have hm''' := runLazy_mono_g1 _ _ _ hm'' _ hdec0
            exact ⟨runLazy_mono_g1 _ _ _ hm''' _ hdec1, rfl, rfl, rfl⟩
          obtain ⟨rk₀, hg2_0_4, hf0_4⟩ := sfoDecAt_mem_cache h c3 sk₀ ct₀ (k₀, c4) hdec0
          obtain ⟨rk₁, hg2_1, hf1⟩ := sfoDecAt_mem_cache h c4 sk₁ ct₁ (k₁, c5) hdec1
          have hg2_0 := runLazy_mono_g2 c4 _ _ hg2_0_4 _ hdec1
          have hf0 := runLazy_mono_f c4 _ _ hf0_4 _ hdec1
          let b₀ := decBranch p h sk₀ ct₀ rk₀
          let b₁ := decBranch p h sk₁ ct₁ rk₁
          by_cases hfEq : (wire p).ct ct₀.1 ++ (wire p).salt ct₀.2 ++ field b₀ =
              (wire p).ct ct₁.1 ++ (wire p).salt ct₁.2 ++ field b₁
          · have hbEq : b₀ = b₁ := (wire_finish_inj p hfEq).2
            dsimp only [b₀, b₁, decBranch] at hbEq
            rw [hg1_0.2.2.2, hg1_1.2.2.2] at hbEq
            split_ifs at hbEq with ha0 ha1
            · by_cases hpkh : sk₀.2.2.2 = sk₁.2.2.2
              · exact Or.inl ⟨_, hg1_0.1, _, hg1_1.1, fun e => hwin'.2 (wire_pk_inj p e), hpkh⟩
              · refine Or.inr (Or.inl (Or.inl ⟨_, hg2_0, _, hg2_1, ?_, hbEq⟩))
                intro e
                exact hpkh (wire_deriv_inj p e)
            · exact Or.inr (Or.inl (Or.inr ⟨_, hg2_0, by simp [targets, hbEq]⟩))
            · exact Or.inr (Or.inl (Or.inr ⟨_, hg2_1, by simp [targets, ← hbEq]⟩))
            · exact (hne_s hbEq).elim
          · exact Or.inr (Or.inr ⟨_, hf0, _, hf1, hfEq, hwin'.1⟩)
        rw [if_pos rfl, if_pos hbad]
      · rw [if_neg hb]; exact zero_le
    · have hz : probOutput (runLazy ({} : Cache p) (leakBindBody p h A pk₀ S₀ s₀ pk₁ S₁ s₁)) (b, cEnd) = 0 :=
        (probOutput_eq_zero_iff _ _).mpr hmem
      rw [hz]; split_ifs <;> exact zero_le
  refine himp.trans ?_
  have hw1 : USimulation.Within wG1 (leakBindBody p h A pk₀ S₀ s₀ pk₁ S₁ s₁) (q1 + 2) := by
    unfold leakBindBody kem saltedFO
    have a := USimulation.Within.bind (sfoKeyAt_within pk₀ S₀ s₀).1 fun (u0 : Pub p × SK p) =>
      USimulation.Within.bind (sfoKeyAt_within pk₁ S₁ s₁).1 fun (u1 : Pub p × SK p) =>
        USimulation.Within.bind (h1 pk₀ u0.2 pk₁ u1.2) fun (ct : CT p × CT p) =>
          USimulation.Within.bind (sfoDecAt_within h u0.2 ct.1).1 fun (k₀ : Field p) =>
            USimulation.Within.bind (sfoDecAt_within h u1.2 ct.2).1 fun (k₁ : Field p) =>
              (show USimulation.Within wG1 (pure (decide (k₀ = k₁ ∧ pk₀ ≠ pk₁)) : PublicComp (HSpec p) Bool) 0 from trivial)
    exact a.mono (by omega)
  have hw2 : USimulation.Within wG2 (leakBindBody p h A pk₀ S₀ s₀ pk₁ S₁ s₁) (q2 + 2) := by
    unfold leakBindBody kem saltedFO
    have a := USimulation.Within.bind (sfoKeyAt_within pk₀ S₀ s₀).2.1 fun (u0 : Pub p × SK p) =>
      USimulation.Within.bind (sfoKeyAt_within pk₁ S₁ s₁).2.1 fun (u1 : Pub p × SK p) =>
        USimulation.Within.bind (h2 pk₀ u0.2 pk₁ u1.2) fun (ct : CT p × CT p) =>
          USimulation.Within.bind (sfoDecAt_within h u0.2 ct.1).2.1 fun (k₀ : Field p) =>
            USimulation.Within.bind (sfoDecAt_within h u1.2 ct.2).2.1 fun (k₁ : Field p) =>
              (show USimulation.Within wG2 (pure (decide (k₀ = k₁ ∧ pk₀ ≠ pk₁)) : PublicComp (HSpec p) Bool) 0 from trivial)
    exact a.mono (by omega)
  have hwF : USimulation.Within wF (leakBindBody p h A pk₀ S₀ s₀ pk₁ S₁ s₁) (qF + 4) := by
    unfold leakBindBody kem saltedFO
    have a := USimulation.Within.bind (sfoKeyAt_within pk₀ S₀ s₀).2.2 fun (u0 : Pub p × SK p) =>
      USimulation.Within.bind (sfoKeyAt_within pk₁ S₁ s₁).2.2 fun (u1 : Pub p × SK p) =>
        USimulation.Within.bind (hF pk₀ u0.2 pk₁ u1.2) fun (ct : CT p × CT p) =>
          USimulation.Within.bind (sfoDecAt_within h u0.2 ct.1).2.2 fun (k₀ : Field p) =>
            USimulation.Within.bind (sfoDecAt_within h u1.2 ct.2).2.2 fun (k₁ : Field p) =>
              (show USimulation.Within wF (pure (decide (k₀ = k₁ ∧ pk₀ ≠ pk₁)) : PublicComp (HSpec p) Bool) 0 from trivial)
    exact a.mono (by omega)
  have hbd := lazy_badAll_prob targets ({} : Cache p)
    (by rintro (⟨_, hm, _⟩ | (⟨_, hm, _⟩ | ⟨_, hm, _⟩) | ⟨_, hm, _⟩) <;> cases hm)
    (leakBindBody p h A pk₀ S₀ s₀ pk₁ S₁ s₁) (q1 + 2) (q2 + 2) (qF + 4) hw1 hw2 hwF
  refine hbd.trans ?_
  simp only [List.length_nil, collSum_zero_start]
  apply div_le_div_of_nonneg_right _ (Nat.cast_nonneg _)
  have h0 : (0 : ℝ) ≤ ((q2 + 2 : ℕ) : ℝ) := Nat.cast_nonneg _
  have hmul : ((q2 + 2 : ℕ) : ℝ) * (targets.card : ℝ) ≤ 2 * ((q2 + 2 : ℕ) : ℝ) := by
    nlinarith [htcard, h0]
  linarith

/-- **`LEAK-BIND-K-PK` (`[CDM24]`):**
Given two honestly generated Figure 5 keypairs `(pk₀, sk₀), (pk₁, sk₁)` with
secret keys (including fallback secrets `s₀, s₁`) leaked in full to `A`,
`A` cannot produce `(ct₀, ct₁)` such that `pk₀ ≠ pk₁` and
`Decaps(sk₀, ct₀) = Decaps(sk₁, ct₁)` except with probability
`(C(q₁+2, 2) + C(q₂+2, 2) + C(q_F+4, 2) + 2(q₂+2) + 1) / 2^{8·secBytes}`. -/
theorem leak_bind_k_pk (p : Profile) (h : Primitives)
    (A : Pub p → SK p → Pub p → SK p → PublicComp (HSpec p) (CT p × CT p)) (q1 q2 qF : ℕ)
    (h1 : ∀ pk₀ sk₀ pk₁ sk₁, USimulation.Within wG1 (A pk₀ sk₀ pk₁ sk₁) q1)
    (h2 : ∀ pk₀ sk₀ pk₁ sk₁, USimulation.Within wG2 (A pk₀ sk₀ pk₁ sk₁) q2)
    (hF : ∀ pk₀ sk₀ pk₁ sk₁, USimulation.Within wF  (A pk₀ sk₀ pk₁ sk₁) qF) :
    probE (JointROM.close (fun _ _ => none)
      (leakBindGame p h (fun a b => decide (a.1 = b.1 ∧ a.2.2 ≠ b.2.2)) A)) (fun b => b = true) ≤
      ((Nat.choose (q1 + 2) 2 : ℝ) + (Nat.choose (q2 + 2) 2 : ℝ) + (Nat.choose (qF + 4) 2 : ℝ) +
        2 * ((q2 + 2 : ℕ) : ℝ) + 1) / 2 ^ (8 * p.secBytes) := by
  rw [leakBind_pull_probE p h A]
  let R : ℝ := ((Nat.choose (q1 + 2) 2 : ℝ) + (Nat.choose (q2 + 2) 2 : ℝ) + (Nat.choose (qF + 4) 2 : ℝ) +
    2 * ((q2 + 2 : ℕ) : ℝ)) / Fintype.card (Field p)
  have hR0 : 0 ≤ R := by dsimp [R]; positivity
  have hstep_s1 (pk₀ S₀ s₀ pk₁ S₁) :
      probE (Games.uniform (Field p) >>= fun s₁ =>
        runLazy ({} : Cache p) (leakBindBody p h A pk₀ S₀ s₀ pk₁ S₁ s₁)) (fun r => r.1 = true) ≤
      1 / Fintype.card (Field p) + R := by
    have hb := probE_uniform_bind_split ({s₀} : Finset (Field p))
      (fun s₁ => runLazy ({} : Cache p) (leakBindBody p h A pk₀ S₀ s₀ pk₁ S₁ s₁))
      (fun r => r.1 = true) hR0
      (fun s₁ hs₁ => leak_bind_k_pk_inner p h A q1 q2 qF h1 h2 hF pk₀ S₀ s₀ pk₁ S₁ s₁
        (Ne.symm (Finset.notMem_singleton.mp hs₁)))
    rw [Finset.card_singleton, Nat.cast_one] at hb
    exact hb
  have havg {α β : Type} (d : ProbComp α) (f : α → ProbComp β) (E : β → Prop) {B : ℝ} (hB0 : 0 ≤ B)
      (hf : ∀ a, probE (f a) E ≤ B) :
      probE (d >>= f) E ≤ B := by
    unfold probE
    rw [probEvent_bind_eq_tsum]
    have hle : (∑' a : α, probOutput d a * probEvent (f a) E) ≤ ENNReal.ofReal B := by
      calc
        ∑' a : α, probOutput d a * probEvent (f a) E
            ≤ ∑' a : α, probOutput d a * ENNReal.ofReal B := by
              apply ENNReal.tsum_le_tsum; intro a
              apply mul_le_mul_left'
              have h1 := hf a
              rw [← ENNReal.ofReal_toReal (pe_ne_top _ _)]
              exact ENNReal.ofReal_le_ofReal h1
        _ = (∑' a : α, probOutput d a) * ENNReal.ofReal B := ENNReal.tsum_mul_right
        _ ≤ 1 * ENNReal.ofReal B := mul_le_mul_right'
              (le_trans le_self_add (tsum_probOutput_add_probFailure d).le) _
        _ = ENNReal.ofReal B := one_mul _
    exact (ENNReal.toReal_mono ENNReal.ofReal_ne_top hle).trans_eq (ENNReal.toReal_ofReal hB0)
  have hB0 : 0 ≤ 1 / (Fintype.card (Field p) : ℝ) + R := add_nonneg (div_nonneg zero_le_one (Nat.cast_nonneg _)) hR0
  have htotal :
      probE (do
        let (pk₀, S₀) ← (pke p h).keygen
        let s₀ ← Games.uniform (Field p)
        let (pk₁, S₁) ← (pke p h).keygen
        let s₁ ← Games.uniform (Field p)
        runLazy ({} : Cache p) (leakBindBody p h A pk₀ S₀ s₀ pk₁ S₁ s₁)) (fun r => r.1 = true) ≤
      1 / (Fintype.card (Field p) : ℝ) + R :=
    havg (pke p h).keygen _ _ hB0 fun ⟨pk₀, S₀⟩ =>
      havg (Games.uniform (Field p)) _ _ hB0 fun s₀ =>
        havg (pke p h).keygen _ _ hB0 fun ⟨pk₁, S₁⟩ =>
          hstep_s1 pk₀ S₀ s₀ pk₁ S₁
  refine htotal.trans_eq ?_
  dsimp only [R]
  rw [← add_div, card_field]
  push_cast; ring

/-- **`LEAK-BIND-K,CT-PK` (`[CDM24]`):** Direct corollary of `leak_bind_k_pk`. -/
theorem leak_bind_k_ct_pk (p : Profile) (h : Primitives)
    (A : Pub p → SK p → Pub p → SK p → PublicComp (HSpec p) (CT p × CT p)) (q1 q2 qF : ℕ)
    (h1 : ∀ pk₀ sk₀ pk₁ sk₁, USimulation.Within wG1 (A pk₀ sk₀ pk₁ sk₁) q1)
    (h2 : ∀ pk₀ sk₀ pk₁ sk₁, USimulation.Within wG2 (A pk₀ sk₀ pk₁ sk₁) q2)
    (hF : ∀ pk₀ sk₀ pk₁ sk₁, USimulation.Within wF  (A pk₀ sk₀ pk₁ sk₁) qF) :
    probE (JointROM.close (fun _ _ => none)
      (leakBindGame p h (fun a b => decide (a.1 = b.1 ∧ a.2.1 = b.2.1 ∧ a.2.2 ≠ b.2.2)) A))
      (fun b => b = true) ≤
      ((Nat.choose (q1 + 2) 2 : ℝ) + (Nat.choose (q2 + 2) 2 : ℝ) + (Nat.choose (qF + 4) 2 : ℝ) +
        2 * ((q2 + 2 : ℕ) : ℝ) + 1) / 2 ^ (8 * p.secBytes) := by
  have hle : probE (JointROM.close (fun _ _ => none)
        (leakBindGame p h (fun a b => decide (a.1 = b.1 ∧ a.2.1 = b.2.1 ∧ a.2.2 ≠ b.2.2)) A)) (fun b => b = true) ≤
      probE (JointROM.close (fun _ _ => none)
        (leakBindGame p h (fun a b => decide (a.1 = b.1 ∧ a.2.2 ≠ b.2.2)) A)) (fun b => b = true) := by
    have hfun1 : leakBindGame p h (fun a b => decide (a.1 = b.1 ∧ a.2.1 = b.2.1 ∧ a.2.2 ≠ b.2.2)) A =
        (do let (pk₀, sk₀) ← (kem p h).keygen
            let (pk₁, sk₁) ← (kem p h).keygen
            let (ct₀, ct₁) ← A pk₀ sk₀ pk₁ sk₁
            let k₀ ← (kem p h).decaps sk₀ ct₀
            let k₁ ← (kem p h).decaps sk₁ ct₁
            return (k₀, ct₀, pk₀, k₁, ct₁, pk₁)) >>= fun t =>
          pure (decide (t.1 = t.2.2.2.1 ∧ t.2.1 = t.2.2.2.2.1 ∧ t.2.2.1 ≠ t.2.2.2.2.2)) := by
      unfold leakBindGame; simp [bind_assoc]
    have hfun2 : leakBindGame p h (fun a b => decide (a.1 = b.1 ∧ a.2.2 ≠ b.2.2)) A =
        (do let (pk₀, sk₀) ← (kem p h).keygen
            let (pk₁, sk₁) ← (kem p h).keygen
            let (ct₀, ct₁) ← A pk₀ sk₀ pk₁ sk₁
            let k₀ ← (kem p h).decaps sk₀ ct₀
            let k₁ ← (kem p h).decaps sk₁ ct₁
            return (k₀, ct₀, pk₀, k₁, ct₁, pk₁)) >>= fun t =>
          pure (decide (t.1 = t.2.2.2.1 ∧ t.2.2.1 ≠ t.2.2.2.2.2)) := by
      unfold leakBindGame; simp [bind_assoc]
    rw [hfun1, hfun2]
    have hclose (P : PublicComp (HSpec p) (Field p × CT p × Pub p × Field p × CT p × Pub p))
        (f : Field p × CT p × Pub p × Field p × CT p × Pub p → Bool) :
        JointROM.close (fun _ _ => none) (P >>= fun t => pure (f t)) = JointROM.close (fun _ _ => none) P >>= fun t => pure (f t) := by
      simp only [bind_pure_comp, JointROM.close, simulateQ_map]
      let M : StateT (HSpec p).QueryCache ProbComp _ := simulateQ (idOracle ++ₛₒ randomOracle) P
      let c : (HSpec p).QueryCache := fun _ _ => none
      change Prod.fst <$> (f <$> M).run c = f <$> (Prod.fst <$> M.run c)
      rw [StateT.run_map f M c, Functor.map_map, Functor.map_map]
    rw [hclose, hclose]
    unfold probE
    apply ENNReal.toReal_mono (pe_ne_top _ _)
    simp only [probEvent_bind_eq_tsum, probEvent_pure]
    apply ENNReal.tsum_le_tsum; intro t
    by_cases hcond : t.1 = t.2.2.2.1 ∧ t.2.1 = t.2.2.2.2.1 ∧ t.2.2.1 ≠ t.2.2.2.2.2
    · simp [hcond, hcond.1, hcond.2.2]
    · simp [hcond]
  exact hle.trans (leak_bind_k_pk p h A q1 q2 qF h1 h2 hF)

/-! ### Part 3: Robustness (`SCFR-CCA`, `[GMP22]`, All 12 Profiles) -/

/-- Decapsulation oracle spec for two keys `Fin 2`. -/
abbrev twoDecSpec (p : Profile) : OracleSpec Unit := (Fin 2 × CT p) →ₒ Field p

/-- **`SCFR-CCA` game (`[GMP22]`):**
Generates two honest Figure 5 keypairs `(pk₀, sk₀), (pk₁, sk₁)`; gives `(pk₀, pk₁)`
to adaptive adversary `A` with ROM access to `(G₁, G₂, F)` AND decapsulation
oracles `Decaps(sk₀, ·)` and `Decaps(sk₁, ·)`; `A` outputs one ciphertext `ct`
and wins iff `pk₀ ≠ pk₁` and `Decaps(sk₀, ct) = Decaps(sk₁, ct)`. -/
def scfrCCAGame (p : Profile) (h : Primitives)
    (A : Pub p → Pub p → OracleComp (PublicOracles (HSpec p) ++ₒ twoDecSpec p) (CT p)) :
    PublicComp (HSpec p) Bool := do
  let (pk₀, sk₀) ← (kem p h).keygen
  let (pk₁, sk₁) ← (kem p h).keygen
  let decImpl : QueryImpl (PublicOracles (HSpec p) ++ₒ twoDecSpec p) (PublicComp (HSpec p)) :=
    idOracle ++ₛₒ ⟨fun | query () (j, ct) => (kem p h).decaps (if j = 0 then sk₀ else sk₁) ct⟩
  let ct ← simulateQ decImpl (A pk₀ pk₁)
  let k₀ ← (kem p h).decaps sk₀ ct
  let k₁ ← (kem p h).decaps sk₁ ct
  return decide (k₀ = k₁ ∧ pk₀ ≠ pk₁)

def scfrWG1 : (ℕ ⊕ HashIndex) ⊕ Unit → ℕ | .inl (.inr .G₁) => 1 | _ => 0
def scfrWG2 : (ℕ ⊕ HashIndex) ⊕ Unit → ℕ | .inl (.inr .G₂) => 1 | _ => 0
def scfrWF  : (ℕ ⊕ HashIndex) ⊕ Unit → ℕ | .inl (.inr .F)  => 1 | _ => 0
def scfrWD  : (ℕ ⊕ HashIndex) ⊕ Unit → ℕ | .inr ()         => 1 | _ => 0

private theorem scfr_sim_within {p : Profile} {α : Type} (h : Primitives) (sk₀ sk₁ : SK p)
    (P : OracleComp (PublicOracles (HSpec p) ++ₒ twoDecSpec p) α)
    (w : ℕ ⊕ HashIndex → ℕ) (wExt : (ℕ ⊕ HashIndex) ⊕ Unit → ℕ)
    (hw : ∀ i, wExt (.inl i) = w i) (cD q qD : ℕ)
    (hdec : ∀ sk ct, USimulation.Within w ((kem p h).decaps sk ct) cD)
    (hP : USimulation.Within wExt P q) (hD : USimulation.Within scfrWD P qD) :
    let decImpl : QueryImpl (PublicOracles (HSpec p) ++ₒ twoDecSpec p) (PublicComp (HSpec p)) :=
      idOracle ++ₛₒ ⟨fun | query () (j, ct) => (kem p h).decaps (if j = 0 then sk₀ else sk₁) ct⟩
    USimulation.Within w (simulateQ decImpl P) (q + cD * qD) := by
  induction P using OracleComp.inductionOn generalizing q qD with
  | pure _ | failure => trivial
  | query_bind i x k ih =>
    rcases i with pub | ⟨⟩
    · change USimulation.Within w
        (OracleComp.lift (query (spec := PublicOracles (HSpec p)) pub x) >>= fun y => simulateQ _ (k y)) _
      have hcost : w pub ≤ q := by rw [← hw pub]; exact hP.1
      refine ⟨by omega, fun y => ?_⟩
      have hsub := ih y (q - w pub) qD (by rw [← hw pub]; exact hP.2 y) (hD.2 y)
      exact hsub.mono (by omega)
    · rcases x with ⟨j, ct⟩
      obtain ⟨qD', rfl⟩ := Nat.exists_eq_succ_of_ne_zero (by have := hD.1; dsimp [scfrWD] at this; omega : qD ≠ 0)
      change USimulation.Within w ((kem p h).decaps (if j = 0 then sk₀ else sk₁) ct >>= fun y => simulateQ _ (k y)) _
      have h1 := USimulation.Within.bind (hdec (if j = 0 then sk₀ else sk₁) ct)
        (fun y => ih y (q - wExt (.inr ())) qD' (hP.2 y) (hD.2 y))
      exact h1.mono (by rw [Nat.mul_succ]; omega)

/-- **`SCFR-CCA` (`[GMP22]`, all 12 FrodoKEM & eFrodoKEM profiles):**
Reduces directly to `LEAK-BIND-K,CT-PK` (since a `LEAK` adversary knows both
secret keys and simulates every decapsulation query using 1 `G₂` and 2 `F` queries!). -/
theorem scfr_cca_bound (p : Profile) (h : Primitives)
    (A : Pub p → Pub p → OracleComp (PublicOracles (HSpec p) ++ₒ twoDecSpec p) (CT p))
    (q1 q2 qF qD : ℕ)
    (h1 : ∀ pk₀ pk₁, USimulation.Within scfrWG1 (A pk₀ pk₁) q1)
    (h2 : ∀ pk₀ pk₁, USimulation.Within scfrWG2 (A pk₀ pk₁) q2)
    (hF : ∀ pk₀ pk₁, USimulation.Within scfrWF  (A pk₀ pk₁) qF)
    (hD : ∀ pk₀ pk₁, USimulation.Within scfrWD  (A pk₀ pk₁) qD) :
    probE (JointROM.close (fun _ _ => none) (scfrCCAGame p h A)) (fun b => b = true) ≤
      ((Nat.choose (q1 + 2) 2 : ℝ) + (Nat.choose (q2 + qD + 2) 2 : ℝ) +
        (Nat.choose (qF + 2 * qD + 4) 2 : ℝ) + 2 * ((q2 + qD + 2 : ℕ) : ℝ) + 1) /
        2 ^ (8 * p.secBytes) := by
  let B : Pub p → SK p → Pub p → SK p → PublicComp (HSpec p) (CT p × CT p) :=
    fun pk₀ sk₀ pk₁ sk₁ => do
      let decImpl : QueryImpl (PublicOracles (HSpec p) ++ₒ twoDecSpec p) (PublicComp (HSpec p)) :=
        idOracle ++ₛₒ ⟨fun | query () (j, ct) => (kem p h).decaps (if j = 0 then sk₀ else sk₁) ct⟩
      let ct ← simulateQ decImpl (A pk₀ pk₁)
      return (ct, ct)
  have heq : scfrCCAGame p h A =
      leakBindGame p h (fun a b => decide (a.1 = b.1 ∧ a.2.2 ≠ b.2.2)) B := by
    unfold scfrCCAGame leakBindGame B
    simp only [bind_assoc, pure_bind]
  rw [heq]
  have b1 : ∀ pk₀ sk₀ pk₁ sk₁, USimulation.Within wG1 (B pk₀ sk₀ pk₁ sk₁) q1 := fun pk₀ sk₀ pk₁ sk₁ => by
    unfold B
    have hsim := scfr_sim_within h sk₀ sk₁ (A pk₀ pk₁) wG1 scfrWG1 (fun i => by rcases i with _ | (_ | _ | _) <;> rfl)
      0 q1 qD (fun sk ct => (sfoDecAt_within h sk ct).1) (h1 pk₀ pk₁) (hD pk₀ pk₁)
    simpa using USimulation.Within.bind hsim fun _ => (show USimulation.Within wG1 (pure _ : PublicComp (HSpec p) _) 0 from trivial)
  have b2 : ∀ pk₀ sk₀ pk₁ sk₁, USimulation.Within wG2 (B pk₀ sk₀ pk₁ sk₁) (q2 + qD) := fun pk₀ sk₀ pk₁ sk₁ => by
    unfold B
    have hsim := scfr_sim_within h sk₀ sk₁ (A pk₀ pk₁) wG2 scfrWG2 (fun i => by rcases i with _ | (_ | _ | _) <;> rfl)
      1 q2 qD (fun sk ct => (sfoDecAt_within h sk ct).2.1) (h2 pk₀ pk₁) (hD pk₀ pk₁)
    simpa [one_mul] using USimulation.Within.bind hsim fun _ => (show USimulation.Within wG2 (pure _ : PublicComp (HSpec p) _) 0 from trivial)
  have bF : ∀ pk₀ sk₀ pk₁ sk₁, USimulation.Within wF (B pk₀ sk₀ pk₁ sk₁) (qF + 2 * qD) := fun pk₀ sk₀ pk₁ sk₁ => by
    unfold B
    have hsim := scfr_sim_within h sk₀ sk₁ (A pk₀ pk₁) wF scfrWF (fun i => by rcases i with _ | (_ | _ | _) <;> rfl)
      2 qF qD (fun sk ct => (sfoDecAt_within h sk ct).2.2) (hF pk₀ pk₁) (hD pk₀ pk₁)
    simpa using USimulation.Within.bind hsim fun _ => (show USimulation.Within wF (pure _ : PublicComp (HSpec p) _) 0 from trivial)
  exact leak_bind_k_pk p h B q1 (q2 + qD) (qF + 2 * qD) b1 b2 bF

/-! ### Part 4: All Six Negative `[CDM24]` Binding Counterexamples + `MAL-BIND-K-PK` Separation -/

/-- `HON-BIND-P-Q` game (`[CDM24]`): honest keypairs, adversary sees only `(pk₀, pk₁)`. -/
def honBindGame (p : Profile) (h : Primitives)
    (pred : (Field p × CT p × Pub p) → (Field p × CT p × Pub p) → Bool)
    (A : Pub p → Pub p → PublicComp (HSpec p) (CT p × CT p)) :
    PublicComp (HSpec p) Bool :=
  leakBindGame p h pred (fun pk₀ _ pk₁ _ => A pk₀ pk₁)

/-- `MAL-BIND-P-Q` game (`[CDM24]`): adversary chooses both `(pk₀, sk₀, ct₀)` and `(pk₁, sk₁, ct₁)`. -/
def malBindGame (p : Profile) (h : Primitives)
    (pred : (Field p × CT p × Pub p) → (Field p × CT p × Pub p) → Bool)
    (A : PublicComp (HSpec p) (Pub p × SK p × CT p × Pub p × SK p × CT p)) :
    PublicComp (HSpec p) Bool := do
  let (pk₀, sk₀, ct₀, pk₁, sk₁, ct₁) ← A
  let k₀ ← (kem p h).decaps sk₀ ct₀
  let k₁ ← (kem p h).decaps sk₁ ct₁
  return pred (k₀, ct₀, pk₀) (k₁, ct₁, pk₁)

/-- Probability that two independent honest Figure 5 public keys collide. -/
def pkCollisionProb (p : Profile) (h : Primitives) : ℝ :=
  probE (do let a ← (pke p h).keygen; let b ← (pke p h).keygen; return decide (a.1 = b.1))
    (fun b => b = true)

/-- Fixed arbitrary ciphertext `(0, 0)` used by the 0-query implicit-rejection attack. -/
def zeroCT (p : Profile) : CT p :=
  (⟨fun _ _ => 0, fun _ _ => 0⟩, Vector.replicate p.saltBytes 0)

/-- The universal 0-query `HON` adversary breaking `HON/LEAK/MAL-BIND-CT-PK` and
`HON/LEAK/MAL-BIND-CT-K` on every implicitly rejecting KEM: output `(zeroCT p, zeroCT p)`. -/
def ctAttack (p : Profile) : Pub p → Pub p → PublicComp (HSpec p) (CT p × CT p) :=
  fun _ _ => pure (zeroCT p, zeroCT p)

/-- Helper: complement probability identity `probE d (¬ E) = 1 - probE d E` for total `d`. -/
private theorem probE_not_of_total {α : Type} (d : ProbComp α) (ht : probFailure d = 0) (E : α → Prop) :
    probE d (fun a => ¬ E a) = 1 - probE d E := by
  have hsum : probEvent d E + probEvent d (fun a => ¬ E a) = 1 := by
    simp only [probEvent_eq_tsum_ite, ← ENNReal.tsum_add]
    have hpt : ∀ a : α, (if E a then probOutput d a else 0) + (if ¬ E a then probOutput d a else 0) = probOutput d a := by
      intro a; by_cases h : E a <;> simp [h]
    simp_rw [hpt]
    have h1 := tsum_probOutput_add_probFailure d
    rw [ht, add_zero] at h1
    exact h1
  unfold probE
  have hreal := congrArg ENNReal.toReal hsum
  rw [ENNReal.toReal_add (pe_ne_top _ _) (pe_ne_top _ _), ENNReal.toReal_one] at hreal
  linarith

private theorem probFailure_uniform_eq_zero {X : Type} [Fintype X] [Nonempty X] :
    probFailure (Games.uniform X) = 0 := by
  rw [Games.uniform, probFailure_uniformSelectFinset]
  simp [Finset.univ_nonempty.ne_empty]

private theorem probFailure_pke_keygen (p : Profile) (h : Primitives) :
    probFailure (pke p h).keygen = 0 := by
  change probFailure (coins p >>= fun rz => pure
    (Algebraic.pkeKeygen (AlgebraicIetf.ops p h) ((AlgebraicIetf.ops p h).matrixSeed rz.2) rz.1)) = 0
  rw [bind_pure_comp, probFailure_map]
  simp [coins, probFailure_bind_eq_tsum, probFailure_uniform_eq_zero]

private theorem probFailure_runLazy_sfoKeyAt {p : Profile} (c : Cache p)
    (pk : Pub p) (S : Algebraic.Mat p.d p.n 8) (s : Field p) :
    probFailure (runLazy c (sfoKeyAt (R := Seed p) (SS := Field p) (wire p) pk S s)) = 0 := by
  unfold sfoKeyAt hquery
  change probFailure (match c.lookupG1 _ with | some y => pure _ | none => Games.uniform (Field p) >>= fun y => pure _) = 0
  cases c.lookupG1 _ with
  | some _ => simp
  | none => simp [probFailure_bind_eq_tsum, probFailure_uniform_eq_zero]

private theorem probFailure_runLazy_sfoDecAt {p : Profile} (h : Primitives) (c : Cache p)
    (sk : SK p) (ct : CT p) :
    probFailure (runLazy c (sfoDecAt (SS := Field p) (pke p h) (wire p) sk ct)) = 0 := by
  rcases sk with ⟨S, pk, s, pkh⟩; rcases ct with ⟨body, salt⟩
  unfold sfoDecAt hquery; dsimp only
  rw [runLazy_bind]
  have hqG2 (c' : Cache p) (x : List Bool) :
      probFailure (runLazy c' (OracleComp.lift (query (spec := PublicOracles (HSpec p)) (.inr .G₂) x))) = 0 := by
    change probFailure (match c'.lookupG2 x with | some _ => pure _ | none => Games.uniform (Seed p × Field p) >>= fun _ => pure _) = 0
    cases c'.lookupG2 x <;> simp [probFailure_bind_eq_tsum, probFailure_uniform_eq_zero]
  have hqF (c' : Cache p) (x : List Bool) :
      probFailure (runLazy c' (OracleComp.lift (query (spec := PublicOracles (HSpec p)) (.inr .F) x))) = 0 := by
    change probFailure (match c'.lookupF x with | some _ => pure _ | none => Games.uniform (Field p) >>= fun _ => pure _) = 0
    cases c'.lookupF x <;> simp [probFailure_bind_eq_tsum, probFailure_uniform_eq_zero]
  rw [probFailure_bind_eq_tsum, hqG2, zero_add]
  apply ENNReal.tsum_eq_zero.mpr; rintro ⟨⟨r_s, k_s⟩, c1⟩
  dsimp only; rw [runLazy_bind, probFailure_bind_eq_tsum, hqF, zero_add]
  refine mul_eq_zero_of_right _ (ENNReal.tsum_eq_zero.mpr ?_)
  rintro ⟨kAcc, c2⟩
  dsimp only; rw [runLazy_bind, probFailure_bind_eq_tsum, hqF, zero_add]
  refine mul_eq_zero_of_right _ (ENNReal.tsum_eq_zero.mpr ?_)
  rintro ⟨kRej, c3⟩
  change _ * probFailure (pure (_, c3) : ProbComp _) = 0
  simp

private theorem probE_bind_const {α β : Type} (d : ProbComp α) (ht : probFailure d = 0)
    (q : ProbComp β) (E : β → Prop) :
    probE (d >>= fun _ => q) E = probE q E := by
  unfold probE
  rw [probEvent_bind_eq_tsum, ENNReal.tsum_mul_right]
  have h1 := tsum_probOutput_add_probFailure d
  rw [ht, add_zero] at h1
  rw [h1, one_mul]

private theorem probE_bind_congr_eq {α β₁ β₂ : Type} (d : ProbComp α)
    (f : α → ProbComp β₁) (g : α → ProbComp β₂) (E₁ : β₁ → Prop) (E₂ : β₂ → Prop)
    (h : ∀ a ∈ d.support, probE (f a) E₁ = probE (g a) E₂) :
    probE (d >>= f) E₁ = probE (d >>= g) E₂ := by
  unfold probE
  rw [probEvent_bind_eq_tsum, probEvent_bind_eq_tsum]
  congr 1; apply tsum_congr; intro a
  by_cases ha : a ∈ d.support
  · have he := h a ha
    unfold probE at he
    have he' : probEvent (f a) E₁ = probEvent (g a) E₂ :=
      (ENNReal.toReal_eq_toReal_iff' (pe_ne_top _ _) (pe_ne_top _ _)).mp he
    rw [he']
  · simp [(probOutput_eq_zero_iff _ _).mpr ha]

/-- **Negative Claims 1 & 2 (`HON-BIND-CT-PK` and `LEAK-BIND-CT-PK`):**
The 0-query adversary `ctAttack p` breaks `HON-BIND-CT-PK` (and hence
`LEAK-BIND-CT-PK`) on every FrodoKEM / eFrodoKEM profile with probability
`1 - pkCollisionProb p h`. -/
theorem hon_bind_ct_pk_attack (p : Profile) (h : Primitives) :
    probE (JointROM.close (fun _ _ => none)
      (honBindGame p h (fun a b => decide (a.2.1 = b.2.1 ∧ a.2.2 ≠ b.2.2)) (ctAttack p)))
      (fun b => b = true) = 1 - pkCollisionProb p h := by
  rw [runLazy_probE_eq_close]
  have hstep : probE (runLazy ({} : Cache p)
      (honBindGame p h (fun a b => decide (a.2.1 = b.2.1 ∧ a.2.2 ≠ b.2.2)) (ctAttack p)))
      (fun r => r.1 = true) =
      probE (do let a ← (pke p h).keygen; let b ← (pke p h).keygen; return decide (a.1 ≠ b.1))
        (fun b => b = true) := by
    unfold honBindGame leakBindGame ctAttack kem saltedFO
    simp only [bind_assoc, pure_bind, true_and]
    change probE (runLazy {} ((liftM (pke p h).keygen : PublicComp (HSpec p) _) >>= _)) _ = _
    rw [runLazy_liftM]
    apply probE_bind_congr_eq; rintro ⟨pk₀, S₀⟩ _
    change probE (runLazy {} ((liftM (Games.uniform (Field p)) : PublicComp (HSpec p) _) >>= _)) _ = _
    rw [runLazy_liftM]
    refine Eq.trans (probE_bind_congr_eq (Games.uniform (Field p)) _
      (fun _ => (pke p h).keygen >>= fun b => pure (decide (pk₀ ≠ b.1)))
      (fun (r : Bool × Cache p) => r.1 = true) (fun b => b = true) ?_)
      (probE_bind_const (Games.uniform (Field p)) probFailure_uniform_eq_zero _ _)
    intro s₀ _
    rw [runLazy_bind]
    refine Eq.trans (probE_bind_congr_eq _ _
      (fun _ => (pke p h).keygen >>= fun b => pure (decide (pk₀ ≠ b.1)))
      (fun (r : Bool × Cache p) => r.1 = true) (fun b => b = true) ?_)
      (probE_bind_const _ (probFailure_runLazy_sfoKeyAt {} pk₀ S₀ s₀) _ _)
    rintro ⟨⟨pk₀', sk₀⟩, c1⟩ hr0
    have hpk0 : pk₀' = pk₀ := by
      unfold sfoKeyAt at hr0; rw [runLazy_bind] at hr0
      obtain ⟨_, _, hp⟩ := (mem_support_bind_iff ..).mp hr0
      change (_, c1) ∈ (pure ((pk₀, _), _) : ProbComp _).support at hp
      simp only [support_pure, Set.mem_singleton_iff] at hp
      exact (Prod.mk.inj (Prod.mk.inj hp).1).1
    subst hpk0
    change probE (runLazy c1 ((liftM (pke p h).keygen : PublicComp (HSpec p) _) >>= _)) _ = _
    rw [runLazy_liftM]
    apply probE_bind_congr_eq; rintro ⟨pk₁, S₁⟩ _
    change probE (runLazy c1 ((liftM (Games.uniform (Field p)) : PublicComp (HSpec p) _) >>= _)) _ = _
    rw [runLazy_liftM]
    refine Eq.trans (probE_bind_congr_eq (Games.uniform (Field p)) _
      (fun _ => pure (decide (pk₀' ≠ pk₁)))
      (fun (r : Bool × Cache p) => r.1 = true) (fun b => b = true) ?_)
      (probE_bind_const (Games.uniform (Field p)) probFailure_uniform_eq_zero _ _)
    intro s₁ _
    rw [runLazy_bind]
    refine Eq.trans (probE_bind_congr_eq _ _
      (fun _ => pure (decide (pk₀' ≠ pk₁)))
      (fun (r : Bool × Cache p) => r.1 = true) (fun b => b = true) ?_)
      (probE_bind_const _ (probFailure_runLazy_sfoKeyAt c1 pk₁ S₁ s₁) _ _)
    rintro ⟨⟨pk₁', sk₁⟩, c2⟩ hr1
    have hpk1 : pk₁' = pk₁ := by
      unfold sfoKeyAt at hr1; rw [runLazy_bind] at hr1
      obtain ⟨_, _, hp⟩ := (mem_support_bind_iff ..).mp hr1
      change (_, c2) ∈ (pure ((pk₁, _), _) : ProbComp _).support at hp
      simp only [support_pure, Set.mem_singleton_iff] at hp
      exact (Prod.mk.inj (Prod.mk.inj hp).1).1
    subst hpk1
    rw [runLazy_bind]
    refine Eq.trans (probE_bind_congr_eq _ _
      (fun _ => pure (decide (pk₀' ≠ pk₁')))
      (fun (r : Bool × Cache p) => r.1 = true) (fun b => b = true) ?_)
      (probE_bind_const _ (probFailure_runLazy_sfoDecAt h c2 sk₀ (zeroCT p)) _ _)
    rintro ⟨_, c3⟩ _
    rw [runLazy_bind]
    refine Eq.trans (probE_bind_congr_eq _ _
      (fun _ => pure (decide (pk₀' ≠ pk₁')))
      (fun (r : Bool × Cache p) => r.1 = true) (fun b => b = true) ?_)
      (probE_bind_const _ (probFailure_runLazy_sfoDecAt h c3 sk₁ (zeroCT p)) _ _)
    rintro ⟨_, c4⟩ _
    change probE (pure (decide (pk₀' ≠ pk₁'), c4) : ProbComp _) (fun r => r.1 = true) =
      probE (pure (decide (pk₀' ≠ pk₁')) : ProbComp _) (fun b => b = true)
    unfold probE; simp
  rw [hstep]
  have hne_eq : probE (do let a ← (pke p h).keygen; let b ← (pke p h).keygen; return decide (a.1 ≠ b.1)) (fun b => b = true) =
      probE (do let a ← (pke p h).keygen; let b ← (pke p h).keygen; return decide (a.1 = b.1)) (fun b => ¬ b = true) := by
    unfold probE
    simp only [probEvent_bind_eq_tsum, probEvent_pure]
    congr 1; apply tsum_congr; intro a; congr 1; apply tsum_congr; intro b
    by_cases he : a.1 = b.1 <;> simp [he]
  rw [hne_eq]
  apply probE_not_of_total
  simp [probFailure_bind_eq_tsum, probFailure_pke_keygen]

/-- **Negative Claim 2 (`LEAK-BIND-CT-PK`):** Identical 0-query attack works in `LEAK`. -/
theorem leak_bind_ct_pk_attack (p : Profile) (h : Primitives) :
    probE (JointROM.close (fun _ _ => none)
      (leakBindGame p h (fun a b => decide (a.2.1 = b.2.1 ∧ a.2.2 ≠ b.2.2))
        (fun pk₀ _ pk₁ _ => ctAttack p pk₀ pk₁)))
      (fun b => b = true) = 1 - pkCollisionProb p h :=
  hon_bind_ct_pk_attack p h

/-- **Negative Claim 3 (`MAL-BIND-CT-PK`):** Explicit 0-query malicious adversary
wins `MAL-BIND-CT-PK` with exact probability `1`! -/
theorem mal_bind_ct_pk_attack (p : Profile) (h : Primitives) :
    ∃ A : PublicComp (HSpec p) (Pub p × SK p × CT p × Pub p × SK p × CT p),
      probE (JointROM.close (fun _ _ => none)
        (malBindGame p h (fun a b => decide (a.2.1 = b.2.1 ∧ a.2.2 ≠ b.2.2)) A))
        (fun b => b = true) = 1 := by
  let pk₀ : Pub p := ⟨Vector.replicate 16 0, fun _ _ => 0⟩
  let pk₁ : Pub p := ⟨Vector.replicate 16 1, fun _ _ => 0⟩
  have hne : pk₀ ≠ pk₁ := by
    intro heq
    have h0 := congrArg (fun x : Pub p => x.seedA.get ⟨0, by decide⟩) heq
    change (0 : UInt8) = 1 at h0
    exact absurd h0 (by decide)
  let sk₀ : SK p := (fun _ _ => 0, pk₀, Vector.replicate _ 0, Vector.replicate _ 0)
  let sk₁ : SK p := (fun _ _ => 0, pk₁, Vector.replicate _ 0, Vector.replicate _ 0)
  refine ⟨pure (pk₀, sk₀, zeroCT p, pk₁, sk₁, zeroCT p), ?_⟩
  rw [runLazy_probE_eq_close]
  unfold malBindGame kem saltedFO
  simp only [pure_bind, true_and]
  rw [runLazy_bind]
  refine Eq.trans (probE_bind_congr_eq _ _ (fun _ => pure true) (fun (r : Bool × Cache p) => r.1 = true) (fun b => b = true) ?_) ?_
  · rintro ⟨_, c1⟩ _
    rw [runLazy_bind]
    refine Eq.trans (probE_bind_congr_eq _ _ (fun _ => pure true) (fun (r : Bool × Cache p) => r.1 = true) (fun b => b = true) ?_)
      (probE_bind_const _ (probFailure_runLazy_sfoDecAt h c1 sk₁ (zeroCT p)) _ _)
    rintro ⟨_, c2⟩ _
    change probE (pure (decide (pk₀ ≠ pk₁), c2) : ProbComp _) (fun r => r.1 = true) =
      probE (pure true : ProbComp Bool) (fun b => b = true)
    unfold probE; simp [hne]
  · rw [probE_bind_const _ (probFailure_runLazy_sfoDecAt h {} sk₀ (zeroCT p))]
    unfold probE; simp

/-- **Negative Claims 4 & 5 (`HON-BIND-CT-K` and `LEAK-BIND-CT-K`):**
The exact same 0-query adversary `ctAttack p` breaks `HON-BIND-CT-K` (and hence
`LEAK-BIND-CT-K`) with probability at least
`1 - pkCollisionProb p h - 13 / 2^{8·secBytes}`!
(Indeed: if `ct₀ = ct₁` and `pk₀ ≠ pk₁`, then `K₀ = K₁` is a `LEAK-BIND-K-PK`
win for `q₁ = q₂ = q_F = 0`, whose probability is at most
`(C(2,2) + C(2,2) + C(4,2) + 4 + 1) / 2^{8·secBytes} = 13 / 2^{8·secBytes}`!) -/
theorem hon_bind_ct_k_attack (p : Profile) (h : Primitives) :
    1 - pkCollisionProb p h - 13 / (2 : ℝ) ^ (8 * p.secBytes) ≤
      probE (JointROM.close (fun _ _ => none)
        (honBindGame p h (fun a b => decide (a.2.1 = b.2.1 ∧ a.1 ≠ b.1)) (ctAttack p)))
        (fun b => b = true) := by
  -- Notice: for `ctAttack p` (`ct₀ = ct₁ = zeroCT p`), whenever `pk₀ ≠ pk₁` holds,
  -- EITHER `K₀ ≠ K₁` (HON-BIND-CT-K win!) OR `K₀ = K₁ ∧ pk₀ ≠ pk₁` (LEAK-BIND-K-PK win!).
  have hpk := hon_bind_ct_pk_attack p h
  have hbind := leak_bind_k_pk p h (fun pk₀ _ pk₁ _ => ctAttack p pk₀ pk₁) 0 0 0
    (fun _ _ _ _ => trivial) (fun _ _ _ _ => trivial) (fun _ _ _ _ => trivial)
  -- Numerator: C(2,2) + C(2,2) + C(4,2) + 2*2 + 1 = 1 + 1 + 6 + 4 + 1 = 13!
  have hnum : ((Nat.choose (0 + 2) 2 : ℝ) + (Nat.choose (0 + 2) 2 : ℝ) + (Nat.choose (0 + 4) 2 : ℝ) +
      2 * ((0 + 2 : ℕ) : ℝ) + 1) = 13 := by norm_num [Nat.choose]
  rw [hnum] at hbind
  -- Union bound on the single shared game trace `(k₀, ct₀, pk₀, k₁, ct₁, pk₁)`:
  let trace : PublicComp (HSpec p) (Field p × CT p × Pub p × Field p × CT p × Pub p) := do
    let (pk₀, sk₀) ← (kem p h).keygen
    let (pk₁, sk₁) ← (kem p h).keygen
    let (ct₀, ct₁) ← ctAttack p pk₀ pk₁
    let k₀ ← (kem p h).decaps sk₀ ct₀
    let k₁ ← (kem p h).decaps sk₁ ct₁
    return (k₀, ct₀, pk₀, k₁, ct₁, pk₁)
  have hmap (f : Field p × CT p × Pub p × Field p × CT p × Pub p → Bool) :
      JointROM.close (fun _ _ => none) (trace >>= fun t => pure (f t)) =
      JointROM.close (fun _ _ => none) trace >>= fun t => pure (f t) := by
    simp only [bind_pure_comp, JointROM.close, simulateQ_map]
    let M : StateT (HSpec p).QueryCache ProbComp _ := simulateQ (idOracle ++ₛₒ randomOracle) trace
    let c : (HSpec p).QueryCache := fun _ _ => none
    change Prod.fst <$> (f <$> M).run c = f <$> (Prod.fst <$> M.run c)
    rw [StateT.run_map f M c, Functor.map_map, Functor.map_map]
  have heq_pk : honBindGame p h (fun a b => decide (a.2.1 = b.2.1 ∧ a.2.2 ≠ b.2.2)) (ctAttack p) =
      trace >>= fun t => pure (decide (t.2.1 = t.2.2.2.2.1 ∧ t.2.2.1 ≠ t.2.2.2.2.2)) := by
    unfold honBindGame leakBindGame trace; simp [bind_assoc]
  have heq_k : honBindGame p h (fun a b => decide (a.2.1 = b.2.1 ∧ a.1 ≠ b.1)) (ctAttack p) =
      trace >>= fun t => pure (decide (t.2.1 = t.2.2.2.2.1 ∧ t.1 ≠ t.2.2.2.1)) := by
    unfold honBindGame leakBindGame trace; simp [bind_assoc]
  have heq_b : leakBindGame p h (fun a b => decide (a.1 = b.1 ∧ a.2.2 ≠ b.2.2)) (fun pk₀ _ pk₁ _ => ctAttack p pk₀ pk₁) =
      trace >>= fun t => pure (decide (t.1 = t.2.2.2.1 ∧ t.2.2.1 ≠ t.2.2.2.2.2)) := by
    unfold leakBindGame trace; simp [bind_assoc]
  rw [heq_pk, hmap] at hpk
  rw [heq_b, hmap] at hbind
  rw [heq_k, hmap]
  have hunion :
      probE (JointROM.close (fun _ _ => none) trace >>= fun t => pure (decide (t.2.1 = t.2.2.2.2.1 ∧ t.2.2.1 ≠ t.2.2.2.2.2))) (fun b => b = true) ≤
      probE (JointROM.close (fun _ _ => none) trace >>= fun t => pure (decide (t.2.1 = t.2.2.2.2.1 ∧ t.1 ≠ t.2.2.2.1))) (fun b => b = true) +
      probE (JointROM.close (fun _ _ => none) trace >>= fun t => pure (decide (t.1 = t.2.2.2.1 ∧ t.2.2.1 ≠ t.2.2.2.2.2))) (fun b => b = true) := by
    unfold probE
    rw [← ENNReal.toReal_add (pe_ne_top _ _) (pe_ne_top _ _)]
    apply ENNReal.toReal_mono (ENNReal.add_ne_top.mpr ⟨pe_ne_top _ _, pe_ne_top _ _⟩)
    simp only [probEvent_bind_eq_tsum, probEvent_pure, ← ENNReal.tsum_add]
    apply ENNReal.tsum_le_tsum; intro t
    by_cases hct : t.2.1 = t.2.2.2.2.1 <;> by_cases hpk' : t.2.2.1 ≠ t.2.2.2.2.2 <;> by_cases hk : t.1 = t.2.2.2.1 <;>
      simp [hct, hpk', hk]
  linarith

/-- **Negative Claim 5 (`LEAK-BIND-CT-K`):** Same 0-query adversary breaks `LEAK-BIND-CT-K`. -/
theorem leak_bind_ct_k_attack (p : Profile) (h : Primitives) :
    1 - pkCollisionProb p h - 13 / (2 : ℝ) ^ (8 * p.secBytes) ≤
      probE (JointROM.close (fun _ _ => none)
        (leakBindGame p h (fun a b => decide (a.2.1 = b.2.1 ∧ a.1 ≠ b.1))
          (fun pk₀ _ pk₁ _ => ctAttack p pk₀ pk₁)))
        (fun b => b = true) :=
  hon_bind_ct_k_attack p h

/-- **Negative Claim 6 (`MAL-BIND-CT-K`):** Same 0-query attack lifts to `MAL-BIND-CT-K`. -/
theorem mal_bind_ct_k_attack (p : Profile) (h : Primitives) :
    ∃ A : PublicComp (HSpec p) (Pub p × SK p × CT p × Pub p × SK p × CT p),
      1 - pkCollisionProb p h - 13 / (2 : ℝ) ^ (8 * p.secBytes) ≤
        probE (JointROM.close (fun _ _ => none)
          (malBindGame p h (fun a b => decide (a.2.1 = b.2.1 ∧ a.1 ≠ b.1)) A))
          (fun b => b = true) := by
  let A_mal : PublicComp (HSpec p) (Pub p × SK p × CT p × Pub p × SK p × CT p) := do
    let (pk₀, sk₀) ← (kem p h).keygen
    let (pk₁, sk₁) ← (kem p h).keygen
    return (pk₀, sk₀, zeroCT p, pk₁, sk₁, zeroCT p)
  refine ⟨A_mal, ?_⟩
  have heq : malBindGame p h (fun a b => decide (a.2.1 = b.2.1 ∧ a.1 ≠ b.1)) A_mal =
      honBindGame p h (fun a b => decide (a.2.1 = b.2.1 ∧ a.1 ≠ b.1)) (ctAttack p) := by
    unfold malBindGame A_mal honBindGame leakBindGame ctAttack
    simp [bind_assoc]
  rw [heq]
  exact hon_bind_ct_k_attack p h

/-- **Tightness of `LEAK` vs `MAL` for `BIND-K-PK`:**
Unlike `LEAK-BIND-K-PK`, `MAL-BIND-K-PK` FAILS with probability `1`: a malicious
adversary sets two distinct public keys `(pk₀, pk₁)` with identical secret
fallback `s₀ = s₁ = s` and identical decapsulation-rejecting ciphertext `ct`
(so both `Decaps` return `F(ct, s)`!). -/
theorem mal_bind_k_pk_attack (p : Profile) (h : Primitives)
    (hdiff : ∃ (pk₀ pk₁ : Pub p) (S₀ S₁ : Algebraic.Mat p.d p.n 8) (ct : CT p),
      pk₀ ≠ pk₁ ∧
      (∀ r : Seed p, ct.1 ≠ (pke p h).encrypt pk₀ ((pke p h).decrypt S₀ ct.1) r) ∧
      (∀ r : Seed p, ct.1 ≠ (pke p h).encrypt pk₁ ((pke p h).decrypt S₁ ct.1) r)) :
    ∃ A : PublicComp (HSpec p) (Pub p × SK p × CT p × Pub p × SK p × CT p),
      probE (JointROM.close (fun _ _ => none)
        (malBindGame p h (fun a b => decide (a.1 = b.1 ∧ a.2.2 ≠ b.2.2)) A))
        (fun b => b = true) = 1 := by
  obtain ⟨pk₀, pk₁, S₀, S₁, ct, hne, hrej0, hrej1⟩ := hdiff
  let s : Field p := Vector.replicate _ 0
  let sk₀ : SK p := (S₀, pk₀, s, Vector.replicate _ 0)
  let sk₁ : SK p := (S₁, pk₁, s, Vector.replicate _ 0)
  refine ⟨pure (pk₀, sk₀, ct, pk₁, sk₁, ct), ?_⟩
  rw [runLazy_probE_eq_close]
  have hfail : probFailure (runLazy ({} : Cache p)
      (malBindGame p h (fun a b => decide (a.1 = b.1 ∧ a.2.2 ≠ b.2.2))
        (pure (pk₀, sk₀, ct, pk₁, sk₁, ct)))) = 0 := by
    unfold malBindGame kem saltedFO
    simp only [pure_bind]
    rw [runLazy_bind, probFailure_bind_eq_tsum, probFailure_runLazy_sfoDecAt, zero_add]
    apply ENNReal.tsum_eq_zero.mpr; rintro ⟨k₀, c1⟩
    dsimp only; rw [runLazy_bind, probFailure_bind_eq_tsum, probFailure_runLazy_sfoDecAt, zero_add]
    refine mul_eq_zero_of_right _ (ENNReal.tsum_eq_zero.mpr ?_)
    rintro ⟨k₁, c2⟩
    change _ * probFailure (pure (_, c2) : ProbComp _) = 0
    simp
  have hfun : ∀ {α : Type} (c' : Cache p) (P : PublicComp (HSpec p) α) (r : α × Cache p),
      (∀ a v₁ v₂, (a, v₁) ∈ c'.f → (a, v₂) ∈ c'.f → v₁ = v₂) →
      r ∈ (runLazy c' P).support →
      (∀ a v₁ v₂, (a, v₁) ∈ r.2.f → (a, v₂) ∈ r.2.f → v₁ = v₂) := by
    intro α c' P; induction P using OracleComp.inductionOn generalizing c' with
    | pure a => intro r hf hr; simp [runLazy, OracleComp.construct'] at hr; rcases hr with ⟨_, rfl⟩; exact hf
    | failure => intro r _ hr; simp [runLazy, OracleComp.construct'] at hr
    | query_bind i x k ih =>
      intro r hf hr
      rcases i with n | hi
      · cases x
        change r ∈ ((liftM (query (spec := unifSpec) n ()) : ProbComp _) >>= fun y => runLazy c' (k y)).support at hr
        obtain ⟨y, _, hy⟩ := (mem_support_bind_iff ..).mp hr
        change r ∈ (runLazy c' (k y)).support at hy
        exact ih y c' r hf hy
      · cases hi with
        | G₁ =>
          change r ∈ (match c'.lookupG1 x with | some y => runLazy c' (k y) | none => _).support at hr
          cases hl : c'.lookupG1 x with
          | some y => rw [hl] at hr; exact ih y c' r hf hr
          | none =>
            rw [hl] at hr; dsimp only at hr
            obtain ⟨y, _, hy⟩ := (mem_support_bind_iff ..).mp hr
            exact ih y { c' with g1 := (x, y) :: c'.g1 } r hf hy
        | G₂ =>
          change r ∈ (match c'.lookupG2 x with | some y => runLazy c' (k y) | none => _).support at hr
          cases hl : c'.lookupG2 x with
          | some y => rw [hl] at hr; exact ih y c' r hf hr
          | none =>
            rw [hl] at hr; dsimp only at hr
            obtain ⟨y, _, hy⟩ := (mem_support_bind_iff ..).mp hr
            exact ih y { c' with g2 := (x, y) :: c'.g2 } r hf hy
        | F =>
          change r ∈ (match c'.lookupF x with | some y => runLazy c' (k y) | none => _).support at hr
          cases hl : c'.lookupF x with
          | some y => rw [hl] at hr; exact ih y c' r hf hr
          | none =>
            rw [hl] at hr; dsimp only at hr
            obtain ⟨y, _, hy⟩ := (mem_support_bind_iff ..).mp hr
            apply ih y { c' with f := (x, y) :: c'.f } r _ hy
            intro a v₁ v₂ hm1 hm2
            have hnotmem : ∀ v, (x, v) ∉ c'.f := fun v hv => by
              unfold Cache.lookupF at hl
              simp only [Option.map_eq_none_iff, List.find?_eq_none, decide_eq_true_eq] at hl
              exact hl (x, v) hv rfl
            rcases List.mem_cons.mp hm1 with ⟨rfl, rfl⟩ | h1' <;>
              rcases List.mem_cons.mp hm2 with ⟨_, rfl⟩ | h2'
            · rfl
            · exact (hnotmem v₂ h2').elim
            · exact (hnotmem v₁ h1').elim
            · exact hf a v₁ v₂ h1' h2'
  have hall : ∀ r ∈ (runLazy ({} : Cache p)
      (malBindGame p h (fun a b => decide (a.1 = b.1 ∧ a.2.2 ≠ b.2.2))
        (pure (pk₀, sk₀, ct, pk₁, sk₁, ct)))).support, r.1 = true := by
    rintro ⟨b, cEnd⟩ hmem
    have hcf_fun := hfun {} _ (b, cEnd) (fun _ _ _ hm => by cases hm) hmem
    unfold malBindGame kem saltedFO at hmem
    simp only [pure_bind] at hmem
    rw [runLazy_bind] at hmem
    obtain ⟨⟨k₀, c1⟩, hdec0, h2⟩ := (mem_support_bind_iff ..).mp hmem
    dsimp only at h2; rw [runLazy_bind] at h2
    obtain ⟨⟨k₁, c2⟩, hdec1, h3⟩ := (mem_support_bind_iff ..).mp h2
    change (b, cEnd) ∈ (pure (decide (k₀ = k₁ ∧ pk₀ ≠ pk₁), c2) : ProbComp _).support at h3
    simp only [support_pure, Set.mem_singleton_iff] at h3
    obtain ⟨rfl, hce⟩ := Prod.mk.inj h3
    obtain ⟨rk₀, _, hf0⟩ := sfoDecAt_mem_cache h {} sk₀ ct (k₀, c1) hdec0
    obtain ⟨rk₁, _, hf1⟩ := sfoDecAt_mem_cache h c1 sk₁ ct (k₁, c2) hdec1
    have hf0' := runLazy_mono_f c1 _ _ hf0 _ hdec1
    have hb0 : decBranch p h sk₀ ct rk₀ = s := by simp [decBranch, sk₀, hrej0 rk₀.1]
    have hb1 : decBranch p h sk₁ ct rk₁ = s := by simp [decBranch, sk₁, hrej1 rk₁.1]
    rw [hb0] at hf0'; rw [hb1] at hf1
    rw [← hce] at hf0' hf1
    have heqK : k₀ = k₁ := hcf_fun _ _ _ hf0' hf1
    simp [heqK, hne]
  have hnot0 : probE (runLazy ({} : Cache p)
      (malBindGame p h (fun a b => decide (a.1 = b.1 ∧ a.2.2 ≠ b.2.2))
        (pure (pk₀, sk₀, ct, pk₁, sk₁, ct)))) (fun r => ¬ r.1 = true) = 0 := by
    unfold probE
    have hz : probEvent (runLazy ({} : Cache p)
        (malBindGame p h (fun a b => decide (a.1 = b.1 ∧ a.2.2 ≠ b.2.2))
          (pure (pk₀, sk₀, ct, pk₁, sk₁, ct)))) (fun r => ¬ r.1 = true) = 0 := by
      rw [probEvent_eq_tsum_ite]
      apply ENNReal.tsum_eq_zero.mpr; intro r
      by_cases hm : r ∈ (runLazy ({} : Cache p)
          (malBindGame p h (fun a b => decide (a.1 = b.1 ∧ a.2.2 ≠ b.2.2))
            (pure (pk₀, sk₀, ct, pk₁, sk₁, ct)))).support
      · rw [if_neg (not_not.mpr (hall r hm))]
      · rw [(probOutput_eq_zero_iff _ _).mpr hm]; split_ifs <;> rfl
    rw [hz]; simp
  have hcomp := probE_not_of_total _ hfail (fun r => r.1 = true)
  linarith

end
end Frodo.Security.Section73.RobustnessBinding
