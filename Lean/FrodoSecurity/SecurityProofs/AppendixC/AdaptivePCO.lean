import SecurityProofs.AppendixC.TransformAudit
import SecurityProofs.Correctness.CorrectnessBudget

/-! Adaptive plaintext checking for the keyed ST oracle. A coin-table address
contains the user, plaintext and salt. Fix the generated keys, and draw a fresh
coin independently the first time an address is visited, on either interface. -/
namespace Frodo.Security.AdaptivePCO
open scoped ENNReal BigOperators
open CorrectnessBudget
noncomputable section

variable {PK SK C M R Salt : Type} [DecidableEq C] [DecidableEq M] [DecidableEq Salt]
abbrev Address (u : ℕ) (M Salt : Type) := Fin u × M × Salt
abbrev Keys (u : ℕ) (PK SK : Type) := Fin u → PK × SK

/-- The secret plaintext check equals public re-encryption equality followed
by the base decryption correctness check. No query at a decrypted *different*
plaintext can affect the answer. This holds for every fixed oracle table. -/
theorem checked_iff (P : STU.Base PK SK C M R) (G : M → Salt → R) (pk : PK) (sk : SK)
    (m : M) (s : Salt) (c : C) : STU.checked P G pk sk (c,s) = some m ↔
      c = P.enc pk m (G m s) ∧ P.dec sk c = some m := by
  cases hd : P.dec sk c with
  | none => simp [STU.checked, hd]
  | some x =>
    by_cases he : x = m
    · subst x; simp [STU.checked, hd]
    · simp only [STU.checked, hd, Option.bind_some, Option.some.injEq, he, and_false, iff_false]
      change (if c = P.enc pk x (G x s) then some x else none) ≠ some m
      split <;> simp [he]

inductive Program (Addr C R : Type) where
  | done (win : Bool)
  | get (a : Addr) (next : R → Program Addr C R)
  | check (a : Addr) (c : C) (next : Bool → Program Addr C R)

abbrev Cache (Addr R : Type) := Addr → Option R

def domain (cache : Cache A R) : Set A := {a | (cache a).isSome}

def store [DecidableEq A] (cache : Cache A R) (a : A) (r : R) : Cache A R :=
  Function.update cache a (some r)

private theorem domain_store [DecidableEq A] (cache : Cache A R) (a : A) (r : R) :
    domain (store cache a r) = insert a (domain cache) := by
  ext b
  by_cases e : b = a <;> simp [domain,store,e,Function.update_of_ne]

def fresh (cache : Cache A R) (χ : PMF R) (a : A) : PMF R :=
  (cache a).elim χ PMF.pure

/-- An upper bound on fresh addresses along every branch. Repeated G and PCO
queries at a known address incur zero additional trial cost. -/
def cost (known : Set A) (a : A) : ℕ := by classical exact if a ∈ known then 0 else 1

def Budget (known : Set A) (q : ℕ) : Program A C R → Prop
  | .done _ => True
  | .get a k => ∃ t, t + cost known a ≤ q ∧ ∀ x, Budget (insert a known) t (k x)
  | .check a _ k => ∃ t, t + cost known a ≤ q ∧ ∀ b, Budget (insert a known) t (k b)

def good (P : STU.Base PK SK C M R) (ks : Keys u PK SK) (a : Address u M Salt) (r : R) :=
  P.dec (ks a.1).2 (P.enc (ks a.1).1 a.2.1 r) = some a.2.1

instance (P : STU.Base PK SK C M R) (ks : Keys u PK SK) (a : Address u M Salt) (r : R) :
    Decidable (good P ks a r) := inferInstanceAs (Decidable (_ = _))

def clean (P : STU.Base PK SK C M R) (ks : Keys u PK SK) (cache : Cache (Address u M Salt) R) :=
  ∀ a r, cache a = some r → good P ks a r

omit [DecidableEq C] in
private theorem clean_store (P : STU.Base PK SK C M R) (ks : Keys u PK SK)
    (cache : Cache (Address u M Salt) R) (hc : clean P ks cache) (a : Address u M Salt) (r : R)
    (h : good P ks a r) : clean P ks (store cache a r) := by
  intro b s hs
  by_cases e : b = a
  · subst b; simp [store] at hs; simpa [← hs] using h
  · exact hc b s (by simpa [store, Function.update_of_ne e] using hs)

/-- True selects the secret-key plaintext check. False selects the public
re-encryption check. The comparison operates on the candidate message, as
justified for every fixed lazy-table completion by `checked_iff`. -/
def response (secret : Bool) (P : STU.Base PK SK C M R) (ks : Keys u PK SK)
    (a : Address u M Salt) (c : C) (r : R) : Bool :=
  decide (c = P.enc (ks a.1).1 a.2.1 r) && (!secret || decide (good P ks a r))

def run (secret : Bool) (P : STU.Base PK SK C M R) (ks : Keys u PK SK) (χ : PMF R)
    (cache : Cache (Address u M Salt) R) : Program (Address u M Salt) C R → PMF Bool
  | .done b => PMF.pure b
  | .get a k => (fresh cache χ a).bind fun r => run secret P ks χ (store cache a r) (k r)
  | .check a c k => (fresh cache χ a).bind fun r =>
      run secret P ks χ (store cache a r) (k (response secret P ks a c r))

def loss (P : STU.Base PK SK C M R) (χ : PMF R) (key : PK × SK) (m : M) : ℝ≥0∞ :=
  ∑' r, χ r * (if P.dec key.2 (P.enc key.1 m r) = some m then 0 else 1)

/-- A discrete mixture preserves a pointwise additive bound in expectation. -/
private theorem mix_le (π : PMF X) (f g : X → PMF Bool) (L : X → ℝ≥0∞)
    (h : ∀ x, f x true ≤ g x true + L x) :
    (π.bind f) true ≤ (π.bind g) true + ∑' x, π x * L x := by
  simp only [PMF.bind_apply]
  rw [← ENNReal.tsum_add]
  exact ENNReal.tsum_le_tsum fun x => by rw [← mul_add]; exact mul_le_mul_left' (h x) _

omit [DecidableEq C] [DecidableEq Salt] in
private theorem risk (P : STU.Base PK SK C M R) (ks : Keys u PK SK) (χ : PMF R)
    (cache : Cache (Address u M Salt) R) (a : Address u M Salt) (hc : clean P ks cache)
    (δ : ℝ≥0∞) (bound : loss P χ (ks a.1) a.2.1 ≤ δ) :
    (∑' r, fresh cache χ a r * (if good P ks a r then 0 else (1:ℝ≥0∞))) ≤ cost (domain cache) a * δ := by
  cases h : cache a with
  | none =>
    simp [fresh, h, cost, domain, good]
    rw [loss] at bound
    refine (tsum_congr fun r => ?_).le.trans bound
    split_ifs with h1 <;> simp [h1]
  | some r =>
    simp [fresh,h,cost,domain,PMF.pure_apply]
    rintro i hi rfl
    exact hi (hc _ _ h)

private theorem step (P : STU.Base PK SK C M R) (ks : Keys u PK SK) (χ : PMF R)
    (cache : Cache (Address u M Salt) R) (a : Address u M Salt) (hc : clean P ks cache)
    (q t : ℕ) (δ : ℝ≥0∞) (ht : t + cost (domain cache) a ≤ q)
    (hδ : loss P χ (ks a.1) a.2.1 ≤ δ) (f g : R → PMF Bool)
    (ok : ∀ r, good P ks a r → f r true ≤ g r true + t*δ) :
    ((fresh cache χ a).bind f) true ≤ ((fresh cache χ a).bind g) true + q*δ := by
  let bad := fun r => if good P ks a r then 0 else (1:ℝ≥0∞)
  have h : ∀ r, f r true ≤ g r true + (t*δ + bad r) := by
    intro r
    by_cases hr : good P ks a r
    · simpa [bad,hr] using ok r hr
    · simp only [bad,hr,if_false]
      exact (PMF.coe_le_one (f r) true).trans ((show (1:ℝ≥0∞) ≤ t*δ + 1 from le_add_self).trans le_add_self)
  refine (mix_le _ _ _ _ h).trans (add_le_add le_rfl ?_)
  simp only [mul_add, ENNReal.tsum_add, ENNReal.tsum_mul_right, PMF.tsum_coe, one_mul]
  calc
    _ ≤ t*δ + cost (domain cache) a * δ := add_le_add le_rfl (risk P ks χ cache a hc δ hδ)
    _ = ((t + cost (domain cache) a : ℕ) : ℝ≥0∞) * δ := by push_cast; ring
    _ ≤ q*δ := mul_le_mul_right' (by exact_mod_cast ht) _

/-- Conditional on fixed keys and a clean cache, adaptive real and simulated
win probabilities differ in either direction by at most q times the maximum
per-user, per-message conditional base failure. The sampled coin at each new
address is independent of the complete prior transcript. -/
theorem conditional_le (P : STU.Base PK SK C M R) (ks : Keys u PK SK) (χ : PMF R)
    (aTree : Program (Address u M Salt) C R) (x y : Bool)
    (δ : ℝ≥0∞) (hδ : ∀ j m, loss P χ (ks j) m ≤ δ)
    (cache : Cache (Address u M Salt) R) (hc : clean P ks cache) (q : ℕ)
    (hb : Budget (domain cache) q aTree) :
    run x P ks χ cache aTree true ≤ run y P ks χ cache aTree true + q*δ := by
  induction aTree generalizing cache q with
  | done b => simp [run]
  | get a k ih =>
    obtain ⟨t,ht,hb⟩ := hb
    apply step P ks χ cache a hc q t δ ht (hδ _ _)
    intro r hr
    exact ih r (store cache a r) (clean_store _ _ _ hc _ r hr) t (by rw [domain_store]; exact hb r)
  | check a c k ih =>
    obtain ⟨t,ht,hb⟩ := hb
    apply step P ks χ cache a hc q t δ ht (hδ _ _)
    intro r hr
    have same : response x P ks a c r = response y P ks a c r := by simp [response,hr]
    simp only [same]
    exact ih _ (store cache a r) (clean_store _ _ _ hc _ r hr) t (by rw [domain_store]; exact hb _)

section
variable [Fintype PK] [Fintype SK] [Fintype M]

/-- Sample the independent user keys, let the adversary choose a stochastic
decision tree after seeing the keys, and run the adaptive oracle from empty
state. The same strategy is used in both games. -/
def game (secret : Bool) (P : STU.Base PK SK C M R) (keygen : PMF (PK × SK)) (χ : PMF R) (u : ℕ)
    (strategy : (Fin u → PK) → PMF (Program (Address u M Salt) C R)) : PMF Bool :=
  (sampleKeys keygen u).bind fun ks => (strategy (fun i => (ks i).1)).bind fun T =>
    run secret P ks χ (fun _ => none) T

theorem game_le (P : STU.Base PK SK C M R) (keygen : PMF (PK × SK)) (χ : PMF R) (u q : ℕ)
    (strategy : (Fin u → PK) → PMF (Program (Address u M Salt) C R))
    (h : ∀ pks T, T ∈ (strategy pks).support → Budget ∅ q T) (x y : Bool) :
    game x P keygen χ u strategy true ≤ game y P keygen χ u strategy true +
      q * multiUserFailure keygen (loss P χ) u := by
  classical
  let δ := fun ks : Keys u PK SK => Finset.univ.sup fun j => worstMessage (loss P χ) (ks j)
  let keylaw := sampleKeys keygen u
  let picks := fun ks : Keys u PK SK => strategy (fun i => (ks i).1)
  let eval := fun (b : Bool) (ks : Keys u PK SK) (T : Program (Address u M Salt) C R) =>
    run b P ks χ (fun _ => none) T
  have hk (ks : Keys u PK SK) : ((picks ks).bind (eval x ks)) true ≤
      ((picks ks).bind (eval y ks)) true + q*δ ks := by
    rw [PMF.bind_apply, PMF.bind_apply]
    calc
      _ ≤ ∑' T, picks ks T * ((eval y ks T) true + q*δ ks) := by
        apply ENNReal.tsum_le_tsum
        intro T
        by_cases h0 : picks ks T = 0
        · simp [h0]
        · apply mul_le_mul_left'
          apply conditional_le
          · intro j m
            exact le_trans (Finset.le_sup (Finset.mem_univ m)) (Finset.le_sup (f := fun i => worstMessage (loss P χ) (ks i)) (Finset.mem_univ j))
          · simp [clean]
          · have empty : domain (fun _ : Address u M Salt => (none : Option R)) = ∅ := by ext; simp [domain]
            rw [empty]
            exact h _ T ((PMF.mem_support_iff _ _).2 h0)
      _ = _ := by simp only [mul_add, ENNReal.tsum_add, ENNReal.tsum_mul_right, PMF.tsum_coe, one_mul]
  apply (mix_le keylaw _ _ _ hk).trans_eq
  congr 1
  rw [multiUserFailure,mean,tsum_fintype,Finset.mul_sum]
  apply Finset.sum_congr rfl
  intro k _
  change keylaw k * (q*δ k) = q*(keylaw k * δ k)
  ring

end
end
end Frodo.Security.AdaptivePCO
