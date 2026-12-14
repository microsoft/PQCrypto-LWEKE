import SecurityProofs.GHS.CheckLoss

/-! Couple the real, fresh and monitoring executions until a public read
overlaps a challenge or two challenges share a point. Hidden points remain
private to the real cache, so they incur no decryption-error charge. -/
namespace Frodo.Security.GHS.Theorem7.Joint
open Games OracleComp OracleSpec UChallenge STCoinReplace
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

variable {PK SK C M S R : Type} {u : ℕ}
  [DecidableEq PK] [DecidableEq M] [DecidableEq S] [DecidableEq C]
  [Fintype M] [Nonempty M] [Fintype R] [Nonempty R] [SelectableType R]

def fee (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) (risk : Bool) (q : ℕ) : ℝ≥0∞ :=
  if risk then (q:ℝ≥0∞) * keyLoss P ks else 0

structure Inv (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) (risk : Bool)
    (rc ic : Cache ((PK × M) × S) R) (seen hid : Finset ((PK × M) × S)) : Prop where
  agree : ∀ a, a ∉ hid → rc () a = ic () a
  domain : ∀ a, a ∈ seen ↔ (ic () a).isSome
  hidden : ∀ a, a ∈ hid → ic () a = none
  valid : risk = true → clean P ks ic

theorem empty (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) (risk : Bool) :
    Inv (S:=S) P ks risk ∅ ∅ ∅ ∅ := by
  constructor <;> simp [clean]
  intros
  rfl

variable {rc ic : Cache ((PK × M) × S) R} {seen hid : Finset ((PK × M) × S)}

private theorem drawWith (p : ProbComp X) (f g d : X → ProbComp Bool) (error : X → ℝ≥0∞)
    (h : ∀ x, probOutput (f x) true ≤ probOutput (g x) true + probOutput (d x) true + error x) :
    probOutput (p >>= f) true ≤ probOutput (p >>= g) true + probOutput (p >>= d) true +
      ∑' x, probOutput p x * error x := by
  simp only [probOutput_bind_eq_tsum, ← tsum_add]
  apply tsum_le_tsum
  intro x
  dsimp only
  rw [← mul_add, ← mul_add]
  exact mul_le_mul_right (h x) _

theorem draw (p : ProbComp X) (f g d : X → ProbComp Bool) (cost : ℝ≥0∞)
    (h : ∀ x, probOutput (f x) true ≤ probOutput (g x) true + probOutput (d x) true + cost) :
    probOutput (p >>= f) true ≤ probOutput (p >>= g) true + probOutput (p >>= d) true + cost := by
  refine (drawWith p f g d (fun _ => cost) h).trans (add_le_add le_rfl ?_)
  rw [ENNReal.tsum_mul_right]
  exact mul_le_of_le_one_left' tsum_probOutput_le_one

private theorem stop (real ideal : ProbComp Bool) (cost : ℝ≥0∞) :
    probOutput real true ≤ probOutput ideal true +
      probOutput (close ic (pure true)) true + cost := by
  have ret : close ic (pure true) = pure true := by simp [close, StateT.run'_eq]
  rw [ret, probOutput_pure, ite_eq_left rfl]
  exact probOutput_le_one.trans ((show (1:ℝ≥0∞) ≤ _ + 1 from le_add_self).trans le_self_add)

private theorem insert_public [Fintype S] [Nonempty S] {P : STU.Base PK SK C M R} {ks : Fin u → PK × SK} {risk : Bool}
    (inv : Inv P ks risk rc ic seen hid) (a : (PK × M) × S) (fresh : a ∉ hid) (r : R)
    (ok : risk = true → good P ks a.1 r) :
    Inv P ks risk (rc.cacheQuery () a r) (ic.cacheQuery () a r) (insert a seen) hid := by
  constructor
  · intro b hb
    by_cases e : b = a
    · subst b
      simp
    · simp [e, inv.agree b hb]
  · intro b
    by_cases e : b = a
    · subst b
      simp
    · simp [inv.domain b, e]
  · intro b hb
    have e : b ≠ a := fun eq => fresh (eq ▸ hb)
    simp [e, inv.hidden b hb]
  · exact fun flag => update P ks ic (inv.valid flag) a r (ok flag)

private theorem insert_hidden {P : STU.Base PK SK C M R} {ks : Fin u → PK × SK} {risk : Bool}
    (inv : Inv P ks risk rc ic seen hid) (a : (PK × M) × S) (miss : ic () a = none) (r : R) :
    Inv P ks risk (rc.cacheQuery () a r) ic seen (insert a hid) := by
  refine ⟨?_, inv.domain, ?_, inv.valid⟩
  · intro b hb
    have e : b ≠ a := fun eq => hb (Finset.mem_insert.mpr (Or.inl eq))
    have out : b ∉ hid := fun mem => hb (Finset.mem_insert.mpr (Or.inr mem))
    simp [e, inv.agree b out]
  · intro b hb
    rcases Finset.mem_insert.mp hb with rfl | h
    · exact miss
    · exact inv.hidden b h

private theorem fee_step (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) (risk : Bool)
    (inj : risk = true → Function.Injective (fun j => (ks j).1))
    (a : PK × M) (q : ℕ) (pos : 0 < q) :
    fee P ks risk (q-1) +
      (∑ r : R, probOutput ($ᵗ R) r * (if risk = true → good P ks a r then 0 else 1)) ≤
      fee P ks risk q := by
  cases risk with
  | false => simp [fee]
  | true =>
    simp only [fee, ite_true, forall_true_left]
    refine (add_le_add le_rfl (first_risk P ks (inj rfl) a)).trans_eq ?_
    have step : q-1+1 = q := by omega
    simpa only [Nat.cast_add,Nat.cast_one,add_mul,one_mul] using
      congrArg (fun n : ℕ => (n:ℝ≥0∞) * keyLoss P ks) step

/-- A public read that misses the hidden set couples the two caches.
Charge only a newly sampled point that might influence a later check. -/
theorem publicRead [Fintype S] [Nonempty S] (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) (risk : Bool)
    (inj : risk = true → Function.Injective (fun j => (ks j).1))
    (inv : Inv P ks risk rc ic seen hid) (a : (PK × M) × S)
    (f g d : R → PublicComp (H (PK × M) S R) Bool) (q : ℕ) (pos : 0 < q)
    (h : ∀ rc' ic' r, Inv P ks risk rc' ic' (insert a seen) hid →
      (risk = true → good P ks a.1 r) →
      probOutput (close rc' (f r)) true ≤ probOutput (close ic' (g r)) true +
        probOutput (close ic' (d r)) true + fee P ks risk (q-1)) :
    probOutput (close rc (read a >>= f)) true ≤ probOutput (close ic (read a >>= g)) true +
      probOutput (close ic (if a ∈ hid then pure true else read a >>= d)) true + fee P ks risk q := by
  by_cases hit : a ∈ hid
  · rw [ite_eq_left hit]
    exact stop _ _ _
  rw [ite_eq_right hit]
  have charge := fee_step P ks risk inj a.1 q pos
  cases cached : ic () a with
  | some r =>
    have visible : a ∈ seen := (inv.domain a).mpr (by simp [cached])
    rw [close_hit rc a r ((inv.agree a hit).trans cached), close_hit ic a r cached,
      close_hit ic a r cached]
    have step := h rc ic r (by rw [Finset.insert_eq_of_mem visible]; exact inv)
      (fun flag => inv.valid flag a r cached)
    exact step.trans (add_le_add le_rfl (le_trans le_self_add charge))
  | none =>
    rw [close_miss rc a ((inv.agree a hit).trans cached), close_miss ic a cached,
      close_miss ic a cached]
    let error := fun r => fee P ks risk (q-1) +
      (if risk = true → good P ks a.1 r then (0:ℝ≥0∞) else 1)
    apply (drawWith _ _ _ _ error (fun r => ?_)).trans
    · apply add_le_add_right
      simp only [error,mul_add,tsum_add,ENNReal.tsum_mul_right]
      exact le_trans (add_le_add (mul_le_of_le_one_left' tsum_probOutput_le_one)
        (by rw [tsum_fintype])) charge
    · by_cases ok : risk = true → good P ks a.1 r
      · simpa only [error,ite_eq_left ok,add_zero] using h _ _ r (insert_public inv a hit r ok) ok
      · simp only [error,ite_eq_right ok]
        exact probOutput_le_one.trans
          ((show (1:ℝ≥0∞) ≤ fee P ks risk (q-1) + 1 from le_add_self).trans le_add_self)

/-- A fresh challenge stores its coins only in the real cache. Both
ideal programs draw the same coins privately and leave the public cache alone. -/
theorem hide (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) (risk : Bool)
    (inv : Inv P ks risk rc ic seen hid) (a : (PK × M) × S)
    (f g d : R → PublicComp (H (PK × M) S R) Bool) (q : ℕ)
    (h : ∀ rc' r, Inv P ks risk rc' ic seen (insert a hid) →
      probOutput (close rc' (f r)) true ≤ probOutput (close ic (g r)) true +
        probOutput (close ic (d r)) true + fee P ks risk q) :
    probOutput (close rc (read a >>= f)) true ≤
      probOutput (close ic (liftM ($ᵗ R) >>= g)) true +
      probOutput (close ic (if a ∈ seen ∨ a ∈ hid then pure true else liftM ($ᵗ R) >>= d)) true +
      fee P ks risk q := by
  by_cases hit : a ∈ seen ∨ a ∈ hid
  · rw [ite_eq_left hit]
    exact stop _ _ _
  rw [ite_eq_right hit]
  have miss : ic () a = none := by
    cases cached : ic () a with
    | none => rfl
    | some r => exact (hit (.inl ((inv.domain a).mpr (by simp [cached])))).elim
  have realMiss := (inv.agree a (fun h => hit (.inr h))).trans miss
  rw [close_miss rc a realMiss, close_draw, close_draw]
  exact draw _ _ _ _ _ fun r => h _ r (insert_hidden inv a miss r)

end
end Frodo.Security.GHS.Theorem7.Joint
