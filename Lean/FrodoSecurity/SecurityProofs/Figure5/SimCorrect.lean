import SecurityProofs.Figure5.ProfilePublic
import SecurityProofs.Figure5.CrossRejectBudget

/-! Correctness of the encryption rows in the literal, joint Figure 5
derivation oracle. An adaptive participant may choose any finite bitstring
after inspecting all previous answers. Each newly allocated address is
charged only for the message decoded from that address. -/
namespace Frodo.Security.Figure5SimCorrect
open Games OracleComp OracleSpec DeferredSampling USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

abbrev Raw (D R K SS : Type) := hashSpec D R K SS
abbrev Alg (D R K SS X : Type) := PublicComp (Raw D R K SS) X
abbrev Cache (D R K SS : Type) := (Raw D R K SS).QueryCache

def cost : ℕ ⊕ HashIndex → ℕ | .inr .G₂ => 1 | _ => 0

/-- Preserve the actual oracle interface and look at every G₂ answer,
including those already in the cache. A malformed query can be declared
harmless by the caller's predicate. -/
def watch (bad : List Bool → R → Prop) (a : Alg D R K SS X) : Alg D R K SS Bool :=
  a.construct' (fun _ => pure false) (fun i t _ next => match i,t,next with
    | .inr .G₂,x,k => do
      let v ← hquery .G₂ x
      if bad x v.1 then pure true else k v
    | .inr .G₁,x,k => hquery .G₁ x >>= k
    | .inr .F,x,k => hquery .F x >>= k
    | .inl n,x,k => OracleComp.lift (query (.inl n) x) >>= k) (pure false)

def Clean (bad : List Bool → R → Prop) (c : Cache D R K SS) : Prop :=
  ∀ a v, c .G₂ a = some v → ¬ bad a v.1

private theorem put_other (bad : List Bool → R → Prop) (c : Cache D R K SS) (hc : Clean bad c)
    (i : HashIndex) (hi : i ≠ .G₂) (a : (Raw D R K SS).domain i) (v : (Raw D R K SS).range i) :
    Clean bad (c.cacheQuery i a v) := by
  intro x y h
  exact hc x y (by simpa [QueryCache.cacheQuery,Function.update,Ne.symm hi] using h)

private theorem put_good (bad : List Bool → R → Prop) (c : Cache D R K SS) (hc : Clean bad c)
    (a : List Bool) (v : R×K) (ok : ¬bad a v.1) : Clean bad (c.cacheQuery .G₂ a v) := by
  intro x y h
  by_cases eq : x=a
  · subst x
    simp at h
    exact h ▸ ok
  · exact hc x y (by simpa [eq] using h)

variable [SelectableType D] [SelectableType (R×K)] [SelectableType SS]
  [Fintype R] [Nonempty R] [Fintype K] [Nonempty K]

/-- A first bad cached response costs at most q times the greatest
one-row risk, including private coins and arbitrarily many G₁,F calls. -/
theorem watch_bound_fresh (bad : List Bool → R → Prop) (ε : ℝ) (nn : 0 ≤ ε)
    (a : Alg D R K SS X) (c : Cache D R K SS) (hc : Clean bad c) (q : ℕ) (cap : Within cost a q)
    (risk : ∀ x, c .G₂ x = none → mean (fun r => if bad x r then (1:ℝ) else 0) ≤ ε) :
    (probOutput (JointROM.close c (watch bad a)) true).toReal ≤ (q:ℝ)*ε := by
  letI : Fintype ((Raw D R K SS).range .G₂) := inferInstanceAs (Fintype (R×K))
  letI : Nonempty ((Raw D R K SS).range .G₂) := inferInstanceAs (Nonempty (R×K))
  induction a using OracleComp.inductionOn generalizing c q with
  | pure | failure =>
    change (probOutput (JointROM.close c (pure false)) true).toReal ≤ _
    simpa [JointROM.close] using mul_nonneg (Nat.cast_nonneg q) nn
  | query_bind i x k ih =>
    obtain ⟨hi,hk⟩ := cap
    rcases i with n | (⟨⟩|⟨⟩|⟨⟩)
    · change (probOutput (JointROM.close c (OracleComp.lift (query (spec:=PublicOracles (Raw D R K SS)) (.inl n) x) >>= fun v => watch bad (k v))) true).toReal ≤ _
      erw [JointROM.private_step]
      exact STChance.bounded_continuation _ _ _ (mul_nonneg (Nat.cast_nonneg q) nn) (fun v => ih v c hc q (hk v) risk)
    · change (probOutput (JointROM.close c (hquery .G₁ x >>= fun v => watch bad (k v))) true).toReal ≤ _
      cases hx : c .G₁ x with
      | some v => erw [JointROM.hit_step c .G₁ x v hx]; exact ih v c hc q (hk v) risk
      | none =>
        erw [JointROM.miss_step c .G₁ x hx]
        exact STChance.bounded_continuation _ _ _ (mul_nonneg (Nat.cast_nonneg q) nn)
          (fun v => ih v _ (put_other bad c hc .G₁ (by decide) x v) q (hk v) (fun y hy => risk y (by simpa [QueryCache.cacheQuery,Function.update] using hy)))
    · change 1 ≤ q at hi
      cases q with
      | zero => omega
      | succ q =>
        change (probOutput (JointROM.close c (hquery .G₂ x >>= fun v : R×K => if bad x v.1 then pure true else watch bad (k v))) true).toReal ≤ _
        cases hx : c .G₂ x with
        | some v =>
          erw [JointROM.hit_step c .G₂ x v hx,if_neg (hc x v hx)]
          exact (ih v c hc q (hk v) risk).trans (mul_le_mul_of_nonneg_right (by exact_mod_cast Nat.le_succ q) nn)
        | none =>
          erw [JointROM.miss_step c .G₂ x hx,uniform_then]
          calc
            _ ≤ mean (fun v : R×K => (if bad x v.1 then (1:ℝ) else 0) + (q:ℝ)*ε) := by
              apply mean_le; intro v
              by_cases b : bad x v.1
              · simp [b,JointROM.close,mul_nonneg (Nat.cast_nonneg q) nn]
              · simpa [b] using ih v _ (put_good bad c hc x v b) q (hk v) (fun y hy => risk y (by
                  by_cases eq : y=x
                  · subst y; simp at hy
                  · simpa [eq] using hy))
            _ ≤ ((q+1:ℕ):ℝ)*ε := by
              rw [UCCAAverage.mean_add,mean_const,mean_prod]
              change mean (fun r : R => mean (fun _ : K => if bad x r then (1:ℝ) else 0)) + _ ≤ _
              simp_rw [mean_const (X:=K)]
              push_cast
              linarith [risk x hx]
    · change (probOutput (JointROM.close c (hquery .F x >>= fun v => watch bad (k v))) true).toReal ≤ _
      cases hx : c .F x with
      | some v => erw [JointROM.hit_step c .F x v hx]; exact ih v c hc q (hk v) risk
      | none =>
        erw [JointROM.miss_step c .F x hx]
        exact STChance.bounded_continuation _ _ _ (mul_nonneg (Nat.cast_nonneg q) nn)
          (fun v => ih v _ (put_other bad c hc .F (by decide) x v) q (hk v) (fun y hy => risk y (by simpa [QueryCache.cacheQuery,Function.update] using hy)))


theorem watch_bound (bad : List Bool → R → Prop) (ε : ℝ) (nn : 0 ≤ ε)
    (risk : ∀ x, mean (fun r => if bad x r then (1:ℝ) else 0) ≤ ε)
    (a : Alg D R K SS X) (c : Cache D R K SS) (hc : Clean bad c) (q : ℕ) (cap : Within cost a q) :
    (probOutput (JointROM.close c (watch bad a)) true).toReal ≤ (q:ℝ)*ε :=
  watch_bound_fresh bad ε nn a c hc q cap (fun x _ => risk x)

end
end Frodo.Security.Figure5SimCorrect
