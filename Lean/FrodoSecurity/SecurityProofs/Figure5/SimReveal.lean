import SecurityProofs.Figure5.DecapGuessProfile
import SecurityProofs.Figure5.PublicLazyProfile

/-! Monitor and record G₂ queries in a public Figure 5 program with all
three lazy random oracles and arbitrary private coins. An open program
may implement public decapsulation using its own transcript. -/
namespace Frodo.Security.Figure5SimReveal
open OracleComp OracleSpec Games Figure5Public Figure5Reveal USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1000000
variable {D R K SS X Y : Type}
abbrev Prog (D R K SS X : Type) := PublicComp (hashSpec D R K SS) X

def cost : ℕ ⊕ HashIndex → ℕ | .inr .G₂ => 1 | _ => 0

def mark (a : Bits) (i : ℕ ⊕ HashIndex) (x : (PublicOracles (hashSpec D R K SS)).domain i) : Bool :=
  match i,x with | .inr .G₂,b => decide (b = a) | _,_ => false

def watch (a : Bits) (p : Prog D R K SS X) : Prog D R K SS Bool :=
  p.construct' (fun _ => pure false) (fun i x _ k => if mark a i x then pure true else
    OracleComp.lift (query i x) >>= k) (pure false)

variable [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

private def logInput (i : HashIndex) (x : (hashSpec D R K SS).domain i) (xs : List Bits) :=
  match i,x with | .G₂,a => a::xs | _,_ => xs

/-- The tester keeps the prefix of the transcript even if the source aborts. -/
def record (p : Prog D R K SS X) : Cache D R K SS → List Bits → ProbComp (List Bits) :=
  p.construct' (fun _ _ xs => pure xs) (fun i x _ k c xs => match i,x,k with
    | .inl n,t,f => (OracleComp.lift (query (spec:=unifSpec) n t)) >>= fun v => f v c xs
    | .inr h,t,f => fetch c h t (fun v c' => f v c' (logInput h t xs))) (fun _ xs => pure xs)

private theorem draw_certain (d : ProbComp X) (ok : probFailure d = 0) (f : X → ProbComp Y) (e : Y → Prop)
    (h : ∀ x, probEvent (f x) e = 1) : probEvent (d >>= f) e = 1 := by
  simp only [probEvent_bind_eq_tsum,h,mul_one]; exact tsum_probOutput_eq_one _ ok

private theorem certain (p : Prog D R K SS X) (c : Cache D R K SS) (xs : List Bits) (a : Bits) (mem : a∈xs) :
    probEvent (record p c xs) (a∈·) = 1 := by
  induction p using OracleComp.inductionOn generalizing c xs with
  | pure | failure => simp [record,OracleComp.construct',mem]
  | query_bind i x k ih =>
    rcases i with n|i
    · exact draw_certain _ (probFailure_query (spec:=unifSpec) n x) _ _ (fun v => ih v c xs mem)
    · have kept : a ∈ logInput (D:=D) (R:=R) (K:=K) (SS:=SS) i x xs := by
        cases i <;> simp [logInput,mem]
      change probEvent (fetch c i x (fun y c' => record (k y) c' (logInput (D:=D) (R:=R) (K:=K) (SS:=SS) i x xs))) _ = _
      unfold fetch
      cases hc : c i x with
      | some v => exact ih v _ _ kept
      | none => exact draw_certain _ SelectableType.probFailure_selectElem _ _ (fun v => ih v _ _ kept)

private def Agrees (a : Bits) (c l : Cache D R K SS) : Prop :=
  ∀ (i : HashIndex) (x : (hashSpec D R K SS).domain i), mark (D:=D) (R:=R) (K:=K) (SS:=SS) a (.inr i) x = false → c i x = l i x

private theorem agree_put (a : Bits) (c l : Cache D R K SS) (h : Agrees a c l)
    (i : HashIndex) (x : (hashSpec D R K SS).domain i) (v : (hashSpec D R K SS).range i) :
    Agrees a (c.cacheQuery i x v) (l.cacheQuery i x v) := by
  intro j b good
  by_cases same : j = i
  · subst j
    by_cases eq : b = x
    · subst b
      rw [QueryCache.cacheQuery_apply_same, QueryCache.cacheQuery_apply_same]
    · rw [QueryCache.cacheQuery_apply_of_ne_input c i v eq,
        QueryCache.cacheQuery_apply_of_ne_input l i v eq]
      exact h i b good
  · rw [QueryCache.cacheQuery_apply_of_ne_index c x b v same,
      QueryCache.cacheQuery_apply_of_ne_index l x b v same]
    exact h j b good

private theorem draw_le (d : ProbComp X) (f : X → ProbComp Bool) (g : X → ProbComp Y) (e : Y → Prop)
    (le : ∀ x, probOutput (f x) true ≤ probEvent (g x) e) :
    probOutput (d >>= f) true ≤ probEvent (d >>= g) e := by
  simp only [probOutput_bind_eq_tsum,probEvent_bind_eq_tsum]
  exact ENNReal.tsum_le_tsum fun x => mul_le_mul_left' (le x) _

theorem capture (p : Prog D R K SS X) (a : Bits) (c l : Cache D R K SS) (xs : List Bits) (eq : Agrees a c l) :
    probOutput (JointROM.close c (watch a p)) true ≤ probEvent (record p l xs) (a ∈ ·) := by
  induction p using OracleComp.inductionOn generalizing c l xs with
  | pure | failure => simp [watch,JointROM.close,OracleComp.construct',StateT.run'_eq]
  | query_bind i x k ih =>
    rcases i with n|i
    · change probOutput (JointROM.close c (OracleComp.lift (query (spec:=PublicOracles (hashSpec D R K SS)) (.inl n) x) >>= fun y => watch a (k y))) true ≤ _
      erw [JointROM.private_step (H:=hashSpec D R K SS) c n x]
      exact draw_le _ _ _ _ (fun v => ih v c l xs eq)
    · change probOutput (JointROM.close c (if mark a (.inr i) x then pure true else OracleComp.lift (query (spec:=PublicOracles (hashSpec D R K SS)) (.inr i) x) >>= fun y => watch a (k y))) true ≤
        probEvent (fetch l i x (fun y c' => record (k y) c' (logInput (D:=D) (R:=R) (K:=K) (SS:=SS) i x xs))) _
      by_cases target : mark (D:=D) (R:=R) (K:=K) (SS:=SS) a (.inr i) x = true
      · have mem : a ∈ logInput (D:=D) (R:=R) (K:=K) (SS:=SS) i x xs := by
          cases i <;> simp_all [mark,logInput]
        apply probOutput_le_one.trans_eq; symm
        unfold fetch; cases h : l i x with
        | some y => exact certain _ _ _ _ mem
        | none => exact draw_certain _ SelectableType.probFailure_selectElem _ _ (fun y => certain _ _ _ _ mem)
      · rw [if_neg target]; unfold fetch
        have same := eq i x (by simpa using target)
        cases h : l i x with
        | some y =>
          erw [JointROM.hit_step c i x y (same.trans h)]
          exact ih y _ _ _ eq
        | none =>
          erw [JointROM.miss_step c i x (same.trans h)]
          exact draw_le _ _ _ _ (fun y => ih y _ _ _ (agree_put a c l eq i x y))

theorem record_length (p : Prog D R K SS X) (c : Cache D R K SS) (xs : List Bits) (q : ℕ)
    (budget : Within cost p q) (ys : List Bits) (mem : ys ∈ (record p c xs).support) : ys.length ≤ xs.length+q := by
  induction p using OracleComp.inductionOn generalizing c xs q with
  | pure | failure =>
    change ys ∈ (pure xs : ProbComp _).support at mem
    simp only [support_pure,Set.mem_singleton_iff] at mem; simp [mem]
  | query_bind i x k ih =>
    obtain ⟨hc,hk⟩ := budget
    rcases i with n|i
    · obtain ⟨v,_,hm⟩ := (mem_support_bind_iff ..).mp mem
      exact ih v c xs q (hk v) hm
    · change ys ∈ (fetch c i x (fun y c' => record (k y) c' (logInput (D:=D) (R:=R) (K:=K) (SS:=SS) i x xs))).support at mem
      unfold fetch at mem
      have hl : ys.length ≤ (logInput (D:=D) (R:=R) (K:=K) (SS:=SS) i x xs).length+(q-cost (.inr i)) := by
        cases h : c i x with
        | some v => rw [h] at mem; exact ih v _ _ _ (hk v) mem
        | none =>
          rw [h] at mem
          obtain ⟨v,_,hm⟩ := (mem_support_bind_iff ..).mp mem
          exact ih v _ _ _ (hk v) hm
      cases i <;> simp [logInput,cost] at hc hl ⊢ <;> omega

/-- Removing the challenge G₂ entry before the observer starts costs no
probability of missing its first query at that entry. The digest cell stays. -/
theorem seeded_capture (pub a : Bits) (d : D) (v : R×K) (p : Prog D R K SS X) :
    probOutput (JointROM.close (initial pub a d v) (watch a p)) true ≤
      probEvent (record p ((∅ : Cache D R K SS).cacheQuery .G₁ pub d) []) (a ∈ ·) := by
  apply capture; intro i x safe
  cases i <;> simp_all [initial,mark,QueryCache.cacheQuery,Function.update]

end
end Frodo.Security.Figure5SimReveal
