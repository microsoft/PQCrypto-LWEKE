import SecurityProofs.Shared.MixedROM
import SecurityProofs.AppendixC.STEventBudget

/-! Given one external target key, every explicit final-hash query and every
locally decrypted, non-target ciphertext has a known plaintext address.
The target's own legal decapsulations need only the ciphertext. A known read
also reports the target plaintext-check bit, so one can score and record
candidates before or after a challenge. -/
namespace Frodo.Security.UCandidateRows
open Games OracleComp OracleSpec DeferredSampling USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {M C K α β : Type}

abbrev Spec (M C K : Type) := unifSpec ++ₒ (((M × C) →ₒ (K × Bool)) ++ₒ (C →ₒ K))
abbrev Table (M C K : Type) := (C × Option M) → K

def knownCost : ℕ ⊕ (Unit ⊕ Unit) → ℕ
  | .inr (.inl ()) => 1
  | _ => 0

variable [DecidableEq M]

private def handler (k : M × C → K × Bool) (u : C → K) :
    QueryImpl (Spec M C K) ProbComp where
  impl | query i a => match i,a with
    | .inl n,t => OracleComp.lift (query (spec:=unifSpec) n t)
    | .inr (.inl ()),x => pure (k x)
    | .inr (.inr ()),c => pure (u c)

/-- The actual global F table, with a target implicit-rejection secret s. -/
def raw (d : C → Option M) (s : M) (F : M × C → K) (p : OracleComp (Spec M C K) α) : ProbComp α :=
  simulateQ (handler (fun a => (F a,decide (d a.2 = some a.1))) (fun c => F ((d c).getD s,c))) p

/-- The simulator uses one target plaintext check per known address, routes
accepted addresses to the same cell as target decapsulation, and never uses s. -/
def rows (d : C → Option M) (T : Table M C K) (p : OracleComp (Spec M C K) α) : ProbComp α :=
  simulateQ (handler (fun a => (T (a.2,if d a.2 = some a.1 then none else some a.1),
    decide (d a.2 = some a.1))) (fun c => T (c,none))) p

theorem raw_bind (d : C → Option M) (s : M) (F : M × C → K) (p : OracleComp (Spec M C K) α)
    (f : α → OracleComp (Spec M C K) β) :
    raw d s F (p >>= f) = (raw d s F p >>= fun v => raw d s F (f v)) := simulateQ_bind ..
theorem rows_bind (d : C → Option M) (T : Table M C K) (p : OracleComp (Spec M C K) α)
    (f : α → OracleComp (Spec M C K) β) :
    rows d T (p >>= f) = (rows d T p >>= fun v => rows d T (f v)) := simulateQ_bind ..

def draw (p : ProbComp α) : OracleComp (Spec M C K) α :=
  simulateQ ⟨fun | query n x => OracleComp.lift (query (spec:=Spec M C K) (.inl n) x)⟩ p

def known (a : M × C) : OracleComp (Spec M C K) (K × Bool) :=
  OracleComp.lift (query (spec:=Spec M C K) (.inr (.inl ())) a)

def hidden (c : C) : OracleComp (Spec M C K) K :=
  OracleComp.lift (query (spec:=Spec M C K) (.inr (.inr ())) c)

theorem raw_pure (d : C → Option M) (s : M) (F : M × C → K) (v : α) :
    raw d s F (pure v) = pure v := simulateQ_pure ..
theorem rows_pure (d : C → Option M) (T : Table M C K) (v : α) :
    rows d T (pure v) = pure v := simulateQ_pure ..
theorem raw_known (d : C → Option M) (s : M) (F : M × C → K) (a : M × C) :
    raw d s F (known a) = pure (F a,decide (d a.2 = some a.1)) := by
  exact simulateQ_query _ (query (spec:=Spec M C K) (.inr (.inl ())) a)
theorem rows_known (d : C → Option M) (T : Table M C K) (a : M × C) :
    rows d T (known a) = pure (T (a.2,if d a.2 = some a.1 then none else some a.1),
      decide (d a.2 = some a.1)) := by exact simulateQ_query _ (query (spec:=Spec M C K) (.inr (.inl ())) a)
theorem raw_hidden (d : C → Option M) (s : M) (F : M × C → K) (c : C) :
    raw d s F (hidden c) = pure (F ((d c).getD s,c)) := by exact simulateQ_query _ (query (spec:=Spec M C K) (.inr (.inr ())) c)
theorem rows_hidden (d : C → Option M) (T : Table M C K) (c : C) :
    rows d T (hidden c) = pure (T (c,none)) := by exact simulateQ_query _ (query (spec:=Spec M C K) (.inr (.inr ())) c)

private theorem draw_id (k : M × C → K × Bool) (u : C → K) (p : ProbComp α) :
    simulateQ (handler k u) (draw p) = p := by
  induction p using OracleComp.inductionOn with
  | pure v => rfl
  | failure => rfl
  | query_bind n t p ih =>
    change simulateQ (handler k u) ((liftM (query (spec:=Spec M C K) (.inl n) t) : OracleComp (Spec M C K) _) >>= fun v => draw (p v)) = _
    rw [simulateQ_query_bind]
    exact congrArg (fun f => OracleComp.lift (query (spec:=unifSpec) n t) >>= f) (funext ih)

theorem raw_draw (d : C → Option M) (s : M) (F : M × C → K) (p : ProbComp α) :
    raw d s F (draw p) = p := draw_id _ _ p
theorem rows_draw (d : C → Option M) (T : Table M C K) (p : ProbComp α) :
    rows d T (draw p) = p := draw_id _ _ p

theorem raw_failure (d : C → Option M) (s : M) (F : M × C → K) :
    raw d s F (failure : OracleComp (Spec M C K) α) = failure := rfl
theorem rows_failure (d : C → Option M) (T : Table M C K) :
    rows d T (failure : OracleComp (Spec M C K) α) = failure := rfl

private def route (eff : C → M) (a : M × C) : C × Option M :=
  (a.2,if a.1 = eff a.2 then none else some a.1)

/-- For any choice of the message at each ciphertext, the reindexed table
consists of a uniform global F table and one spare cell per ciphertext. -/
private def split (eff : C → M) : Table M C K ≃ ((M × C → K) × (C → K)) where
  toFun T := (T ∘ route eff,fun c => T (c,some (eff c)))
  invFun f p := match p.2 with
    | none => f.1 (eff p.1,p.1)
    | some a => if a = eff p.1 then f.2 p.1 else f.1 (a,p.1)
  left_inv T := by
    funext ⟨c,v⟩
    rcases v with _|m
    · simp [route]
    · by_cases e : m = eff c <;> simp [route,e]
  right_inv := by
    rintro ⟨h,r⟩
    apply Prod.ext
    · funext ⟨a,c⟩; by_cases e : a = eff c <;> simp [route,e]
    · funext c; simp

private def hashed (d : C → Option M) (s : M) (T : Table M C K) := T ∘ route (fun c => (d c).getD s)

private abbrev mass (p : ProbComp α) (x : α) := (probOutput p x).toReal

private theorem unit_dist (p q : ProbComp α) (x : α) : |mass p x - mass q x| ≤ 1 := by
  have h (p : ProbComp α) : mass p x ≤ 1 :=
    (ENNReal.toReal_mono ENNReal.one_ne_top probOutput_le_one).trans_eq ENNReal.toReal_one
  exact abs_le.mpr ⟨by linarith [h q, ENNReal.toReal_nonneg (a:=probOutput p x)],
    by linarith [h p, ENNReal.toReal_nonneg (a:=probOutput q x)]⟩

private theorem mix {X : Type} [Fintype X] (v w : X → ℝ) :
    |mean v - mean w| ≤ mean (fun x => |v x - w x|) := by rw [mean_sub]; apply abs_mean_le

private theorem getD_iff (a : Option M) (x s : M) (e : x ≠ s) :
    (x = a.getD s) ↔ a = some x := by cases a <;> simp [e,eq_comm]

variable [Fintype M] [Nonempty M]

private def dist (d : C → Option M) (T : Table M C K) (p : OracleComp (Spec M C K) α) (x : α) (s : M) : ℝ :=
  |mass (raw d s (hashed d s T) p) x - mass (rows d T p) x|

private theorem coin_mass (n : ℕ) (k : Fin (n+1) → ProbComp α) (x : α) :
    mass (($[0..n]) >>= k) x = mean (fun y => mass (k y) x) := uniform_then _ _

private theorem coin_draw (n : ℕ) :
    draw ($[0..n]) = (liftM (query (spec:=Spec M C K) (.inl n) ()) : OracleComp (Spec M C K) _) :=
  simulateQ_query _ _

private theorem coupled (d : C → Option M) (T : Table M C K) (p : OracleComp (Spec M C K) α) (x : α)
    (q : ℕ) (budget : Within knownCost p q) :
    mean (dist d T p x) ≤ (q:ℝ)/Fintype.card M := by
  induction p using OracleComp.inductionOn generalizing q with
  | pure v =>
    change mean (fun _ : M => |mass (pure v) x - mass (pure v) x|) ≤ _
    simp only [sub_self,abs_zero,mean_const]
    positivity
  | failure =>
    change mean (fun _ : M => |mass failure x - mass failure x|) ≤ _
    simp only [sub_self,abs_zero,mean_const]
    positivity
  | query_bind i a k ih =>
    obtain ⟨hc,hk⟩ := budget
    rcases i with n | (⟨⟩ | ⟨⟩)
    · cases a
      calc
        _ ≤ mean (fun s : M => mean (fun v : Fin (n+1) => dist d T (k v) x s)) := by
          apply mean_le; intro s
          change |mass (raw _ _ _ ((liftM (query (spec:=Spec M C K) (.inl n) ()) : OracleComp (Spec M C K) _) >>= k)) x -
            mass (rows _ _ ((liftM (query (spec:=Spec M C K) (.inl n) ()) : OracleComp (Spec M C K) _) >>= k)) x| ≤ _
          rw [← coin_draw n,raw_bind,rows_bind,raw_draw,rows_draw,coin_mass,coin_mass]
          exact mix _ _
        _ = mean (fun v : Fin (n+1) => mean (dist d T (k v) x)) := mean_comm _
        _ ≤ _ := (mean_le _ (fun _ : Fin (n+1) => (q:ℝ)/Fintype.card M) (fun v => ih v q (hk v))).trans_eq (mean_const _)
    · obtain ⟨m,c⟩ := a
      let slot : C × Option M := (c,if d c = some m then none else some m)
      let ans := (T slot,decide (d c = some m))
      change 1 ≤ q at hc
      have post := ih ans (q-1) (hk ans)
      calc
        _ ≤ mean (fun s : M => dist d T (k ans) x s + if m = s then 1 else 0) := by
          apply mean_le; intro s
          by_cases guess : m = s
          · simp only [if_pos guess]
            exact (unit_dist _ _ _).trans (le_add_of_nonneg_left (abs_nonneg _))
          · simp only [if_neg guess,add_zero]
            have addr : route (fun c => (d c).getD s) (m,c) = slot := by simp [route,slot,getD_iff (d c) m s guess]
            change |mass (raw d s (hashed d s T) (known (m,c) >>= k)) x -
                mass (rows d T (known (m,c) >>= k)) x| ≤ _
            rw [raw_bind,rows_bind,raw_known,rows_known,pure_bind,pure_bind]
            change |mass (raw _ _ _ (k (T (route _ (m,c)),_))) x - _| ≤ _
            rw [addr]
            rfl
        _ = mean (dist d T (k ans) x) + 1/(Fintype.card M:ℝ) := by simp [mean,Finset.sum_add_distrib,add_div]
        _ ≤ (q:ℝ)/Fintype.card M := by
          have ar : ((q-1:ℕ):ℝ) + 1 = q := by exact_mod_cast Nat.sub_add_cancel hc
          exact (add_le_add_left post _).trans_eq (by rw [← add_div,ar])
    · let ans := T (a,none)
      have eq (s : M) : dist d T ((hidden a : OracleComp (Spec M C K) K) >>= k) x s = dist d T (k ans) x s := by
        simp [dist,raw_bind,rows_bind,raw_hidden,rows_hidden,hashed,route,ans]
      change mean (fun s => dist _ _ (hidden a >>= k) x s) ≤ _
      simp_rw [eq]
      exact ih ans q (hk ans)

variable [DecidableEq C] [Fintype C] [Fintype K] [Nonempty K]

private theorem uniform_hash (d : C → Option M) (s : M) (v : ((M × C) → K) → ℝ) :
    mean v = mean (fun T => v (hashed d s T)) := by
  let e := split (K:=K) (fun c => (d c).getD s)
  let f := fun b : ((M×C → K) × (C → K)) => v b.1
  have h : mean (fun T => f (e T)) = mean f := by unfold mean; rw [e.sum_comp,Fintype.card_congr e]
  exact (h.trans ((mean_prod f).trans (by simp [f]))).symm

/-- An adaptive computation independent of the target fallback secret can
distinguish full F from the plaintext-check row simulator with probability
gap at most q/|M|. The cost counts known-address reads only. Target legal
decapsulations, private draws, and all scheduling choices are unrestricted. -/
theorem bound (d : C → Option M) (p : OracleComp (Spec M C K) α) (x : α)
    (q : ℕ) (budget : Within knownCost p q) :
    |mean (fun s : M => mean (fun F : M × C → K => (probOutput (raw d s F p) x).toReal)) -
      mean (fun T : Table M C K => (probOutput (rows d T p) x).toReal)| ≤ (q:ℝ)/Fintype.card M := by
  have law (s : M) := uniform_hash d s (fun F => mass (raw d s F p) x)
  change |mean (fun s : M => mean (fun F : M × C → K => mass (raw d s F p) x)) - _| ≤ _
  simp_rw [law]
  rw [mean_comm]
  calc
    _ ≤ mean (fun T => |mean (fun s => mass (raw d s (hashed d s T) p) x) -
          mass (rows d T p) x|) := mix _ _
    _ ≤ mean (fun T => mean (dist d T p x)) := by
      apply mean_le; intro T
      have h := mix (fun s : M => mass (raw d s (hashed d s T) p) x) (fun _ => mass (rows d T p) x)
      rw [mean_const] at h
      exact h
    _ ≤ _ := (mean_le _ (fun _ => (q:ℝ)/Fintype.card M) (fun T => coupled d T p x q budget)).trans_eq (mean_const _)

/-- The same coupling applies to arbitrary events on the completed transcript,
including predicates involving more than one challenge or both temporal orders. -/
theorem bound_event (d : C → Option M) (p : OracleComp (Spec M C K) α) (E : α → Prop)
    (q : ℕ) (budget : Within knownCost p q) :
    |mean (fun s : M => mean (fun F : M × C → K => (probEvent (raw d s F p) E).toReal)) -
      mean (fun T : Table M C K => (probEvent (rows d T p) E).toReal)| ≤ (q:ℝ)/Fintype.card M := by
  classical
  let test := fun x => decide (E x)
  have obs (r : ProbComp α) : probOutput (test <$> r) true = probEvent r E := by
    rw [← probEvent_eq_eq_probOutput,probEvent_map]
    simp [test,Function.comp_def]
  have h := bound d (test <$> p) true q (budget.map test)
  simpa only [raw,rows,simulateQ_map,obs] using h

end
end Frodo.Security.UCandidateRows
