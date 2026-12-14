import SecurityProofs.AppendixC.UCandidateRows

/-! Multi-user extension of the plaintext-check row simulator for GHS25. -/
namespace Frodo.Security.UCandidateRows
open Games OracleComp OracleSpec DeferredSampling USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {M C K α β : Type} {u : ℕ}

open private handler draw_id route split mass unit_dist mix getD_iff coin_mass coin_draw from
  SecurityProofs.AppendixC.UCandidateRows

variable [DecidableEq M]

/-- Each ciphertext has a fixed owner. Its rejected hidden reads use that
owner's fallback secret, and all users share one global F table. -/
def rawMany (d : C → Option M) (owner : C → Fin u) (s : Fin u → M)
    (F : M × C → K) (p : OracleComp (Spec M C K) α) : ProbComp α :=
  simulateQ (handler (fun a => (F a, decide (d a.2 = some a.1)))
    (fun c => F ((d c).getD (s (owner c)), c))) p

theorem rawMany_bind (d : C → Option M) (owner : C → Fin u) (s : Fin u → M)
    (F : M × C → K) (p : OracleComp (Spec M C K) α) (f : α → OracleComp (Spec M C K) β) :
    rawMany d owner s F (p >>= f) =
      (rawMany d owner s F p >>= fun v => rawMany d owner s F (f v)) := simulateQ_bind ..

theorem rawMany_pure (d : C → Option M) (owner : C → Fin u) (s : Fin u → M)
    (F : M × C → K) (v : α) :
    rawMany d owner s F (pure v) = pure v := simulateQ_pure ..

theorem rawMany_known (d : C → Option M) (owner : C → Fin u) (s : Fin u → M)
    (F : M × C → K) (a : M × C) :
    rawMany d owner s F (known a) = pure (F a, decide (d a.2 = some a.1)) := by
  exact simulateQ_query _ (query (spec := Spec M C K) (.inr (.inl ())) a)

theorem rawMany_hidden (d : C → Option M) (owner : C → Fin u) (s : Fin u → M)
    (F : M × C → K) (c : C) :
    rawMany d owner s F (hidden c) = pure (F ((d c).getD (s (owner c)), c)) := by
  exact simulateQ_query _ (query (spec := Spec M C K) (.inr (.inr ())) c)

theorem rawMany_draw (d : C → Option M) (owner : C → Fin u) (s : Fin u → M)
    (F : M × C → K) (p : ProbComp α) :
    rawMany d owner s F (draw p) = p := draw_id _ _ p

theorem rawMany_failure (d : C → Option M) (owner : C → Fin u) (s : Fin u → M)
    (F : M × C → K) :
    rawMany d owner s F (failure : OracleComp (Spec M C K) α) = failure := rfl

private def hashed (d : C → Option M) (owner : C → Fin u) (s : Fin u → M)
    (T : Table M C K) := T ∘ route (fun c => (d c).getD (s (owner c)))

variable [Fintype M] [Nonempty M]

private theorem mean_user (i : Fin u) (v : M → ℝ) :
    mean (fun s : Fin u → M => v (s i)) = mean v := by
  simpa only [mean_const] using MixedROM.swap_mean i (fun _ (m : M) => v m)

private def dist (d : C → Option M) (owner : C → Fin u) (T : Table M C K)
    (p : OracleComp (Spec M C K) α) (x : α) (s : Fin u → M) : ℝ :=
  |mass (rawMany d owner s (hashed d owner s T) p) x - mass (rows d T p) x|

private theorem coupled (d : C → Option M) (owner : C → Fin u) (T : Table M C K)
    (p : OracleComp (Spec M C K) α) (x : α)
    (q : ℕ) (budget : Within knownCost p q) :
    mean (dist d owner T p x) ≤ (q:ℝ)/Fintype.card M := by
  induction p using OracleComp.inductionOn generalizing q with
  | pure v =>
    change mean (fun _ : Fin u → M => |mass (pure v) x - mass (pure v) x|) ≤ _
    simp only [sub_self,abs_zero,mean_const]
    positivity
  | failure =>
    change mean (fun _ : Fin u → M => |mass failure x - mass failure x|) ≤ _
    simp only [sub_self,abs_zero,mean_const]
    positivity
  | query_bind i a k ih =>
    obtain ⟨hc,hk⟩ := budget
    rcases i with n | (⟨⟩ | ⟨⟩)
    · cases a
      calc
        _ ≤ mean (fun s : Fin u → M => mean (fun v : Fin (n+1) => dist d owner T (k v) x s)) := by
          apply mean_le; intro s
          let toss := (liftM (query (spec:=Spec M C K) (.inl n) ()) : OracleComp (Spec M C K) _)
          change |mass (rawMany _ _ _ _ (toss >>= k)) x - mass (rows _ _ (toss >>= k)) x| ≤ _
          unfold toss
          rw [← coin_draw n,rawMany_bind,rows_bind,rawMany_draw,rows_draw,coin_mass,coin_mass]
          exact mix _ _
        _ = mean (fun v : Fin (n+1) => mean (dist d owner T (k v) x)) := mean_comm _
        _ ≤ _ := (mean_le _ (fun _ : Fin (n+1) => (q:ℝ)/Fintype.card M) (fun v => ih v q (hk v))).trans_eq (mean_const _)
    · obtain ⟨m,c⟩ := a
      let slot : C × Option M := (c,if d c = some m then none else some m)
      let ans := (T slot,decide (d c = some m))
      change 1 ≤ q at hc
      have post := ih ans (q-1) (hk ans)
      calc
        _ ≤ mean (fun s : Fin u → M =>
            dist d owner T (k ans) x s + if m = s (owner c) then 1 else 0) := by
          apply mean_le; intro s
          by_cases guess : m = s (owner c)
          · simp only [ite_eq_left guess]
            exact (unit_dist _ _ _).trans (le_add_of_nonneg_left (abs_nonneg _))
          · simp only [ite_eq_right guess,add_zero]
            have addr : route (fun c => (d c).getD (s (owner c))) (m,c) = slot := by
              simp [route, slot, getD_iff (d c) m (s (owner c)) guess]
            change |mass (rawMany d owner s (hashed d owner s T) (known (m,c) >>= k)) x -
                mass (rows d T (known (m,c) >>= k)) x| ≤ _
            rw [rawMany_bind,rows_bind,rawMany_known,rows_known,pure_bind,pure_bind]
            change |mass (rawMany _ _ _ _ (k (T (route _ (m,c)),_))) x - _| ≤ _
            rw [addr]
            rfl
        _ = mean (dist d owner T (k ans) x) + 1/(Fintype.card M:ℝ) := by
          have hit : mean (fun s : Fin u → M => if m = s (owner c) then (1:ℝ) else 0) =
              1 / Fintype.card M := by
            rw [mean_user (owner c) (fun x => if m = x then (1:ℝ) else 0)]
            simp [mean]
          rw [← hit]
          simp only [mean, Finset.sum_add_distrib, add_div]
        _ ≤ (q:ℝ)/Fintype.card M := by
          have ar : ((q-1:ℕ):ℝ) + 1 = q := by exact_mod_cast Nat.sub_add_cancel hc
          exact (add_le_add_left post _).trans_eq (by rw [← add_div,ar])
    · let ans := T (a,none)
      have eq (s : Fin u → M) :
          dist d owner T ((hidden a : OracleComp (Spec M C K) K) >>= k) x s =
          dist d owner T (k ans) x s := by
        simp [dist,rawMany_bind,rows_bind,rawMany_hidden,rows_hidden,hashed,route,ans]
      change mean (fun s => dist _ _ _ (hidden a >>= k) x s) ≤ _
      simp_rw [eq]
      exact ih ans q (hk ans)

variable [DecidableEq C] [Fintype C] [Fintype K] [Nonempty K]

private theorem uniform_hash (d : C → Option M) (owner : C → Fin u) (s : Fin u → M)
    (v : ((M × C) → K) → ℝ) :
    mean v = mean (fun T => v (hashed d owner s T)) := by
  let e := split (K:=K) (fun c => (d c).getD (s (owner c)))
  let f := fun b : ((M×C → K) × (C → K)) => v b.1
  have h : mean (fun T => f (e T)) = mean f := by unfold mean; rw [e.sum_comp,Fintype.card_congr e]
  exact (h.trans ((mean_prod f).trans (by simp [f]))).symm

/-- Each known address can guess the fallback of just its own user.
This costs one over the message-space size regardless of user count. -/
theorem many_bound (d : C → Option M) (owner : C → Fin u)
    (p : OracleComp (Spec M C K) α) (x : α)
    (q : ℕ) (budget : Within knownCost p q) :
    |mean (fun s : Fin u → M => mean (fun F : M × C → K => (probOutput (rawMany d owner s F p) x).toReal)) -
      mean (fun T : Table M C K => (probOutput (rows d T p) x).toReal)| ≤ (q:ℝ)/Fintype.card M := by
  have law (s : Fin u → M) := uniform_hash d owner s (fun F => mass (rawMany d owner s F p) x)
  change |mean (fun s : Fin u → M => mean (fun F : M × C → K => mass (rawMany d owner s F p) x)) - _| ≤ _
  simp_rw [law]
  rw [mean_comm]
  calc
    _ ≤ mean (fun T => |mean (fun s => mass (rawMany d owner s (hashed d owner s T) p) x) -
          mass (rows d T p) x|) := mix _ _
    _ ≤ mean (fun T => mean (dist d owner T p x)) := by
      apply mean_le; intro T
      have h := mix (fun s : Fin u → M => mass (rawMany d owner s (hashed d owner s T) p) x)
        (fun _ => mass (rows d T p) x)
      rw [mean_const] at h
      exact h
    _ ≤ _ := (mean_le _ (fun _ => (q:ℝ)/Fintype.card M)
      (fun T => coupled d owner T p x q budget)).trans_eq (mean_const _)

/-- The same coupling applies to arbitrary events on the completed transcript,
including predicates involving more than one challenge or both temporal orders. -/
theorem many_bound_event (d : C → Option M) (owner : C → Fin u)
    (p : OracleComp (Spec M C K) α) (E : α → Prop)
    (q : ℕ) (budget : Within knownCost p q) :
    |mean (fun s : Fin u → M => mean (fun F : M × C → K => (probEvent (rawMany d owner s F p) E).toReal)) -
      mean (fun T : Table M C K => (probEvent (rows d T p) E).toReal)| ≤ (q:ℝ)/Fintype.card M := by
  classical
  let test := fun x => decide (E x)
  have obs (r : ProbComp α) : probOutput (test <$> r) true = probEvent r E := by
    rw [← probEvent_eq_eq_probOutput,probEvent_map]
    simp [test,Function.comp_def]
  have h := many_bound d owner (test <$> p) true q (budget.map test)
  simpa only [rawMany,rows,simulateQ_map,obs] using h

end
end Frodo.Security.UCandidateRows
