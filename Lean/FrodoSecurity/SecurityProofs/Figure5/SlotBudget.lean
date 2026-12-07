import SecurityProofs.Figure5.SlotHybrid
import SecurityProofs.Figure5.DecapGuess
import SecurityProofs.Figure5.CrossRejectBudget

/-! A single external challenge replaces one of the real user's slots.
Each other slot uses exactly the public Figure 5 encapsulation interfaces.
The shadow blacklist can only decrease the decapsulation query count. -/
namespace Frodo.Security.Figure5SlotBudget
open Games OracleComp OracleSpec USimulation Figure5SlotHybrid
open Figure5DecapGuess (gCost fCost)
open Figure5CrossReject (decapsCost)
open scoped Classical
noncomputable section
set_option maxHeartbeats 700000
set_option linter.unusedSectionVars false
variable {I PK SK C K X : Type} {H : OracleSpec I} [DecidableEq C] [Fintype K] [Nonempty K]

/-- Number of unfilled slots other than the designated external slot. -/
def localSlots (cap slot taken : ℕ) : ℕ :=
  cap - taken - if taken ≤ slot ∧ slot < cap then 1 else 0

private theorem local_next (room : taken < cap) (neq : taken ≠ slot) :
    localSlots cap slot (taken+1) + 1 = localSlots cap slot taken := by
  unfold localSlots
  split <;> split <;> omega

private theorem external_next (room : taken < cap) (eq : taken=slot) :
    localSlots cap slot (taken+1) = localSlots cap slot taken := by
  unfold localSlots
  split <;> split <;> omega

private theorem forward_cost (w : (ℕ⊕I) ⊕ (Unit⊕Unit) → ℕ)
    (p : PublicComp H X) (q : ℕ) (hp : Within (fun i => w (.inl i)) p q) :
    Within w (Figure5Public.forward (ccaSpec 1 C K) p) q := by
  induction p using OracleComp.inductionOn generalizing q with
  | pure | failure => trivial
  | query_bind i t k ih =>
    exact ⟨hp.1,fun y => ih y _ (hp.2 y)⟩

private theorem extend_sub (w q t : ℕ) (hw : w ≤ q) : q - w + t ≤ q + t - w := by omega

theorem embed_bound (P : KEM H PK SK C K) (pub : Fin 1 → PK) (slot : ℕ)
    (w : (ℕ⊕I) ⊕ (Unit⊕Unit) → ℕ) (challenge_free : w (.inr (.inl ())) = 0) (price : ℕ)
    (issue_cost : ∀ pk b, Within (fun i => w (.inl i)) (issue P pk b) price)
    (A : OracleComp (Src H C K) X) (h : Hist 1 cap C) (q : ℕ) (budget : Within w A q) :
    Within w (embed P pub slot A h) (q + price * localSlots cap slot (h.entries 0).length) := by
  induction A using OracleComp.inductionOn generalizing q h with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨cost,next⟩ := budget
    rcases i with j | (u|u)
    · exact ⟨cost.trans (Nat.le_add_right ..),fun v => (ih v h _ (next v)).mono (extend_sub _ _ _ cost)⟩
    · cases u
      change Fin 1 at x
      have e : x = (0 : Fin 1) := Subsingleton.elim _ _; subst x
      change Within w (if r : (h.entries 0).length < cap then _ else _) _
      by_cases room : (h.entries 0).length < cap
      · rw [dif_pos room]; split
        next atSlot =>
          have slots (v : C) : localSlots cap slot ((h.record 0 v room).entries 0).length =
              localSlots cap slot (h.entries 0).length := by
            simpa only [Hist.record_self,List.length_cons] using external_next room atSlot
          refine ⟨by simp [challenge_free], fun v => ?_⟩
          have hih := ih v (h.record 0 v.1 room) _ (next v)
          simp only [challenge_free, Nat.sub_zero, slots] at hih
          simp only [challenge_free, Nat.sub_zero, pure_bind]
          exact hih
        next localSlot =>
          have slots (v : C) : localSlots cap slot ((h.record 0 v room).entries 0).length + 1 =
              localSlots cap slot (h.entries 0).length := by
            simpa only [Hist.record_self,List.length_cons] using local_next room localSlot
          have left := forward_cost (C:=C) (K:=K) w _ price (issue_cost (pub 0) (decide ((h.entries 0).length < slot)))
          change Within w (Figure5Public.forward (ccaSpec 1 C K) (issue P (pub 0) _) >>= _) _
          have eq : price + (q + price * localSlots cap slot ((h.entries 0).length+1)) =
                q + price * localSlots cap slot (h.entries 0).length := by
            rw [← local_next room localSlot,Nat.mul_add,Nat.mul_one]; omega
          rw [← eq]
          apply Within.bind left; intro v
          have hih := ih v (h.record 0 v.1 room) _ (next v)
          simp only [challenge_free, Nat.sub_zero, Hist.record_self, List.length_cons] at hih
          exact hih
      · rw [dif_neg room]; trivial
    · cases u
      obtain ⟨j,ct⟩ := x
      change Within w (if ct ∈ h.entries j then _ else _) _
      by_cases ban : ct ∈ h.entries j
      · rw [if_pos ban]; apply (ih none h _ (next none)).mono; omega
      · rw [if_neg ban]
        exact ⟨cost.trans (Nat.le_add_right ..),fun v => (ih v h _ (next v)).mono (extend_sub _ _ _ cost)⟩

variable {D R Z M S SS : Type} [DecidableEq S] [Fintype M] [Nonempty M]
    [Fintype S] [Nonempty S] [Fintype Z] [Nonempty Z] [Fintype SS] [Nonempty SS]

private theorem coins_free (w : ℕ ⊕ HashIndex → ℕ) (free : ∀ n, w (.inl n)=0)
    (p : ProbComp X) : Within w (liftM p : PublicComp (hashSpec D R K SS) X) 0 := by
  induction p using OracleComp.inductionOn with
  | pure | failure => trivial
  | query_bind i t k ih => exact ⟨by simp [free], fun v => by rw [free, Nat.sub_zero]; exact ih v⟩

private theorem bind_coins (w : ℕ ⊕ HashIndex → ℕ) (free : ∀ n, w (.inl n)=0)
    (p : ProbComp X) (f : X → PublicComp (hashSpec D R K SS) Y) (q : ℕ)
    (hq : ∀ x, Within w (f x) q) : Within w ((liftM p) >>= f) q := by
  simpa only [Nat.zero_add] using Within.bind (coins_free w free p) hq

private theorem issue_budget (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (raw : ℕ ⊕ HashIndex → ℕ) (free : ∀ n, raw (.inl n) = 0) (pk : PK) (b : Bool) :
    Within raw (issue (saltedFO (SS:=SS) P w) pk b)
      (raw (.inr .G₁) + raw (.inr .G₂) + raw (.inr .F)) := by
  unfold issue
  apply Within.bind (m:=0)
  · change Within raw ((liftM (uniform M)) >>= fun m => (liftM (uniform S)) >>= fun s => sfoEncAt P w pk m s) _
    apply bind_coins _ free
    intro m
    apply bind_coins _ free
    intro s
    have bounds (a b c : ℕ) : a ≤ a+b+c ∧ b ≤ a+b+c-a ∧ c ≤ a+b+c-a-b := by omega
    obtain ⟨ha,hb,hc⟩ := bounds (raw (.inr .G₁)) (raw (.inr .G₂)) (raw (.inr .F))
    exact ⟨ha,fun d => ⟨hb,fun v => ⟨hc,fun _ => trivial⟩⟩⟩
  · intro v
    exact Within.bind (n:=0) (m:=0) (coins_free _ free _) (fun _ => by trivial)

variable (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pub : Fin 1 → PK)
    (slot : Fin cap) (A : OracleComp (Src (hashSpec D R K SS) (C×S) SS) X) (q : ℕ)

theorem g_bound (cost : Within gCost A q) :
    Within gCost (embed (saltedFO P w) pub slot A (Hist.empty : Hist 1 cap (C×S))) (q+(cap-1)) := by
  have h := embed_bound (saltedFO P w) pub slot gCost rfl 1
    (fun pk b => issue_budget P w (fun i => gCost (.inl i)) (fun _ => rfl) pk b) A (Hist.empty : Hist 1 cap (C×S)) q cost
  simpa [localSlots,Hist.empty,slot.isLt] using h

theorem f_bound (cost : Within fCost A q) :
    Within fCost (embed (saltedFO P w) pub slot A (Hist.empty : Hist 1 cap (C×S))) (q+(cap-1)) := by
  have h := embed_bound (saltedFO P w) pub slot fCost rfl 1
    (fun pk b => issue_budget P w (fun i => fCost (.inl i)) (fun _ => rfl) pk b) A (Hist.empty : Hist 1 cap (C×S)) q cost
  simpa [localSlots,Hist.empty,slot.isLt] using h

theorem d_bound (cost : Within decapsCost A q) :
    Within decapsCost (embed (saltedFO P w) pub slot A (Hist.empty : Hist 1 cap (C×S))) q := by
  have h := embed_bound (saltedFO P w) pub slot decapsCost rfl 0
    (fun pk b => issue_budget P w (fun i => decapsCost (.inl i)) (fun _ => rfl) pk b) A (Hist.empty : Hist 1 cap (C×S)) q cost
  simpa using h

end
end Frodo.Security.Figure5SlotBudget
