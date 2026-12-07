import SecurityProofs.AppendixC.UEmbedSolver

/-! Pathwise oracle budgets for embedding a single Figure 6 user. An honest
challenge consumes an external public G query only for a locally generated
user. Each legal non-target decapsulation uses at most one G query and one
plaintext check. -/
namespace Frodo.Security.UEmbedSolver
open Games OracleComp OracleSpec UChallengeGame UKeySeparation UAfterChallengeST USimulation
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK M S C R K α : Type}

def adaptiveWeight (g p d : ℕ) : (ℕ ⊕ (Unit ⊕ Unit)) ⊕ (Unit ⊕ Unit) → ℕ
  | .inl (.inr (.inl ())) => g
  | .inl (.inr (.inr ())) => p
  | .inr (.inr ()) => d
  | _ => 0

abbrev weight (g p : ℕ) := adaptiveWeight g p (g+p)

def remainingSlots (g : ℕ) (j : Fin u) (h : Hist u cap X) : ℕ :=
  ∑ i, (cap - (h.entries i).length) * (if i = j then 0 else g)

theorem remainingSlots_record (g : ℕ) (j i : Fin u) (h : Hist u cap X) (x : X) (room) :
    remainingSlots g j h = (if i=j then 0 else g) + remainingSlots g j (h.record i x room) := by
  unfold remainingSlots
  let w := fun t : Fin u => if t=j then 0 else g
  have one : (∑ t, if t=i then w i else 0) = w i := by simp
  change _ = w i + ∑ t, (cap - ((h.record i x room).entries t).length) * w t
  rw [← one, ← Finset.sum_add_distrib]
  apply Finset.sum_congr rfl
  intro t _
  by_cases e : t = i
  · subst t
    simp only [if_true,Hist.record_self,List.length_cons]
    have count : cap - (h.entries i).length = (cap - ((h.entries i).length + 1)) + 1 := by omega
    rw [count, Nat.add_mul, Nat.one_mul, Nat.add_comm]
  · simp [e,w]

theorem remainingSlots_empty (g : ℕ) (j : Fin u) :
    remainingSlots g j (Hist.empty : Hist u cap X) = (u-1)*cap*g := by
  unfold remainingSlots
  rw [← Finset.sum_erase_add _ _ (Finset.mem_univ j)]
  simp only [Hist.empty,List.length_nil,Nat.sub_zero,if_pos rfl,if_true,Nat.mul_zero,Nat.add_zero]
  calc
    _ = ∑ _i ∈ Finset.univ.erase j, cap*g := by
      apply Finset.sum_congr rfl
      intro i hi
      rw [if_neg (Finset.mem_erase.mp hi).1]
    _ = _ := by simp [Nat.mul_assoc]

private theorem getG_budget (a : M × S) (g p : ℕ) :
    Within (targetCost g p) (getG (C:=C) (R:=R) a) g := ⟨le_rfl, fun _ => trivial⟩

private theorem known_budget (T : Rows M C S K) (a : Address M C S) (g p : ℕ) :
    Within (targetCost g p) (known (R:=R) T a) p := ⟨le_rfl, fun _ => trivial⟩

variable [DecidableEq C] [DecidableEq S] [DecidableEq M]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType K]

private theorem local_budget (P : STU.Base PK SK C M R) (key : PK × (SK × PK) × M)
    (ct : C × S) (g p : ℕ) : Within (targetCost g p) (localMessage P key ct) g := by
  unfold localMessage
  split
  · trivial
  · exact ⟨le_rfl, fun _ => trivial⟩

private theorem gen_budget (P : STU.Base PK SK C M R) (j i : Fin u) (ks : Keys u PK SK M)
    (g p : ℕ) : Within (targetCost g p) (genCt (S:=S) P j ks i) (if i=j then 0 else g) := by
  unfold genCt
  split
  · exact ⟨le_rfl, fun _ => trivial⟩
  · apply (Within.bind (freeDraw (M:=M) (C:=C) (R:=R) (S:=S) (STU.draw M) g p)
        (m:=g) (fun m => ?_)).mono (by omega)
    apply (Within.bind (freeDraw (M:=M) (C:=C) (R:=R) (S:=S) (STU.draw S) g p)
        (m:=g) (fun s => ?_)).mono (by omega)
    exact ⟨le_rfl, fun _ => trivial⟩

private theorem record_with_budget {L Y : Type} (P : STU.Base PK SK C M R) (j : Fin u) (ks : Keys u PK SK M)
    (T : Rows M C S K) (A : OracleComp (Source u M S C R K) α) (g p d q : ℕ) (dEnough : u ≠ 1 → g+p ≤ d)
    (log : Address M C S → L → (K → L → OracleComp (Short M S C R) Y) → OracleComp (Short M S C R) Y)
    (cost : ∀ a xs k n, (∀ z l, Within (targetCost g p) (k z l) n) →
      Within (targetCost g p) (log a xs k) (p+n))
    (close : Hist u cap (C × S) → L → Y)
    (budget : Within (adaptiveWeight g p d) A q) (h : Hist u cap (C × S)) (xs : L) :
    Within (targetCost g p) (recordWith P j ks (fun {_} x => x) (known T)
      (fun ct => pure (T (ct,none))) log close A h xs) (q + remainingSlots g j h) := by
  induction A using OracleComp.inductionOn generalizing q h xs with
  | pure | failure => trivial
  | query_bind t a k ih =>
    obtain ⟨hc,hk⟩ := budget
    rcases t with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
    · exact ⟨Nat.zero_le _,fun y => ih y q (hk y) h xs⟩
    · change g ≤ q at hc
      exact (Within.bind (getG_budget a g p) (fun r => ih r (q-g) (hk r) h xs)).mono (by omega)
    · change p ≤ q at hc
      exact (cost a xs _ _ (fun z l => ih z (q-p) (hk z) h l)).mono (by omega)
    · change Fin u at a
      change Within _ (if room : (h.entries a).length < cap then _ else _) _
      split
      next room =>
        let n := if a=j then 0 else g
        have enough : n ≤ q + remainingSlots g j h := by
          have term : n ≤ (cap - (h.entries a).length) * n :=
            Nat.le_mul_of_pos_left n (by omega)
          have sum : (cap - (h.entries a).length) * n ≤ remainingSlots g j h :=
            Finset.single_le_sum (f:=fun i => (cap - (h.entries i).length) * (if i=j then 0 else g))
              (fun i _ => Nat.zero_le _) (Finset.mem_univ a)
          omega

        apply (Within.bind (gen_budget (S:=S) P j a ks g p) (m:=q + remainingSlots g j h - n) (fun ct => ?_)).mono
          (by change n + _ ≤ _; omega)
        apply (Within.bind (freeDraw (M:=M) (S:=S) (C:=C) (R:=R) ($ᵗ K) g p)
          (fun z => ih (ct,z) q (hk _) (h.record a ct room) xs)).mono
        have e := remainingSlots_record g j a h ct room
        change 0 + _ ≤ q + remainingSlots g j h - (if a=j then 0 else g)
        by_cases same : a=j <;> simp only [same,if_true,if_false] at e ⊢ <;> omega
      next => trivial
    · obtain ⟨i,ct⟩ := a
      change d ≤ q at hc
      change Within _ (if ct ∈ h.entries i then _ else if i = j then _ else _) _
      split
      · exact (ih none _ (hk _) h xs).mono (by change q-d+_ ≤ _; omega)
      · split
        · exact (ih _ _ (hk _) h xs).mono (by change q-d+_ ≤ _; omega)
        next ne =>
          have enough : g+p ≤ d := dEnough (by rintro rfl; exact ne (Subsingleton.elim _ _))
          apply (Within.bind (local_budget P (ks i) ct g p) (fun m =>
            Within.bind (known_budget T (m,ct) g p) (fun z => ih (some z) (q-d) (hk _) h xs))).mono
          omega

theorem record_with_empty_budget {L Y : Type} (P : STU.Base PK SK C M R) (j : Fin u) (ks : Keys u PK SK M)
    (T : Rows M C S K) (A : OracleComp (Source u M S C R K) α) (g p d n cap : ℕ) (dEnough : u ≠ 1 → g+p ≤ d)
    (log : Address M C S → L → (K → L → OracleComp (Short M S C R) Y) → OracleComp (Short M S C R) Y)
    (cost : ∀ a xs k n, (∀ z l, Within (targetCost g p) (k z l) n) →
      Within (targetCost g p) (log a xs k) (p+n))
    (close : Hist u cap (C × S) → L → Y) (initial : L)
    (budget : Within (adaptiveWeight g p d) A n) :
    Within (targetCost g p) (recordWith P j ks (fun {_} x => x) (known T)
      (fun ct => pure (T (ct,none))) log close A Hist.empty initial) (n + (u-1)*cap*g) := by
  simpa only [remainingSlots_empty] using record_with_budget P j ks T A g p d n dEnough log cost close budget Hist.empty initial

theorem within_add {I : Type} {H : OracleSpec I} (w v : I → ℕ) (A : OracleComp H α)
    (a b : ℕ) (ha : Within w A a) (hb : Within v A b) :
    Within (fun i => w i + v i) A (a+b) := by
  induction A using OracleComp.inductionOn generalizing a b with
  | pure | failure => trivial
  | query_bind i t k ih =>
    obtain ⟨ha,ka⟩ := ha
    obtain ⟨hb,kb⟩ := hb
    exact ⟨Nat.add_le_add ha hb,fun y => (ih y _ _ (ka y) (kb y)).mono
      (by change a-w i+(b-v i) ≤ a+b-(w i+v i); omega)⟩

variable [Fintype C] [Fintype K] [Nonempty K]

theorem record_empty_budget (P : STU.Base PK SK C M R) (j : Fin u) (ks : Keys u PK SK M)
    (T : Rows M C S K) (A : OracleComp (Source u M S C R K) α) (g p n cap : ℕ)
    (budget : Within (weight g p) A n) :
    Within (targetCost g p) (record P j ks T A (Hist.empty : Hist u cap (C × S)) [])
      (n + (u-1)*cap*g) := by
  exact record_with_empty_budget P j ks T A g p (g+p) n cap (fun _ => le_rfl) _
    (fun a xs k n hk => Within.bind (known_budget T a g p) (fun z => hk z (a.1::xs))) _ [] budget

private theorem solverAt_weight {q : ℕ} [NeZero q] (P : STU.Base PK SK C M R)
    (j : Fin u) (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool)
    (pub : Fin 1 → PK) (g p n : ℕ) (ha : ∀ pk, Within (weight g p) (A pk) n) :
    Within (targetCost g p) (solverAt (q:=q) P j cap dummy A pub) (n + (u-1)*cap*g) := by
  let total := n + (u-1)*cap*g
  apply (Within.bind (freeDraw (M:=M) (S:=S) (C:=C) (R:=R) (STEventTrace.keys (keyDraw P) u) g p)
    (m:=total) (fun ks => ?_)).mono (by simp [total])
  apply (Within.bind (freeDraw (M:=M) (S:=S) (C:=C) (R:=R) (Games.uniform (Rows M C S K)) g p)
    (m:=total) (fun T => ?_)).mono (by simp)
  apply (Within.bind (record_empty_budget P j ks T _ g p n cap (ha _))
    (m:=0) (fun xs => ?_)).mono (by simp [total])
  exact (Within.bind (freeDraw (M:=M) (S:=S) (C:=C) (R:=R) (Games.uniform (Fin q)) g p)
    (fun z => (by trivial : Within (targetCost g p) (pure ((0:Fin 1),xs.getD z dummy)) 0)))

private theorem solver_weight {q u : ℕ} [NeZero q] [NeZero u] (P : STU.Base PK SK C M R)
    (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool)
    (pub : Fin 1 → PK) (g p n : ℕ) (ha : ∀ pk, Within (weight g p) (A pk) n) :
    Within (targetCost g p) (solver (q:=q) P cap dummy A pub) (n + (u-1)*cap*g) := by
  exact (Within.bind (freeDraw (M:=M) (S:=S) (C:=C) (R:=R) (Games.uniform (Fin u)) g p)
    (fun j => solverAt_weight (q:=q) P j cap dummy A pub g p n ha)).mono (by simp)

/-- Public G is charged for original G calls, potential non-target ciphertext
re-encryption, and one fresh encryption for each non-target honest challenge. -/
theorem solver_g_budget {q u : ℕ} [NeZero q] [NeZero u] (P : STU.Base PK SK C M R)
    (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool)
    (pub : Fin 1 → PK) (qG qD : ℕ) (hg : ∀ pk, Within UQueryExtraction.gCost (A pk) qG)
    (hd : ∀ pk, Within UQueryExtraction.dCost (A pk) qD) :
    Within STEventTrace.hashCost (solver (q:=q) P cap dummy A pub) (qG+qD+(u-1)*cap) := by
  have src : weight 1 0 = fun i => UQueryExtraction.gCost i + UQueryExtraction.dCost i := by
    funext i; rcases i with (n|(⟨⟩|⟨⟩))|(⟨⟩|⟨⟩) <;> rfl
  have dst : targetCost 1 0 = STEventTrace.hashCost := by
    funext i; rcases i with (n|⟨⟩)|(⟨⟩|⟨⟩) <;> rfl
  simpa only [Nat.mul_one,dst] using solver_weight (q:=q) P cap dummy A pub 1 0 (qG+qD)
    (fun pk => src ▸ within_add _ _ (A pk) qG qD (hg pk) (hd pk))

/-- Each public F query and legal non-target decapsulation costs at most
one target-user plaintext check. -/
theorem solver_p_budget {u q : ℕ} [NeZero u] [NeZero q] (P : STU.Base PK SK C M R)
    (cap : ℕ) (dummy : M) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool)
    (pub : Fin 1 → PK) (qD : ℕ) (hf : ∀ pk, Within UQueryExtraction.fCost (A pk) q)
    (hd : ∀ pk, Within UQueryExtraction.dCost (A pk) qD) :
    Within USimulation.pcoCost (solver (q:=q) P cap dummy A pub) (q+qD) := by
  have src : weight 0 1 = fun i => UQueryExtraction.fCost i + UQueryExtraction.dCost i := by
    funext i; rcases i with (n|(⟨⟩|⟨⟩))|(⟨⟩|⟨⟩) <;> rfl
  have dst : targetCost 0 1 = USimulation.pcoCost (ι:=Unit) := by
    funext i; rcases i with (n|⟨⟩)|(⟨⟩|⟨⟩) <;> rfl
  simpa only [Nat.mul_zero,Nat.add_zero,dst] using solver_weight (q:=q) P cap dummy A pub 0 1 (q+qD)
    (fun pk => src ▸ within_add _ _ (A pk) q qD (hf pk) (hd pk))

end
end Frodo.Security.UEmbedSolver
