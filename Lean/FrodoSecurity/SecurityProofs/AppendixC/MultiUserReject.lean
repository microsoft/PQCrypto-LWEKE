import SecurityProofs.Shared.DeferredSampling
import SecurityProofs.AppendixC.SaltCollision

/-! Multi-user implicit rejection with a single final hash. A public hash
query specifies its ciphertext/salt prefix and suffix, without a user tag.
Real rejection at user u calls the public hash on that user's fallback secret.
The comparison game gives every (user, prefix) a separately sampled, consistent
rejection response. Both interpreters allow arbitrary adaptive rejection requests.
-/
namespace Frodo.Security.MultiUserReject
open OracleSpec OracleComp HiddenHash DeferredSampling
open Finset
noncomputable section
open scoped Classical

abbrev Keys (users : Nat) (S : Type) := SaltCollision.Tape 1 users S
abbrev Tag (users : Nat) (S : Type) := S ⊕ Fin users
/-- The left channel contains other inputs to F. The right channel has either
a parsed public final-hash address or a user-specific rejection request. -/
abbrev Addr (users : Nat) (P S X : Type) := X ⊕ (P × Tag users S)
abbrev Prog (users : Nat) (P S X O α : Type) := OracleComp (Addr users P S X →ₒ O) α

def key (k : Keys u S) (j : Fin u) : S := k (0,j)

def realAddr (k : Keys u S) : Addr u P S X → Addr u P S X
  | .inr (p,.inr j) => .inr (p,.inl (key k j))
  | a => a

private def record [DecidableEq S] (a : Addr u P S X) (q : Finset S) : Finset S :=
  match a with
  | .inr (_,.inl s) => insert s q
  | _ => q

private def evalTree [DecidableEq S] (T : Addr u P S X → O) :
    FreeMonad (OracleQuery (Addr u P S X →ₒ O)) α → α × Finset S
  | .pure x => (x,∅)
  | .roll (.query () i) next =>
    let (v,q) := evalTree T (next (T i))
    (v,record i q)

/-- Run the adaptive oracle program and retain the distinct public guesses. -/
def run [DecidableEq S] (T : Addr u P S X → O) (A : Prog u P S X O α) : Option α × Finset S :=
  evalTree T A.run

private def swapTag (k : Keys u S) : Tag u S → Tag u S
  | .inl s => if h : ∃ j, key k j = s then .inr h.choose else .inl s
  | .inr j => .inl (key k j)

private theorem swap_key (k : Keys u S) (h : Function.Injective (key k)) (j : Fin u) :
    swapTag k (.inl (key k j)) = .inr j := by
  have he : ∃ i, key k i = key k j := ⟨j,rfl⟩
  simp only [swapTag,dif_pos he,h he.choose_spec]

private def tagPerm (k : Keys u S) (h : Function.Injective (key k)) : Tag u S ≃ Tag u S where
  toFun := swapTag k
  invFun := swapTag k
  left_inv z := by
    cases z with
    | inr j => exact swap_key _ h j
    | inl s =>
      by_cases he : ∃ j, key k j = s
      · simp [swapTag,he,he.choose_spec]
      · simp [swapTag,he]
  right_inv z := by
    cases z with
    | inr j => exact swap_key _ h j
    | inl s =>
      by_cases he : ∃ j, key k j = s
      · simp [swapTag,he,he.choose_spec]
      · simp [swapTag,he]

private def perm (k : Keys u S) (h : Function.Injective (key k)) : Addr u P S X ≃ Addr u P S X :=
  Equiv.sumCongr (Equiv.refl _) (Equiv.prodCongr (Equiv.refl _) (tagPerm k h))

private theorem coupled [DecidableEq S] (k : Keys u S) (hi : Function.Injective (key k))
    (T : Addr u P S X → O) (A : Prog u P S X O α)
    (miss : ∀ j, key k j ∉ (run T A).2) :
    (run (T ∘ perm k hi ∘ realAddr k) A).1 = (run T A).1 := by
  induction A using OracleComp.inductionOn with
  | pure => rfl
  | failure => rfl
  | query_bind a i c ih =>
    cases a
    change ∀ j, key k j ∉ record i (run T (c (T i))).2 at miss
    change (run _ (c (T (perm k hi (realAddr k i))))).1 = _
    rcases i with x | ⟨p,s|j⟩
    · exact ih _ miss
    · have ne : ¬∃ j, key k j = s := by
        rintro ⟨j,h⟩; exact miss j (h ▸ mem_insert_self ..)
      have eqn : perm k hi (realAddr k (.inr (p,.inl s) : Addr u P S X)) = .inr (p,.inl s) := by
        simp [realAddr,perm,tagPerm,swapTag,ne]
      rw [eqn]
      exact ih _ (fun j hj => miss j (mem_insert_of_mem hj))
    · have eqn : perm k hi (realAddr k (.inr (p,.inr j) : Addr u P S X)) = .inr (p,.inr j) := by
        change Sum.inr (p,swapTag k (.inl (key k j))) = _
        rw [swap_key k hi j]
      rw [eqn]
      exact ih _ miss

private def fixedEquiv (I S : Type) [DecidableEq I] (i : I) (v : S) :
    ({k : I → S // k i = v} × S) ≃ (I → S) where
  toFun k := Function.update k.1.val i k.2
  invFun k := (⟨Function.update k i v,by simp⟩,k i)
  left_inv := by
    rintro ⟨⟨f,h⟩,s⟩
    apply Prod.ext
    · apply Subtype.ext; funext j
      by_cases e : j = i
      · subst j; simp [h]
      · simp [Function.update_of_ne e]
    · simp
  right_inv f := by
    funext j
    by_cases e : j = i
    · subst j; simp
    · simp [Function.update_of_ne e]

theorem fixed_count (I S : Type) [Fintype I] [DecidableEq I] [Fintype S] (i : I) (v : S) :
    (univ.filter (fun k : I → S => k i = v)).card * Fintype.card S = Fintype.card (I → S) := by
  rw [← Fintype.card_subtype, ← Fintype.card_prod]
  exact Fintype.card_congr (fixedEquiv I S i v)

private def badKeys (u : Nat) {S : Type} [Fintype S] (q : Finset S) : Finset (Keys u S) :=
  SaltCollision.bad 1 u S ∪ univ.biUnion fun p : Fin u × q =>
    univ.filter (fun k : Keys u S => k (0,p.1) = p.2.val)

private theorem clean {k : Keys u S} [Fintype S] {q : Finset S} (h : k ∉ badKeys u q) :
    Function.Injective (key k) ∧ ∀ j, key k j ∉ q := by
  constructor
  · intro i j eqn
    by_contra hn
    rcases lt_or_gt_of_ne hn with hij | hji
    · exact h (mem_union_left _ (SaltCollision.mem_bad.mpr ⟨0,i,j,hij,eqn⟩))
    · exact h (mem_union_left _ (SaltCollision.mem_bad.mpr ⟨0,j,i,hji,eqn.symm⟩))
  · intro j hq
    exact h (mem_union_right _ (mem_biUnion.mpr
      ⟨(j,⟨key k j,hq⟩),mem_univ _,mem_filter.mpr ⟨mem_univ _,rfl⟩⟩))

theorem bad_count (u : Nat) {S : Type} [Fintype S] (q : Finset S) :
    (badKeys u q).card * Fintype.card S ≤ (u.choose 2 + u*q.card) * Fintype.card (Keys u S) := by
  let sets := fun p : Fin u × q => univ.filter (fun k : Keys u S => k (0,p.1) = p.2.val)
  have one (p : Fin u × q) : (sets p).card * Fintype.card S = Fintype.card (Keys u S) := by
    apply fixed_count
  have uni : (univ.biUnion sets).card * Fintype.card S ≤ u*q.card*Fintype.card (Keys u S) := by
    calc
      _ ≤ (∑ p, (sets p).card) * Fintype.card S := Nat.mul_le_mul_right _ card_biUnion_le
      _ = ∑ _p : Fin u × q, Fintype.card (Keys u S) := by simp only [sum_mul,one]
      _ = _ := by simp
  have coll := SaltCollision.bad_count 1 u S
  simp only [one_mul] at coll
  calc
    _ ≤ ((SaltCollision.bad 1 u S).card + (univ.biUnion sets).card) * Fintype.card S :=
      Nat.mul_le_mul_right _ (card_union_le _ _)
    _ ≤ _ := by rw [Nat.add_mul,Nat.add_mul]; exact Nat.add_le_add coll uni

abbrev Sample (u : Nat) (P S X O : Type) := Keys u S × (Addr u P S X → O)

private def chosenPerm (k : Keys u S) : Addr u P S X ≃ Addr u P S X :=
  if h : Function.Injective (key k) then perm k h else Equiv.refl _

private def jointPerm : Sample u P S X O ≃ Sample u P S X O where
  toFun z := (z.1, z.2 ∘ chosenPerm z.1)
  invFun z := (z.1, z.2 ∘ (chosenPerm z.1).symm)
  left_inv := by rintro ⟨k,T⟩; simp [Function.comp_def]
  right_inv := by rintro ⟨k,T⟩; simp [Function.comp_def]

variable [DecidableEq S] [Fintype S] [Nonempty S] [Fintype P] [Fintype X] [Fintype O] [Nonempty O]
variable [DecidableEq P] [DecidableEq X] [DecidableEq O]

private def realWin (A : Prog u P S X O Bool) (z : Sample u P S X O) : Bool :=
  (run (z.2 ∘ realAddr z.1) A).1 == some true

private def idealWin (A : Prog u P S X O Bool) (z : Sample u P S X O) : Bool :=
  (run z.2 A).1 == some true

/-- Sample one shared F table and a fresh fallback per user. In the comparison
experiment the independent entries indexed by (prefix,user) handle rejection. -/
def real (A : Prog u P S X O Bool) : ProbComp Bool :=
  realWin A <$> uniformSelect (Sample u P S X O) (univ : Finset (Sample u P S X O))
def ideal (A : Prog u P S X O Bool) : ProbComp Bool :=
  idealWin A <$> uniformSelect (Sample u P S X O) (univ : Finset (Sample u P S X O))

private theorem hit_rate (q : Finset S) :
    mean (fun k : Keys u S => if k ∈ badKeys u q then (1:ℝ) else 0) ≤
      ((u.choose 2 : ℝ) + u*q.card) / (Fintype.card S : ℝ) := by
  classical
  unfold mean
  simp only [← sum_filter, filter_mem_eq_inter, univ_inter, sum_const, nsmul_eq_mul, mul_one]
  have ht : (0:ℝ) < Fintype.card (Keys u S) := by exact_mod_cast Fintype.card_pos
  have hs : (0:ℝ) < Fintype.card S := by exact_mod_cast Fintype.card_pos
  apply (div_le_div_iff₀ ht hs).mpr
  exact_mod_cast bad_count u q

/-- Operational game hop for overlapping prefixes. The last term comes from
different users drawing the same fallback while their ideal services are independent. -/
theorem rejection_gap (A : Prog u P S X O Bool) (qF : Nat)
    (budget : ∀ T, (run T A).2.card ≤ qF) :
    |(probOutput (real A) true).toReal - (probOutput (ideal A) true).toReal| ≤
      ((u:ℝ)*qF + u.choose 2) / Fintype.card S := by
  rw [real,ideal,← chance_eq_prob, ← chance_eq_prob]
  rw [← chance_perm (realWin A) jointPerm]
  let bad := fun z : Sample u P S X O => decide (z.1 ∈ badKeys u (run z.2 A).2)
  apply le_trans (chance_bound _ _ bad ?_)
  · rw [chance_mean,mean_prod,mean_comm]
    apply le_trans (mean_le _ (fun _ => ((u:ℝ)*qF + u.choose 2) / Fintype.card S) ?_)
    · exact le_of_eq (mean_const _)
    · intro T
      change mean (fun k : Keys u S => if decide (k ∈ badKeys u (run T A).2) then (1:ℝ) else 0) ≤ _
      simp only [decide_eq_true_eq]
      apply le_trans (hit_rate (run T A).2)
      apply div_le_div_of_nonneg_right _ (Nat.cast_nonneg _)
      rw [add_comm]
      gcongr
      exact_mod_cast budget T
  · rintro ⟨k,T⟩ h
    obtain ⟨hi,miss⟩ := clean (of_decide_eq_false h)
    change ((run ((T ∘ chosenPerm k) ∘ realAddr k) A).1 == some true) = _
    rw [chosenPerm,dif_pos hi]
    exact congrArg (fun v => v == some true) (coupled k hi T A miss)

/-- An independent finite uniform private tape may choose the whole adaptive
observer and its context. -/
theorem randomized_gap {R : Type} [Fintype R] [Nonempty R] [SelectableType R]
    (A : R → Prog u P S X O Bool) (qF : Nat)
    (budget : ∀ r T, (run T (A r)).2.card ≤ qF) :
    |(probOutput (($ᵗ R) >>= fun r => real (A r)) true).toReal -
      (probOutput (($ᵗ R) >>= fun r => ideal (A r)) true).toReal| ≤
      ((u:ℝ)*qF + u.choose 2) / Fintype.card S := by
  rw [uniform_then,uniform_then,mean_sub]
  apply le_trans (abs_mean_le _)
  exact (mean_le _ _ (fun r => rejection_gap (A r) qF (budget r))).trans_eq (mean_const _)

/-- With twice-the-winning-bias normalization, both terms acquire a factor two. -/
theorem normalized_gap (A : Prog u P S X O Bool) (qF : Nat)
    (budget : ∀ T, (run T A).2.card ≤ qF) :
    2*|(probOutput (real A) true).toReal - (probOutput (ideal A) true).toReal| ≤
      2*(((u:ℝ)*qF + u.choose 2) / Fintype.card S) :=
  mul_le_mul_of_nonneg_left (rejection_gap A qF budget) (by norm_num)

/-- A two-query observer compares rejection outputs at a common prefix.
It issues no public hash query. -/
def compareTwo : Prog 2 Unit Bool Empty Bool Bool := do
  let x ← liftM (query (spec := Addr 2 Unit Bool Empty →ₒ Bool) () (Sum.inr ((),Sum.inr (0:Fin 2)) : Addr 2 Unit Bool Empty))
  let y ← liftM (query (spec := Addr 2 Unit Bool Empty →ₒ Bool) () (Sum.inr ((),Sum.inr (1:Fin 2)) : Addr 2 Unit Bool Empty))
  pure (x == y)

theorem compareTwo_budget (T : Addr 2 Unit Bool Empty → Bool) :
    (run T compareTwo).2 = ∅ := rfl

private theorem chance_count (e : I → Bool) [Fintype I] :
    chance e = ((univ.filter (fun i => e i = true)).card : ℝ) / Fintype.card I := by
  unfold chance
  simp [← sum_filter]

/-- Exhaustive count of the 64 equally likely tables and secret pairs. -/
theorem compareTwo_probabilities :
    (probOutput (real compareTwo) true).toReal = 3/4 ∧
    (probOutput (ideal compareTwo) true).toReal = 1/2 := by
  rw [real,ideal,← chance_eq_prob,← chance_eq_prob,chance_count,chance_count]
  have r : (univ.filter (fun z : Sample 2 Unit Bool Empty Bool => realWin compareTwo z = true)).card = 48 := by decide
  have i : (univ.filter (fun z : Sample 2 Unit Bool Empty Bool => idealWin compareTwo z = true)).card = 32 := by decide
  have size : Fintype.card (Sample 2 Unit Bool Empty Bool) = 64 := by decide
  rw [r,i,size]
  norm_num

theorem compareTwo_gap :
    |(probOutput (real compareTwo) true).toReal - (probOutput (ideal compareTwo) true).toReal| =
      1/4 := by rw [compareTwo_probabilities.1,compareTwo_probabilities.2]; norm_num

end
end Frodo.Security.MultiUserReject
