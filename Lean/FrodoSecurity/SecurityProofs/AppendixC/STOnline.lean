import SecurityProofs.Shared.ProbCompLaws
import SecurityProofs.AppendixC.STChallenge

/-! Equivalence of the private challenge tape and on-demand uniform messages
in an adaptive multi-target search attack. Each user has a separate cursor. -/
namespace Frodo.Security.STOnline
open STChallenge Games OracleSpec OracleComp DeferredSampling
noncomputable section
variable {ι : Type} {H : OracleSpec ι} {PK SK M C : Type} {u c : ℕ}

def put (s : Tape u c M) (j : Fin u) (q : Fin c) (m : M) : Tape u c M :=
  Function.update s j (Function.update (s j) q m)

def merge (st : Counter u c) (past future : Tape u c M) : Tape u c M :=
  fun j q => if q.val < (st.entries j).length then past j q else future j q

private theorem swap_twice (t : Tape u c M) (j : Fin u) (q : Fin c) (m : M) :
    put (put t j q m) j q (t j q) = t := by
  ext i s
  by_cases hi : i = j <;> by_cases hs : s = q <;> simp_all [put, Function.update]

private def swap (j : Fin u) (q : Fin c) : (Tape u c M × M) ≃ (Tape u c M × M) where
  toFun z := (put z.1 j q z.2, z.1 j q)
  invFun z := (put z.1 j q z.2, z.1 j q)
  left_inv := by rintro ⟨t,m⟩; simp [swap_twice, put]
  right_inv := by rintro ⟨t,m⟩; simp [swap_twice, put]

theorem merge_step (st : Counter u c) (past future : Tape u c M)
    (j : Fin u) (room : (st.entries j).length < c) (m : M) :
    merge st past (put future j ⟨_,room⟩ m) =
      merge (st.record j () room) (put past j ⟨_,room⟩ m) future := by
  funext i q
  by_cases hi : i = j
  · subst i
    by_cases hq : q.val = (st.entries j).length
    · have eq : q = ⟨_,room⟩ := Fin.ext hq
      subst q
      simp [merge, put]
    · have ne : q ≠ ⟨_,room⟩ := fun h => hq (Fin.ext_iff.mp h)
      have lt : q.val < (st.entries j).length + 1 ↔ q.val < (st.entries j).length := by omega
      simp [merge, put, Function.update_of_ne ne, lt]
  · simp [merge, put, Hist.record_other _ _ _ _ _ hi, Function.update_of_ne hi]

private theorem hit_merge (st : Counter u c) (past future : Tape u c M) (a : Fin u × M) :
    found (merge st past future) a st = found past a st := by
  classical
  change decide (∃ q : Fin c, q.val < (st.entries a.1).length ∧ _ ) = decide _
  congr 1
  apply propext
  apply exists_congr
  intro q
  apply and_congr_right
  intro h
  simp [merge, h]

variable [Fintype M] [Nonempty M]

theorem refresh (j : Fin u) (q : Fin c) (f : M → Tape u c M → ProbComp α) (a : α) :
    probOutput (Games.uniform (Tape u c M) >>= fun t => f (t j q) t) a =
    probOutput (Games.uniform M >>= fun m => Games.uniform (Tape u c M) >>= fun t => f m (put t j q m)) a := by
  classical
  letI := finiteSampler (Tape u c M)
  letI := finiteSampler M
  apply (ENNReal.toReal_eq_toReal_iff' probOutput_ne_top probOutput_ne_top).mp
  change (probOutput (($ᵗ (Tape u c M)) >>= _) a).toReal =
    (probOutput (($ᵗ M) >>= fun m => ($ᵗ (Tape u c M)) >>= _) a).toReal
  rw [uniform_then, uniform_then]
  simp_rw [uniform_then]
  let g := fun z : Tape u c M × M => (probOutput (f (z.1 j q) z.1) a).toReal
  calc
    _ = mean g := by rw [mean_prod]; simp [g]
    _ = mean (fun z => g (swap j q z)) := by
      unfold mean
      rw [(swap j q).sum_comp]
    _ = _ := by
      rw [mean_prod, mean_comm]
      simp [g, swap, put]

variable [DecidableEq ι] [H.DecidableEq] [∀ i, SelectableType (H.range i)]

def frozen (P : Games.PKE H PK SK C M) (pub : Fin u → PK) (p : OWBody H u C M)
    (st : Counter u c) (t : Tape u c M) (cache : H.QueryCache) : ProbComp Bool := do
  let z ← closeAt (transcript P pub t p st) cache
  return found t z.1.1 z.1.2

/-- A fresh message is drawn on each legal call and used immediately. Its
slot remains private and is retained solely to check the final guess. -/
def online (P : Games.PKE H PK SK C M) (pub : Fin u → PK) (p : OWBody H u C M) :
    Counter u c → Tape u c M → H.QueryCache → ProbComp Bool :=
  p.construct' (fun a st past _ => pure (found past a st))
    (fun i arg _ next st past cache => match i, arg, next with
      | .inl i, x, k => do
          let z ← closeAt (OracleComp.lift (query (spec := PublicOracles H) i x)) cache
          k z.1 st past z.2
      | .inr (), j, k => if room : (st.entries j).length < c then do
          let m ← Games.uniform M
          let z ← closeAt (P.enc (pub j) m) cache
          k z.1 (st.record j () room) (put past j ⟨_,room⟩ m) z.2
        else failure)
    (fun _ _ _ => failure)

omit [Fintype M] [Nonempty M] in
private theorem frozen_pub (P : Games.PKE H PK SK C M) (pub : Fin u → PK) (i : ℕ ⊕ ι)
    (x : (PublicOracles H).domain i) (k : (PublicOracles H).range i → OracleComp (PublicOracles H ++ₒ OWSpec u C) (Fin u × M))
    (st : Counter u c) (t : Tape u c M) (cache : H.QueryCache) :
    frozen P pub (liftM (query (spec := PublicOracles H ++ₒ OWSpec u C) (.inl i) x) >>= k : OracleComp (PublicOracles H ++ₒ OWSpec u C) (Fin u × M)) st t cache =
      (closeAt (OracleComp.lift (query (spec := PublicOracles H) i x)) cache >>= fun z =>
        frozen P pub (k z.1) st t z.2) := by
  unfold frozen
  change (closeAt (OracleComp.lift (query (spec := PublicOracles H) i x) >>= _) cache >>= _) = _
  rw [close_bind, bind_assoc]
  rfl

omit [Fintype M] [Nonempty M] in
private theorem frozen_chal (P : Games.PKE H PK SK C M) (pub : Fin u → PK) (j : Fin u)
    (k : C → OracleComp (PublicOracles H ++ₒ OWSpec u C) (Fin u × M)) (st : Counter u c) (t : Tape u c M) (cache : H.QueryCache)
    (room : (st.entries j).length < c) :
    frozen P pub (liftM (query (spec := PublicOracles H ++ₒ OWSpec u C) (.inr ()) j) >>= k : OracleComp (PublicOracles H ++ₒ OWSpec u C) (Fin u × M)) st t cache =
      (closeAt (P.enc (pub j) (t j ⟨_,room⟩)) cache >>= fun z =>
        frozen P pub (k z.1) (st.record j () room) t z.2) := by
  unfold frozen
  change (closeAt (if room : _ then _ else _) cache >>= _) = _
  rw [dif_pos room, close_bind, bind_assoc]
  rfl

omit [Fintype M] [Nonempty M] in
private theorem frozen_over (P : Games.PKE H PK SK C M) (pub : Fin u → PK) (j : Fin u)
    (k : C → OracleComp (PublicOracles H ++ₒ OWSpec u C) (Fin u × M)) (st : Counter u c)
    (t : Tape u c M) (cache : H.QueryCache) (full : ¬(st.entries j).length < c) :
    frozen P pub (liftM (query (spec := PublicOracles H ++ₒ OWSpec u C) (.inr ()) j) >>= k : OracleComp (PublicOracles H ++ₒ OWSpec u C) (Fin u × M)) st t cache =
      failure := by
  unfold frozen
  change (closeAt (if room : _ then _ else failure) cache >>= _) = _
  rw [dif_neg full]
  simp [closeAt]

private theorem const_draw {T : Type} [Fintype T] [Nonempty T] (p : ProbComp α) (a : α) :
    probOutput (Games.uniform T >>= fun _ => p) a = probOutput p a := by
  classical
  rw [probOutput_bind_of_const _ _ a (probOutput p a) (fun _ => rfl)]
  simp [Games.uniform]

/-- Freshly resampling the remaining tape at any point preserves the result,
even when the choice of the next user and the stopping time depend on earlier
ciphertexts and public oracle responses. -/
theorem replay (P : Games.PKE H PK SK C M) (pub : Fin u → PK) (atk : OWBody H u C M)
    (st : Counter u c) (past : Tape u c M) (cache : H.QueryCache) (out : Bool) :
    probOutput (Games.uniform (Tape u c M) >>= fun t => frozen P pub atk st (merge st past t) cache) out =
    probOutput (online P pub atk st past cache) out := by
  induction atk using OracleComp.inductionOn generalizing st past cache with
  | pure a =>
    change probOutput (Games.uniform (Tape u c M) >>= fun t =>
      closeAt (pure (a,st)) cache >>= fun _ => pure (found (merge st past t) a st)) out =
      probOutput (pure (found past a st)) out
    simp only [close_pure, pure_bind, hit_merge, const_draw]
  | failure =>
    change probOutput (Games.uniform (Tape u c M) >>= fun _ => closeAt failure cache >>= _) out = _
    simp [closeAt, const_draw, online, OracleComp.construct']
  | query_bind i x k ih =>
    cases i with
    | inl i =>
      change _ = probOutput (closeAt (OracleComp.lift (query (spec := PublicOracles H) i x)) cache >>=
        fun z => online P pub (k z.1) st past z.2) out
      have hfp (t : Tape u c M) := frozen_pub P pub i x k st (merge st past t) cache
      simp_rw [hfp]
      rw [STChance.output_comm]
      apply ProbCompLaws.output_bind_congr
      intro z
      exact ih z.1 _ _ _
    | inr i =>
      cases i
      by_cases room : (st.entries x).length < c
      · let q : Fin c := ⟨_,room⟩
        have slot (t : Tape u c M) : merge st past t x q = t x q := by simp [merge, q]
        have hon : online P pub (liftM (query (spec := PublicOracles H ++ₒ OWSpec u C) (.inr ()) x) >>= k : OracleComp (PublicOracles H ++ₒ OWSpec u C) (Fin u × M)) st past cache =
            (Games.uniform M >>= fun m => closeAt (P.enc (pub x) m) cache >>= fun z =>
              online P pub (k z.1) (st.record x () room) (put past x q m) z.2) := by
          change (if room' : (st.entries x).length < c then _ else _) = _
          rw [dif_pos room]
          rfl
        rw [hon]
        have hstep (t : Tape u c M) :
            frozen P pub (liftM (query (spec := PublicOracles H ++ₒ OWSpec u C) (.inr ()) x) >>= k : OracleComp (PublicOracles H ++ₒ OWSpec u C) (Fin u × M)) st (merge st past t) cache =
            (closeAt (P.enc (pub x) (merge st past t x q)) cache >>=
              fun z => frozen P pub (k z.1) (st.record x () room) (merge st past t) z.2) :=
          frozen_chal P pub x k st (merge st past t) cache room
        trans probOutput (Games.uniform (Tape u c M) >>= fun t =>
          closeAt (P.enc (pub x) (merge st past t x q)) cache >>=
            fun z => frozen P pub (k z.1) (st.record x () room) (merge st past t) z.2) out
        · apply ProbCompLaws.output_bind_congr; intro t; exact congrArg (fun p => probOutput p out) (hstep t)
        simp_rw [slot]
        let f := fun (m : M) (t : Tape u c M) => closeAt (P.enc (pub x) m) cache >>=
          fun z => frozen P pub (k z.1) (st.record x () room) (merge st past t) z.2
        rw [refresh x q f out]
        apply ProbCompLaws.output_bind_congr
        intro m
        dsimp only [f, q]
        simp_rw [merge_step]
        rw [STChance.output_comm]
        apply ProbCompLaws.output_bind_congr
        intro z
        exact ih z.1 _ _ _
      · have hon : online P pub (liftM (query (spec := PublicOracles H ++ₒ OWSpec u C) (.inr ()) x) >>= k : OracleComp (PublicOracles H ++ₒ OWSpec u C) (Fin u × M)) st past cache =
            failure := by
          change (if room' : (st.entries x).length < c then _ else _) = _
          rw [dif_neg room]
        rw [hon]
        trans probOutput (Games.uniform (Tape u c M) >>= fun _ => (failure : ProbComp Bool)) out
        · apply ProbCompLaws.output_bind_congr; intro t
          exact congrArg (fun p => probOutput p out) (frozen_over P pub x k st (merge st past t) cache room)
        exact const_draw _ _

/-- The challenge-only Figure-6 experiment with on-demand uniform plaintexts. -/
def game (P : Games.PKE H PK SK C M) (A : (Fin u → PK) → OWBody H u C M)
    (initial : M) (cap : ℕ) : ProbComp Bool := do
  let z ← closeAt (drawKeys P.keygen u) ∅
  let pub := fun j => (z.1 j).1
  online P pub (A pub) (Hist.empty : Counter u cap) (fun _ _ => initial) z.2

theorem real_online (P : Games.PKE H PK SK C M) (A : (Fin u → PK) → OWBody H u C M)
    (initial : M) (out : Bool) : probOutput (runROM (branch (cap := c) P A initial true)) out =
    probOutput (game P A initial c) out := by
  classical
  simp only [branch, game, rom_eq, close_bind, close_pure, close_coin, bind_assoc, pure_bind, if_true]
  apply ProbCompLaws.output_bind_congr
  intro z
  let pub := fun j => (z.1 j).1
  have empty (t : Tape u c M) : merge Hist.empty (fun _ _ => initial) t = t := by
    funext j q
    simp [merge, Hist.empty]
  have hr := replay (c := c) P pub (A pub) (Hist.empty : Counter u c) (fun _ _ => initial) z.2 out
  refine (congrArg (fun p => probOutput p out) ?_).trans hr
  apply congrArg (Games.uniform (Tape u c M) >>= ·)
  funext t
  simp only [frozen, empty]
  rfl

theorem online_ow_to_indCPA (P : Games.PKE H PK SK C M) (A : (Fin u → PK) → OWBody H u C M)
    (dummy : M) (complete : probFailure (runROM (Games.indCPA P u c (reduction (cap := c) dummy A))) = 0) :
    Games.searchAdvantage (game P A dummy c) ≤
      Games.indAdvantage (runROM (Games.indCPA P u c (reduction (cap := c) dummy A))) complete +
      (c:ℝ) / Fintype.card M := by
  have h := STChallenge.ow_to_indCPA P A dummy complete
  unfold Games.searchAdvantage at h ⊢
  rw [real_online] at h
  exact h

end
end Frodo.Security.STOnline
