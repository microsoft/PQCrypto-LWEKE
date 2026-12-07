import SecurityProofs.AppendixC.URepeatedEvent
import SecurityProofs.AppendixC.STEventTrace

/-! Probability that the first final-hash overlap is between two honest
challenges, including challenges issued to different users. -/
namespace Frodo.Security.URepeated
open Games OracleSpec OracleComp UChallengeGame UChallenge DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 450000
variable {D K α β : Type} [DecidableEq D] [SelectableType K]

private abbrev win (p : ProbComp Bool) := (probOutput p true).toReal

theorem count (h : Hist u cap α) : (∑ i, (h.entries i).length) ≤ u*cap :=
  (Finset.sum_le_sum fun i _ => h.bounded i).trans_eq (by simp)

theorem record (h : Hist u cap α) (j : Fin u) (a : α) (room : (h.entries j).length < cap) :
    (∑ i, ((h.record j a room).entries i).length) = (∑ i, (h.entries i).length) + 1 := by
  calc
    _ = ∑ i, ((h.entries i).length + if i = j then 1 else 0) := by
      apply Finset.sum_congr rfl
      intro i _
      by_cases e : i = j
      · subst i; simp
      · simp [e]
    _ = _ := by simp [Finset.sum_add_distrib]

private def budget (N n : ℕ) (den : ℝ) : ℝ := ((N.choose 2 : ℝ) - n.choose 2)/den

private theorem budget_nonneg {n N : ℕ} {den : ℝ} (h : n ≤ N) (hd : 0 ≤ den) : 0 ≤ budget N n den :=
  div_nonneg (sub_nonneg.mpr (by exact_mod_cast Nat.choose_le_choose 2 h)) hd

private theorem budget_step (N n : ℕ) (den : ℝ) :
    budget N n den = n/den + budget N (n+1) den := by
  simp only [budget,Nat.choose_succ_succ,Nat.choose_one_right,Nat.cast_add]
  ring

variable {M Salt C R PK SK : Type}
  [DecidableEq C] [DecidableEq Salt] [DecidableEq M]
  [Fintype M] [Nonempty M] [Fintype Salt] [Nonempty Salt] [Fintype K] [Nonempty K]

def den (M S : Type) [Fintype M] [Fintype S] : ℝ := (Fintype.card M : ℝ)*Fintype.card S

theorem risk (ct : M → Salt → C) (hid : Finset (Address M C Salt)) :
    mean (fun m => mean (fun s => if (m,ct m s,s) ∈ hid then (1:ℝ) else 0)) ≤
      hid.card/den M Salt := by
  let v := hid.image fun a => (a.1,a.2.2)
  let ind := fun p : M × Salt => if p ∈ v then (1:ℝ) else 0
  calc
    _ ≤ mean (fun m => mean (fun s => ind (m,s))) := by
      apply mean_le; intro m; apply mean_le; intro s
      by_cases h : (m,ct m s,s) ∈ hid
      · have hv : (m,s) ∈ v := Finset.mem_image_of_mem _ h
        simp [h,hv,ind]
      · simp [h,ind]; split <;> norm_num
    _ = mean ind := (mean_prod ind).symm
    _ = v.card/den M Salt := by simp [mean,ind,den,Fintype.card_prod,← Finset.sum_filter]
    _ ≤ _ := div_le_div_of_nonneg_right (by exact_mod_cast Finset.card_image_le) (by unfold den; positivity)

theorem avg_draw (f : M → ProbComp Bool) :
    win (STU.draw M >>= f) = mean (fun m => win (f m)) := by
  letI := STChallenge.finiteSampler M
  exact uniform_then f true

private theorem ordinary (a : Address M C Salt) (c : UChallenge.Cache (Address M C Salt) K)
    (hid : Finset (Address M C Salt)) (f : K → Prog (Address M C Salt) K α)
    (b : ℝ) (hb : 0 ≤ b) (hf : ∀ y c', win (watchTree (f y).run c' hid) ≤ b) :
    win (watchTree ((label (.inl a) >>= f).run) c hid) ≤ b := by
  change win (firstTree true (.roll (.query (spec:=PublicOracles (((Address M C Salt) ⊕ (Address M C Salt)) →ₒ K))
    (.inr ()) (.inl a)) (fun y => (f y).run)) c hid) ≤ b
  rw [firstTree]
  by_cases hh : a ∈ hid
  · simpa [hh,win] using hb
  · rw [if_neg hh]; cases h : c () a with
    | some y => exact hf _ _
    | none => exact STChance.bounded_continuation _ _ _ hb (fun y => hf _ _)

theorem mean_plus {Y : Type} [Fintype Y] [Nonempty Y] (b : ℝ) (f : Y → ℝ) :
    mean (fun y => f y + b) = mean f + b :=
  DeferredSampling.mean_add_const b f

private theorem avg_watch (c : UChallenge.Cache D K) (hid : Finset D) (k : M → Prog D K α) :
    win (watchTree (((liftM (STU.draw M) : Prog D K M) >>= k).run) c hid) =
      mean (fun m => win (watchTree (k m).run c hid)) := by
  simpa only [win,watchTree,first_draw] using avg_draw (fun m => watchTree (k m).run c hid)

private theorem challenge_bound (core : M → Salt → C) (c : UChallenge.Cache (Address M C Salt) K)
    (hid : Finset (Address M C Salt)) (k : M → Salt → K → Prog (Address M C Salt) K α)
    (b : ℝ) (hb : 0 ≤ b)
    (hk : ∀ m s y, win (watchTree ((k m s y).run) c (insert (m,core m s,s) hid)) ≤ b) :
    win (watchTree ((do
        let m ← (liftM (STU.draw M) : Prog (Address M C Salt) K M)
        let s ← liftM (STU.draw Salt)
        let y ← label (.inr (m,core m s,s))
        k m s y).run) c hid) ≤ hid.card / den M Salt + b := by
  rw [avg_watch]
  simp_rw [avg_watch]
  apply le_trans _ (add_le_add_left (risk core hid) b)
  simp_rw [← mean_plus]
  apply mean_le; intro m; apply mean_le; intro s
  let a : Address M C Salt := (m,core m s,s)
  change win (firstTree true (.roll (.query (spec:=PublicOracles (((Address M C Salt) ⊕ (Address M C Salt)) →ₒ K))
    (.inr ()) (.inr a)) (fun y => (k m s y).run)) c hid) ≤ _
  rw [firstTree]
  change win (if a ∈ hid then pure true else if (c () a).isSome then pure false else
    ($ᵗ K) >>= fun y => watchTree ((k m s y).run) c (insert a hid)) ≤ (if a ∈ hid then 1 else 0) + b
  by_cases hit : a ∈ hid
  · simp [hit,win,hb]
  · simp only [if_neg hit,zero_add]
    split
    · simpa [win] using hb
    · exact STChance.bounded_continuation _ _ _ hb (hk m s)

private theorem play_bound (P : STU.Base PK SK C M R) (G : M → Salt → R)
    (keys : Fin u → PK × (SK × PK) × M) (atk : OracleComp (Source u M Salt C R K) α)
    (h : Hist u cap (CT C Salt)) (hid : Finset (Address M C Salt))
    (c : UChallenge.Cache (Address M C Salt) K) (hsize : hid.card ≤ ∑ i, (h.entries i).length)
    (post : α × Hist u cap (CT C Salt) → Bool) :
    win (watchTree ((labelledPlay P G keys atk h >>= fun z => pure (post z)).run) c hid) ≤
      budget (u*cap) (∑ i, (h.entries i).length) (den M Salt) := by
  have hd : 0 ≤ den M Salt := by unfold den; positivity
  induction atk using OracleComp.inductionOn generalizing h c hid with
  | pure x => simpa [labelledPlay,watchTree,firstTree,win] using budget_nonneg (count h) hd
  | failure => simpa [labelledPlay,watchTree,firstTree,win,StateT.run_failure'] using budget_nonneg (count h) hd
  | query_bind i x k ih =>
    simp only [labelledPlay,simulateQ_query_bind,StateT.run_bind,Function.comp_apply,bind_assoc]
    rcases i with (n|⟨⟩|⟨⟩) | (⟨⟩|⟨⟩)
    · change win ((liftM (query (spec:=unifSpec) n x) : ProbComp _) >>= fun y =>
        watchTree ((labelledPlay P G keys (k y) h >>= fun z => pure (post z)).run) c hid) ≤ _
      exact STChance.bounded_continuation _ _ _ (budget_nonneg (count h) hd) (fun y => ih y h hid c hsize)
    · rcases x with ⟨m,s⟩; exact ih (G m s) h hid c hsize
    · exact ordinary x c hid _ _ (budget_nonneg (count h) hd) (fun y c' => ih y h hid c' hsize)
    · change win (watchTree ((Games.challenge x _ h >>= _).run) c hid) ≤ _
      by_cases room : (h.entries x).length < cap
      · rw [Games.challenge,dif_pos room]
        simp only [bind_assoc,pure_bind]
        let core := fun m s => P.enc (keys x).1 m (G m s)
        let n := ∑ i, (h.entries i).length
        have he (ct : C × Salt) : (∑ i, ((h.record x ct room).entries i).length) = n+1 := record h x ct room
        let b := budget (u*cap) (n+1) (den M Salt)
        have hb : 0 ≤ b := budget_nonneg ((he _ ▸ count (h.record x (core (Classical.choice ‹Nonempty M›)
          (Classical.choice ‹Nonempty Salt›),Classical.choice ‹Nonempty Salt›) room))) hd
        calc
          _ ≤ hid.card / den M Salt + b := by
            apply challenge_bound core c hid _ b hb
            intro m s y
            have hsize' : (insert (m,core m s,s) hid).card ≤ n+1 :=
              (Finset.card_insert_le _ _).trans (Nat.add_le_add_right hsize 1)
            have hih := ih ((core m s,s),y) (h.record x (core m s,s) room) (insert (m,core m s,s) hid) c
              (by rw [he]; exact hsize')
            rwa [he] at hih
          _ ≤ n / den M Salt + b := add_le_add_left (div_le_div_of_nonneg_right (by exact_mod_cast hsize) hd) _
          _ = _ := (budget_step _ _ _).symm
      · rw [Games.challenge,dif_neg room]
        simpa [watchTree,firstTree,win] using budget_nonneg (count h) hd
    · obtain ⟨j,ct⟩ := x
      change win (watchTree ((((if ct ∈ h.entries j then pure (none,h) else
        (label (.inl ((STU.checked P G (keys j).2.1.2 (keys j).2.1.1 ct).getD (keys j).2.2,ct)) >>=
         fun y => pure (some y,h))) : Prog (Address M C Salt) K (Option K × Hist u cap (CT C Salt))) >>= _).run) c hid) ≤ _
      by_cases mem : ct ∈ h.entries j
      · rw [if_pos mem,pure_bind]; exact ih none h hid c hsize
      · rw [if_neg mem]; simp only [bind_assoc,pure_bind]
        exact ordinary _ c hid _ _ (budget_nonneg (count h) hd) (fun y c' => ih (some y) h hid c' hsize)

def keyCoins (P : STU.Base PK SK C M R) : ProbComp (PK × (SK × PK) × M) := do
  let (pk,sk) ← P.keygen
  let s ← STU.draw M
  return (pk,(sk,pk),s)

theorem lift_keyCoins (P : STU.Base PK SK C M R) :
    UChallengeGame.keygen (Salt:=Salt) (K:=K) P = liftM (keyCoins P) := by
  have liftBind {X Y : Type} (d : ProbComp X) (f : X → ProbComp Y) :
      (liftM (d >>= f) : Prog (Address M C Salt) K Y) = (liftM d >>= fun x => liftM (f x)) :=
    OracleComp.liftComp_bind _ _ _
  simp only [UChallengeGame.keygen,keyCoins,liftBind,monadLift_pure]
  rfl

/-- A fixed G table and the actual multi-user Figure 4 attacker. Even with
arbitrary interleaving and early termination the chance of a first overlap
from two challenges is bounded by a birthday bound on global slots. -/
theorem repeated_bound (P : STU.Base PK SK C M R) (G : M → Salt → R) (users cap : ℕ)
    (A : (Fin users → PK) → OracleComp (Source users M Salt C R K) Bool) :
    (probOutput (watch (labelled P G users cap A)) true).toReal ≤
      ((users*cap).choose 2 : ℝ) / ((Fintype.card M:ℝ)*Fintype.card Salt) := by
  unfold watch labelled
  rw [lift_keyCoins,STEventTrace.lift_keys,watchTree,first_draw]
  apply STChance.bounded_continuation _ _ _ (by positivity)
  intro ks
  simpa [win,Hist.empty,budget,den] using
    play_bound P G ks (A fun j => (ks j).1) (Hist.empty : Hist users cap (CT C Salt)) ∅ ∅
      (by simp) (fun z => z.1)

end
end Frodo.Security.URepeated
