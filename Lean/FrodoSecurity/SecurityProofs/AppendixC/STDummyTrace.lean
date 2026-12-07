import SecurityProofs.AppendixC.STDummy
import SecurityProofs.AppendixC.STDummyStopped
import SecurityProofs.AppendixC.STEventBudget
import SecurityProofs.Shared.MixedROM

/-! A dummy encryption reveals only the salt and a ciphertext under independent coins.
Complete the adversary's query transcript even on paths that abort, so the first
overlap is covered regardless of what the program does after that overlap. -/
namespace Frodo.Security.STDummyTrace
open Games OracleComp OracleSpec STChallenge STCoinReplace STEventIND STEventTrace DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {M S R C PK SK α : Type} [DecidableEq M] [DecidableEq S] [DecidableEq C]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType R] [Fintype R] [Nonempty R]
def transcript (F : M × S → R) (enc : Fin u → R → C) (s : Index u cap → S)
    (A : Body u M S R C α) : Counter u cap → Finset (M × S) → ProbComp (Finset (M × S)) :=
  A.construct' (fun _ _ pub => pure pub) (fun i x _ next ctr pub =>
    match i,x,next with
    | .inl (.inl n),_,k => do k (← $[0..n]) ctr pub
    | .inl (.inr ()),a,k => k (F a) ctr (insert a pub)
    | .inr (),j,k => if room : (ctr.entries j).length < cap then do
        let r ← $ᵗ R
        k (enc j r,s (j,⟨_,room⟩)) (ctr.record j () room) pub
      else pure pub) (fun _ pub => pure pub)

def history (s : Index u cap → S) (m : Index u cap → M) (ctr : Counter u cap) (hid : Finset (M × S)) :=
  ∀ a ∈ hid, ∃ i : Index u cap, i.2.val < (ctr.entries i.1).length ∧ address s m i = a

private theorem history_step {s : Index u cap → S} {m : Index u cap → M} {h : Counter u cap}
    {z : Finset (M × S)} (ok : history s m h z) (j : Fin u) (room : (h.entries j).length < cap) :
    history s m (h.record j () room) (insert (address s m (j,⟨_,room⟩)) z) := by
  intro a ha
  rcases Finset.mem_insert.mp ha with rfl | old
  · exact ⟨(j,⟨_,room⟩),by simp,rfl⟩
  · obtain ⟨⟨l,i⟩,lt,rfl⟩ := ok a old
    refine ⟨(l,i),?_,rfl⟩
    by_cases eq : l = j
    · subst l; simpa using Nat.lt_succ_of_lt lt
    · simpa [Hist.record,eq] using lt

private theorem old_repeat {s : Index u cap → S} {m : Index u cap → M} {h : Counter u cap}
    {z : Finset (M × S)} (ok : history s m h z) (j : Fin u) (room : (h.entries j).length < cap)
    (old : address s m (j,⟨_,room⟩) ∈ z) : STDummy.repeated s m := by
  obtain ⟨i,lt,eq⟩ := ok _ old
  intro inj
  have e := inj eq
  change i = (j,⟨_,room⟩) at e
  subst i
  exact (Nat.lt_irrefl _ lt)

abbrev bad (s : Index u cap → S) (m : Index u cap → M) (seen : Finset (M × S)) :=
  STDummy.guessed s m seen ∨ STDummy.repeated s m

private theorem bad_insert {s : Index u cap → S} {m : Index u cap → M}
    {seen : Finset (M × S)} (a : M × S) (b : bad s m seen) : bad s m (insert a seen) := by
  obtain ⟨i,h⟩ | h := b
  · exact Or.inl ⟨i,Finset.mem_insert_of_mem h⟩
  · exact Or.inr h

def clip (q : ℕ) (seen : Finset (M × S)) := if seen.card ≤ q then seen else ∅

private def finalScore (q : ℕ) (s : Index u cap → S) (m : Index u cap → M)
    (p : ProbComp (Finset (M × S))) : ℝ :=
  (probOutput (p >>= fun pub => pure (decide (bad s m (clip q pub)))) true).toReal

private theorem score_pure (q : ℕ) (s : Index u cap → S) (m : Index u cap → M)
    (seen : Finset (M × S)) (h : seen.card ≤ q) :
    finalScore q s m (pure seen) = if bad s m seen then 1 else 0 := by
  by_cases b : bad s m seen <;> simp [finalScore,clip,h,b]

private theorem score_draw {Y : Type} [Fintype Y] [Nonempty Y] [SelectableType Y]
    (q : ℕ) (s : Index u cap → S) (m : Index u cap → M) (k : Y → ProbComp (Finset (M × S))) :
    finalScore q s m (($ᵗ Y) >>= k) = mean (fun y => finalScore q s m (k y)) := by
  simp only [finalScore,bind_assoc,uniform_then]

private theorem score_coin (n : ℕ) (q : ℕ) (s : Index u cap → S) (m : Index u cap → M)
    (k : Fin (n+1) → ProbComp (Finset (M × S))) :
    finalScore q s m (($[0..n]) >>= k) = mean (fun y => finalScore q s m (k y)) :=
  score_draw q s m k

private theorem avg_one {Y : Type} [Fintype Y] [Nonempty Y] (f : Y → ℝ) (h : ∀ y,1 ≤ f y) :
    1 ≤ mean f := by simpa using mean_le (fun _ => 1) f h

theorem stopped_le_transcript (F : M × S → R) (enc : Fin u → R → C) (s : Index u cap → S)
    (m : Index u cap → M) (A : Body u M S R C α) (ctr : Counter u cap) (pub hid : Finset (M × S))
    (q n : Nat) (within : USimulation.Within ordinaryCost A n) (budget : pub.card + n ≤ q)
    (logged : history s m ctr hid) :
    let T := finalScore q s m (transcript F enc s A ctr pub)
    stopped F enc s m A ctr pub hid ≤ T ∧ (bad s m pub → 1 ≤ T) := by
  induction A using OracleComp.inductionOn generalizing ctr pub hid n with
  | pure x =>
    change 0 ≤ finalScore _ _ _ (pure pub) ∧ _
    change 0 ≤ finalScore _ _ _ (pure pub) ∧ (_ → 1 ≤ finalScore _ _ _ (pure pub))
    rw [score_pure _ _ _ _ (by omega)]
    split <;> simp_all
  | failure =>
    change 0 ≤ finalScore _ _ _ (pure pub) ∧ (_ → 1 ≤ finalScore _ _ _ (pure pub))
    rw [score_pure _ _ _ _ (by omega)]
    split <;> simp_all
  | query_bind i x k ih =>
    obtain ⟨hcost,hk⟩ := within
    rcases i with (ncoin | ⟨⟩) | ⟨⟩
    · change (mean fun y : Fin (ncoin+1) => stopped F enc s m (k y) ctr pub hid) ≤ finalScore _ _ _ (($[0..ncoin]) >>= _) ∧
        (_ → 1 ≤ finalScore _ _ _ (($[0..ncoin]) >>= _))
      rw [score_coin]
      have hn := fun y => ih y ctr pub hid n (hk y) budget logged
      exact ⟨mean_le _ _ (fun y => (hn y).1),fun b => avg_one _ (fun y => (hn y).2 b)⟩
    · change (if x ∈ hid then 1 else stopped F enc s m (k (F x)) ctr (insert x pub) hid) ≤
          finalScore _ _ _ (transcript F enc s (k (F x)) ctr (insert x pub)) ∧ _
      change 1 ≤ n at hcost
      have size := Finset.card_insert_le x pub
      have h := ih (F x) ctr (insert x pub) hid (n-1) (hk _) (by omega) logged
      refine ⟨?_,fun b => h.2 (bad_insert x b)⟩
      split_ifs with hit
      · obtain ⟨i,_,eq⟩ := logged x hit
        exact h.2 (Or.inl ⟨i,eq ▸ Finset.mem_insert_self ..⟩)
      · exact h.1
    · by_cases room : (ctr.entries x).length < cap
      · let a := address s m (x,⟨_,room⟩)
        change (if room' : (ctr.entries x).length < cap then _ else _) ≤
            finalScore _ _ _ (if room' : (ctr.entries x).length < cap then _ else _) ∧ _
        rw [dif_pos room,dif_pos room]
        change (if a ∈ pub ∨ a ∈ hid then 1 else mean _) ≤ finalScore _ _ _ (($ᵗ R) >>= _) ∧
          (bad s m pub → 1 ≤ finalScore _ _ _ (if room' : (ctr.entries x).length < cap then _ else _))
        rw [dif_pos room,score_draw]
        have next := fun r => ih (enc x r,a.2) (ctr.record x () room) pub (insert a hid) n (hk _)
          budget (history_step logged x room)
        have sure (b : bad s m pub) := avg_one _ (fun r => (next r).2 b)
        refine ⟨?_,sure⟩
        split_ifs with hit
        · obtain hit | hit := hit
          · exact sure (Or.inl ⟨(x,⟨_,room⟩),hit⟩)
          · exact sure (Or.inr (old_repeat logged x room hit))
        · exact mean_le _ _ (fun r => (next r).1)
      · change (if room' : (ctr.entries x).length < cap then _ else _) ≤
            finalScore _ _ _ (if room' : (ctr.entries x).length < cap then _ else _) ∧
            (_ → 1 ≤ finalScore _ _ _ (if room' : (ctr.entries x).length < cap then _ else _))
        rw [dif_neg room,dif_neg room,score_pure _ _ _ _ (by omega)]
        split <;> simp_all

/-- Average the stopped dummy execution for an arbitrary fixed random-oracle table.
The tree's cost bound applies to every visited prefix. In particular a program
that aborts or exceeds the challenge cap cannot discard an earlier query hit. -/
theorem stopped_bound (F : M × S → R) (enc : Fin u → R → C) (A : Body u M S R C α)
    (qG qP width : Nat) (within : USimulation.Within ordinaryCost A (qG+qP)) :
    mean (fun s : Index u cap → S => mean (fun m : Index u cap → M =>
      stopped F enc s m A Hist.empty ∅ ∅)) ≤
      ((qG+qP:Nat):ℝ)*width/Fintype.card M +
      ((u*cap).choose (width+1):ℝ)/(Fintype.card S:ℝ)^width +
      ((u*cap).choose 2:ℝ)/((Fintype.card M:ℝ)*Fintype.card S) := by
  letI := finiteSampler (Index u cap → S)
  letI := finiteSampler (Index u cap → M)
  let p := fun s => transcript F enc s A (Hist.empty : Counter u cap) ∅
  let Q := fun (_ : Index u cap → S) => clip (M:=M) (S:=S) (qG+qP)
  have qbound (s x) : (Q s x).card ≤ qG+qP := by dsimp [Q,clip]; split <;> simp_all
  have h := STDummy.slots_bound p Q qG qP width qbound
  unfold STDummy.game at h
  rw [uniform_then] at h
  simp_rw [uniform_then] at h
  refine le_trans (mean_le _ _ (fun s => mean_le _ _ (fun m => ?_))) h
  exact (stopped_le_transcript F enc s m A Hist.empty ∅ ∅ (qG+qP) (qG+qP)
    within (by simp) (by simp [history])).1

end
end Frodo.Security.STDummyTrace
