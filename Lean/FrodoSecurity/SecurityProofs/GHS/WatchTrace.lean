import SecurityProofs.GHS.Watch
import SecurityProofs.GHS.PublicTouch

/-! A public H query that names a challenge triggers a check at its exact
G address, even when decryption rejects the message. Track addresses in
both orders. The simulated participant continues to use lazy private cells. -/
namespace Frodo.Security.GHS.Extract
open Games OracleComp OracleSpec UChallenge UChallengeGame USimulation UCandidateRows
open DeferredSampling UCCAAverage UCandidateLog
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1200000

variable {PK SK M S C R K α : Type} {u cap : ℕ}
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]

private def point (a : Address M (PK × C) S) : (PK × M) × S :=
  ((a.2.1.1,a.1),a.2.2)

private def challenged (p : Fin u → PK) (h : Hist u cap (Address M (PK × C) S))
    (hid : Finset ((PK × M) × S)) : Prop :=
  ∀ j a, a ∈ h.entries j → a.2.1.1 = p j ∧ point a ∈ hid

private theorem challenged_record (p : Fin u → PK) (h : Hist u cap (Address M (PK × C) S))
    (hid : Finset ((PK × M) × S)) (prior : challenged p h hid) (j : Fin u)
    (m : M) (c : C) (s : S) (room : (h.entries j).length < cap) :
    challenged p (h.record j (m,(p j,c),s) room) (insert ((p j,m),s) hid) := by
  intro i a ha
  by_cases eq : i = j
  · subst i
    rw [Hist.record_self, List.mem_cons] at ha
    rcases ha with rfl | old
    · exact ⟨rfl, Finset.mem_insert_self ..⟩
    · exact ⟨(prior j a old).1, Finset.mem_insert_of_mem (prior j a old).2⟩
  · rw [Hist.record_other _ _ _ _ _ eq] at ha
    exact ⟨(prior i a ha).1, Finset.mem_insert_of_mem (prior i a ha).2⟩

private theorem watched_draw {X : Type} (P : STU.Base PK SK C M R)
    (G : ((PK × M) × S) → R) (ks : Fin u → PK × SK) (h : Hist u cap M)
    (seen hid : Finset ((PK × M) × S)) (d : ProbComp X)
    (k : X → OracleComp (Theorem7.Source u PK M S C R) (Fin u × M)) :
    fixed G (Theorem7.watch P ks (Theorem7.draw d k) h seen hid) =
      (d >>= fun y => fixed G (Theorem7.watch P ks (k y) h seen hid)) := by
  induction d using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind n t a ih =>
    cases t
    change fixed G (coin n () >>= _) =
      ((OracleComp.lift (query (spec := unifSpec) n ()) >>= a) >>= _)
    rw [MixedROM.fixed_coin, bind_assoc]
    congr 1
    exact funext ih

private theorem mixed_event {X T Y : Type} [Fintype X] [Fintype T] (d : ProbComp X)
    (E : Y → Prop) (left : T → X → ProbComp Y) (right : X → ProbComp Bool)
    (h : ∀ x, mean (fun t => (probEvent (left t x) E).toReal) ≤
      (probOutput (right x) true).toReal) :
    mean (fun t => (probEvent (d >>= left t) E).toReal) ≤
      (probOutput (d >>= right) true).toReal := by
  have eq (t : T) : (probEvent (d >>= left t) E).toReal =
      expect d (fun x => (probEvent (left t x) E).toReal) := by
    simp only [expect, probEvent_bind_eq_tsum, tsum_fintype,
      ENNReal.toReal_sum (fun _ _ => ENNReal.mul_ne_top probOutput_ne_top probEvent_ne_top),
      ENNReal.toReal_mul]
  simp only [eq, bind_mass, mean_expect]
  exact UCandidateAverage.expect_le _ _ _ h

variable [Fintype PK] [Fintype C] [Fintype K] [Nonempty K] [SelectableType K]

private theorem watched_cell (P : STU.Base PK SK C M R) (G : ((PK × M) × S) → R)
    (ks : Fin u → PK × SK) (h : Hist u cap M) (seen hid : Finset ((PK × M) × S))
    (cache : CellCache PK M C S K) (x : Cell PK M C S)
    (l : (Cell PK M C S → K) → K → ℝ)
    (k : K → CellCache PK M C S K → OracleComp (Theorem7.Source u PK M S C R) (Fin u × M))
    (ih : ∀ y c, mean (fun T => l (complete c T) y) ≤
      (probOutput (fixed G (Theorem7.watch P ks (k y c) h seen hid)) true).toReal) :
    mean (fun T => l (complete cache T) (complete cache T x)) ≤
      (probOutput (fixed G (Theorem7.watch P ks (lazyCell cache x k) h seen hid)) true).toReal := by
  unfold lazyCell
  cases hit : cache () x with
  | some y =>
    have same (T) : complete cache T x = y := by simp [complete,hit]
    simp only [same]
    exact ih y cache
  | none =>
    have fresh (T) : complete cache T x = T x := by simp [complete,hit]
    simp only [fresh]
    rw [MixedROM.swap_mean x (fun T y => l (complete cache T) y), watched_draw, uniform_then]
    simp only [complete_update cache x hit]
    exact mean_le _ _ (fun y => ih y _)

variable [NeZero u]

private def visited (p : Fin u → PK) (xs : List (Address M (PK × C) S))
    (seen : Finset ((PK × M) × S)) : Prop :=
  ∀ a ∈ xs, (∃ j, p j = a.2.1.1) → point a ∈ seen

private def afterCheck (p : Fin u → PK) (m : M) (ct : (PK × C) × S)
    (seen : Finset ((PK × M) × S)) : Finset ((PK × M) × S) :=
  if p (owner p ct) = ct.1.1 then insert ((ct.1.1,m),ct.2) seen else seen

private theorem visited_cons (p : Fin u → PK) (xs : List (Address M (PK × C) S))
    (seen : Finset ((PK × M) × S)) (prior : visited p xs seen)
    (m : M) (ct : (PK × C) × S) :
    visited p ((m,ct)::xs) (afterCheck p m ct seen) := by
  intro a ha key
  rcases List.mem_cons.mp ha with rfl | old
  · have h : ∃ j, p j = ct.1.1 := key
    have eq : p (owner p ct) = ct.1.1 := by rw [owner, dite_eq_left h]; exact h.choose_spec
    rw [afterCheck, ite_eq_left eq]
    exact Finset.mem_insert_self ..
  · unfold afterCheck
    split
    · exact Finset.mem_insert_of_mem (prior a old key)
    · exact prior a old key

private theorem watched_check (P : STU.Base PK SK C M R) (G : ((PK × M) × S) → R)
    (ks : Fin u → PK × SK) (h : Hist u cap M) (seen hid : Finset ((PK × M) × S))
    (m : M) (ct : (PK × C) × S)
    (k : Bool → OracleComp (Theorem7.Source u PK M S C R) (Fin u × M)) :
    fixed G (Theorem7.watch P ks (check (pub ks) m ct k) h seen hid) =
    fixed G (Theorem7.watch P ks
      (k (accepted (decoder P (GHS.rows PK M S R G) ks) (m,ct)))
      h (afterCheck (pub ks) m ct seen) hid) := by
  rcases ct with ⟨⟨pk,c⟩,s⟩
  unfold check afterCheck
  dsimp only
  split
  · rename_i matchKey
    change fixed G (read _ >>= _) = _
    rw [MixedROM.fixed_read]
    simp only [pub] at matchKey
    simp [accepted,decoder,AdaptivePCO.checked_iff,tagged,STU.Base.enc,STU.Base.dec,matchKey,GHS.rows,Theorem7.watch]
    rfl
  · rename_i different
    simp only [pub] at different
    simp [accepted,decoder,AdaptivePCO.checked_iff,tagged,STU.Base.enc,STU.Base.dec,Ne.symm different]

private theorem watched_finish (P : STU.Base PK SK C M R) (G : ((PK × M) × S) → R)
    (ks : Fin u → PK × SK) (h : Hist u cap (Address M (PK × C) S))
    (xs : List (Address M (PK × C) S)) (seen hid : Finset ((PK × M) × S))
    (vis : visited (pub ks) xs seen) (ch : challenged (pub ks) h hid)
    (v : Fin u × M) (cache : CellCache PK M C S K) :
    mean (fun T => (probEvent (UCandidateRows.rows (decoder P (GHS.rows PK M S R G) ks)
      (complete cache T) (pure (xs,h))) anyFound).toReal) ≤
    (probOutput (fixed G (Theorem7.watch P ks (pure v) (messages h) seen hid)) true).toReal := by
  have implies : anyFound (xs,h) → ¬ Disjoint seen hid := by
    rintro ⟨i,a,ha,mem⟩ dis
    obtain ⟨key, hh⟩ := ch i a mem
    exact Finset.disjoint_left.mp dis (vis a ha ⟨i,key.symm⟩) hh
  change _ ≤ (probOutput (pure (decide (¬ Disjoint seen hid))) true).toReal
  simp only [rows_pure,mean_const]
  by_cases e : anyFound (xs,h)
  · simp [probEvent_pure,probOutput_pure,e,implies e]
  · simp [probEvent_pure,e]

/-- Compare the log with the on-demand simulator. Its list of accepted
candidates can be arbitrary, since this experiment observes addresses
instead of the final guess. -/
private theorem watch_machine [Nonempty PK] (P : STU.Base PK SK C M R) (G : ((PK × M) × S) → R)
    (ks : Fin u → PK × SK) (dummy : M)
    (a : OracleComp (Theorem8.Source u PK M S C R K) α)
    (h : Hist u cap (Address M (PK × C) S)) (xs ys : List (Address M (PK × C) S))
    (seen hid : Finset ((PK × M) × S)) (cache : CellCache PK M C S K)
    (vis : visited (pub ks) xs seen) (ch : challenged (pub ks) h hid) :
    mean (fun T => (probEvent (UCandidateRows.rows (decoder P (GHS.rows PK M S R G) ks)
      (complete cache T) (machine P (GHS.rows PK M S R G) ks a h xs)) anyFound).toReal) ≤
    (probOutput (fixed G (Theorem7.watch P ks (lazyBody cache (pub ks) dummy a (visible h) ys)
      (messages h) seen hid)) true).toReal := by
  let g := GHS.rows PK M S R G
  let d := decoder P g ks
  induction a using OracleComp.inductionOn generalizing h xs ys seen hid cache with
  | pure | failure => exact watched_finish P G ks h xs seen hid vis ch _ cache
  | query_bind i t k ih =>
    rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
    · cases t
      change mean (fun T => (probEvent (UCandidateRows.rows d (complete cache T)
        (draw _ >>= _)) anyFound).toReal) ≤ (probOutput (fixed G (coin n () >>= _)) true).toReal
      simp only [MixedROM.fixed_coin,rows_bind,rows_draw]
      exact mixed_event _ _ _ _ (fun y => ih y h xs ys seen hid cache vis ch)
    · rcases t with ⟨⟨pk,m⟩,s⟩
      change _ ≤ (probOutput (fixed G (read ((pk,m),s) >>= _)) true).toReal
      rw [MixedROM.fixed_read]
      exact ih (G ((pk,m),s)) h xs ys (insert ((pk,m),s) seen) hid cache
        (fun a mem key => Finset.mem_insert_of_mem (vis a mem key)) ch
    · rcases t with ⟨⟨pk,m⟩,c,s⟩
      let ct := ((pk,c),s)
      let slot := fun ok : Bool => (ct,if ok then none else some m)
      let log := fun ok : Bool => if ok then (m,ct)::ys else ys
      let next := fun ok (y : K) cache' =>
        lazyBody cache' (pub ks) dummy (k y) (visible h) (log ok)
      change mean (fun T => (probEvent (UCandidateRows.rows d (complete cache T)
          (known (m,ct) >>= _)) anyFound).toReal) ≤
        (probOutput (fixed G (Theorem7.watch P ks (check (pub ks) m ct fun ok =>
          lazyCell cache (slot ok) (next ok)) (messages h) seen hid)) true).toReal
      simp only [rows_bind,rows_known,pure_bind,watched_check]
      let ok := accepted d (m,ct)
      let l := fun T y => (probEvent (UCandidateRows.rows d T
        (machine P g ks (k y) h ((m,ct)::xs))) anyFound).toReal
      have step := watched_cell P G ks (messages h) (afterCheck (pub ks) m ct seen) hid
        cache (slot ok) l (next ok) (fun y cache' =>
          ih y h ((m,ct)::xs) (log ok) _ hid cache' (visited_cons _ _ _ vis m ct) ch)
      simpa only [ok,slot,accepted,decide_eq_true_eq] using! step
    · let ask := OracleComp.lift (query (spec := Theorem7.Source u PK M S C R) (.inr (.inl ())) t)
      let next := fun (r : ((visible h).entries t).length < cap) (ct : C × S) z =>
        lazyBody cache (pub ks) dummy (k (ct,z))
          ((visible h).record t ((pub ks t,ct.1),ct.2) r) ys
      change mean (fun T => (probEvent (UCandidateRows.rows d (complete cache T)
          (if room : (h.entries t).length < cap then _ else pure (xs,h))) anyFound).toReal) ≤
        (probOutput (fixed G (Theorem7.watch P ks
          (if r : ((visible h).entries t).length < cap then
            ask >>= fun ct => Theorem7.draw ($ᵗ K) (next r ct)
          else pure (pick (pub ks) dummy (visible h).entries ys))
          (messages h) seen hid)) true).toReal
      by_cases room : (h.entries t).length < cap
      · have vr : ((visible h).entries t).length < cap := by simpa [visible] using room
        have mr : ((messages h).entries t).length < cap := by simpa [messages] using room
        simp only [dite_eq_left vr,dite_eq_left room,rows_bind,rows_draw]
        change _ ≤ (probOutput (fixed G
          (if ok : ((messages h).entries t).length < cap then _ else failure)) true).toReal
        rw [dite_eq_left mr]
        change _ ≤ (probOutput (fixed G (liftM (Games.uniform M) >>= _)) true).toReal
        rw [UQueryExtraction.fixed_draw]
        apply mixed_event
        intro m
        change _ ≤ (probOutput (fixed G (liftM (Games.uniform S) >>= _)) true).toReal
        rw [UQueryExtraction.fixed_draw]
        apply mixed_event
        intro s
        let pt := ((pub ks t,m),s)
        let c := P.enc (pub ks t) m (G pt)
        change _ ≤ (probOutput (fixed G (read pt >>= fun r =>
          Theorem7.watch P ks (Theorem7.draw ($ᵗ K) (next vr (P.enc (pub ks t) m r,s)))
            ((messages h).record t m mr) seen (insert pt hid))) true).toReal
        rw [MixedROM.fixed_read,watched_draw]
        apply mixed_event
        intro z
        have step := ih ((c,s),z) (h.record t (m,(pub ks t,c),s) room) xs ys
          seen (insert pt hid) cache vis (challenged_record _ _ _ ch t m c s room)
        rw [record_messages,record_visible] at step
        exact step
      · have vr : ¬ ((visible h).entries t).length < cap := by simpa [visible] using room
        simp only [dite_eq_right vr,dite_eq_right room]
        exact watched_finish P G ks h xs seen hid vis ch _ cache
    · rcases t with ⟨j,c,s⟩
      let ct := ((pub ks j,c),s)
      let next := fun y cache' => lazyBody cache' (pub ks) dummy (k (some y)) (visible h) ys
      change mean (fun T => (probEvent (UCandidateRows.rows d (complete cache T)
          (if ct ∈ (visible h).entries j then _ else hidden ct >>= _)) anyFound).toReal) ≤
        (probOutput (fixed G (Theorem7.watch P ks
          (if ct ∈ (visible h).entries j then lazyBody cache (pub ks) dummy (k none) (visible h) ys
           else lazyCell cache (ct,none) next) (messages h) seen hid)) true).toReal
      by_cases blocked : ct ∈ (visible h).entries j
      · simp only [ite_eq_left blocked]
        exact ih none h xs ys seen hid cache vis ch
      · simp only [ite_eq_right blocked,rows_bind,rows_hidden,pure_bind]
        let l := fun T y => (probEvent (UCandidateRows.rows d T
          (machine P g ks (k (some y)) h xs)) anyFound).toReal
        exact watched_cell P G ks (messages h) seen hid cache (ct,none) l next
          (fun y cache' => ih (some y) h xs ys seen hid cache' vis ch)

/-- Average the pointwise comparison over the real, shared G oracle.
The witness is the original lazy solver and has its original query budget. -/
theorem touchScore_le_watch [Nonempty PK] [DecidableEq R] [Fintype R] [Nonempty R]
    [SelectableType R] (P : STU.Base PK SK C M R) (cap : ℕ)
    (dummy : M) (A : Theorem8.Attack u PK M S C R K) (ks : Fin u → PK × SK) :
    touchScore P cap A ks ≤
      (probOutput (close ∅ (Theorem7.watch P ks (solver cap dummy A (pub ks))
        (Hist.empty (limit:=cap)) ∅ ∅)) true).toReal := by
  let scoreAt := fun g : M × S → PK → R =>
    mean (fun T : Table M ((PK × C) × S) K =>
      (probEvent (UCandidateRows.rows (decoder P g ks) T
        (machine P g ks (A (pub ks)) (Hist.empty (limit:=cap)) [])) anyFound).toReal)
  have rearrange : touchScore P cap A ks = mean (fun G => scoreAt (GHS.rows PK M S R G)) := by
    change mean scoreAt = _
    unfold mean
    rw [(GHS.rows PK M S R).sum_comp scoreAt, Fintype.card_congr (GHS.rows PK M S R)]
  rw [rearrange, MixedROM.close_as_mean]
  apply mean_le
  intro G
  exact watch_machine P G ks dummy (A (pub ks)) (Hist.empty (limit:=cap))
    [] [] ∅ ∅ ∅ (by simp [visited]) (by simp [challenged, Hist.empty])

end
end Frodo.Security.GHS.Extract
