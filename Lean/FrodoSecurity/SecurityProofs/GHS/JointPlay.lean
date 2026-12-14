import SecurityProofs.GHS.CheckBridge
import SecurityProofs.GHS.JointRead
import SecurityProofs.GHS.PointMonitor
import SecurityProofs.GHS.Watch

/-! Simultaneously simulate the secret plaintext check and replace every
challenge's encryption coins. A hidden point is never charged for correctness:
a later visit to that point already triggers the overlap monitor. -/
namespace Frodo.Security.GHS.Theorem7
open Games OracleComp OracleSpec UChallenge STChallenge USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 700000

variable {PK SK M C S R : Type} {u cap : ℕ}
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
  [Fintype R] [Nonempty R] [SelectableType R]

private def probe (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) (dummy : M)
    (A : OracleComp (Source u PK M S C R) (Fin u × M)) (ctr : Counter u cap)
    (seen hid : Finset ((PK × M) × S)) : PublicComp (Points PK M S R) Bool :=
  let pk := fun j => (ks j).1
  online P pk dummy true (compileAt P pk A) ctr seen hid

private def aligned (h : Hist u cap M) (ctr : Counter u cap) : Prop :=
  ∀ j, (h.entries j).length = (ctr.entries j).length

private theorem aligned_record {h : Hist u cap M} {ctr : Counter u cap} (a : aligned h ctr)
    (j : Fin u) (m : M) (rh rc) : aligned (h.record j m rh) (ctr.record j () rc) := by
  intro i
  by_cases e : i = j
  · subst i
    simp [a j]
  · simp [Hist.record_other, e, a i]

private theorem close_pure (c : Cache ((PK × M) × S) R) (b : Bool) :
    close c (pure b) = pure b := by simp [close, StateT.run'_eq]

private theorem close_fail (c : Cache ((PK × M) × S) R) :
    probOutput (close c failure) true = 0 := by simp [close, StateT.run'_eq]

/- The coupling also works when the real game scores a transcript predicate
instead of the attacker's output. Off an overlap this predicate must imply
successful message recovery. -/
private theorem play_aux (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) (dummy : M)
    (finish : (Fin u × M) → Hist u cap M → Finset ((PK × M) × S) → Finset ((PK × M) × S) → Bool)
    (sound : ∀ v h seen hid, Disjoint seen hid → finish v h seen hid = true → v.2 ∈ h.entries v.1)
    (A : OracleComp (Source u PK M S C R) (Fin u × M)) (q : ℕ) (flag : Bool)
    (hq : Within jointCost A q) (inj : flag = true → Function.Injective (fun j => (ks j).1))
    (no : flag = false → Within pcoCost A 0) (h : Hist u cap M) (ctr : Counter u cap)
    (sync : aligned h ctr) (rc ic : Cache ((PK × M) × S) R) (seen hid : Finset ((PK × M) × S))
    (inv : Joint.Inv P ks flag rc ic seen hid) :
    probOutput (close rc (watchWith finish P ks A h seen hid)) true ≤
      probOutput (close ic (play P false ks A h)) true +
      probOutput (close ic (probe P ks dummy A ctr seen hid)) true + Joint.fee P ks flag q := by
  induction A using OracleComp.inductionOn generalizing q h ctr rc ic seen hid with
  | pure v =>
    have separate : Disjoint seen hid := by
      refine Finset.disjoint_left.mpr fun a exposed hidden => ?_
      have visible := (inv.domain a).mp exposed
      simp [inv.hidden a hidden] at visible
    change probOutput (close rc (pure (finish v h seen hid))) true ≤
      probOutput (close ic (pure (decide (v.2 ∈ h.entries v.1)))) true + _ + _
    rw [close_pure, close_pure]
    by_cases hit : finish v h seen hid = true
    · rw [hit, decide_eq_true (sound v h seen hid separate hit)]
      exact le_self_add.trans le_self_add
    · simp [probOutput_pure, hit, Ne.symm hit]
  | failure =>
    change probOutput (close rc failure) true ≤ _
    rw [close_fail]
    exact zero_le
  | query_bind i x k ih =>
    obtain ⟨cost, rest⟩ := hq
    have next (y) (off : flag = false) : Within pcoCost (k y) 0 := by
      obtain ⟨_, bound⟩ := no off
      simpa only [Nat.zero_sub] using! bound y
    rcases i with (n | ⟨⟩) | (⟨⟩ | ⟨⟩)
    · let d : ProbComp _ := liftM (query (spec:=unifSpec) n x)
      change probOutput (close rc ((liftM d : PublicComp (Points PK M S R) _) >>= _)) true ≤
        probOutput (close ic ((liftM d : PublicComp (Points PK M S R) _) >>= _)) true +
        probOutput (close ic ((liftM d : PublicComp (Points PK M S R) _) >>= fun y =>
          probe P ks dummy (k y) ctr seen hid)) true + _
      rw [close_draw, close_draw, close_draw]
      apply Joint.draw
      intro y
      exact ih y q (rest y) (next y) h ctr sync rc ic seen hid inv
    · change 1 ≤ q at cost
      refine Joint.publicRead P ks flag inj inv x
        (fun r => watchWith finish P ks (k r) h (insert x seen) hid)
        (fun r => play P false ks (k r) h)
        (fun r => probe P ks dummy (k r) ctr (insert x seen) hid) q cost ?_
      intro rc' ic' r inv' _
      exact ih r (q-1) (rest r) (next r) h ctr sync rc' ic' _ hid inv'
    · change probOutput (close rc (if room : (h.entries x).length < cap then _ else failure)) true ≤
        probOutput (close ic (if room : (h.entries x).length < cap then _ else failure)) true +
        probOutput (close ic (if room : (ctr.entries x).length < cap then do
          let a ← drawAddress (fun j => (ks j).1) x
          if a ∈ seen ∨ a ∈ hid then pure true else do
            let ct ← (basePKE (S:=S) P).enc (ks x).1 a.1.2
            probe P ks dummy (k (ct,a.2)) (ctr.record x () room) seen (insert a hid)
          else pure false)) true + _
      by_cases room : (h.entries x).length < cap
      · have can : (ctr.entries x).length < cap := (sync x) ▸ room
        simp only [dite_eq_left room, dite_eq_left can, drawAddress, basePKE, Games.PKE.enc, bind_assoc, pure_bind]
        rw [close_draw rc (Games.uniform M), close_draw ic (Games.uniform M),
          close_draw ic (Games.uniform M)]
        apply Joint.draw
        intro m
        rw [close_draw rc (Games.uniform S), close_draw ic (Games.uniform S),
          close_draw ic (Games.uniform S)]
        apply Joint.draw
        intro s
        let a := (((ks x).1,m),s)
        let ct := fun r => (P.enc (ks x).1 m r,s)
        refine Joint.hide P ks flag inv a
          (fun r => watchWith finish P ks (k (ct r)) (h.record x m room) seen (insert a hid))
          (fun r => play P false ks (k (ct r)) (h.record x m room))
          (fun r => probe P ks dummy (k (ct r)) (ctr.record x () can) seen (insert a hid))
          q ?_
        intro rc' r inv'
        exact ih _ q (rest _) (next _) _ _ (aligned_record sync x m room can) rc' ic seen _ inv'
      · rw [dite_eq_right room, close_fail]
        exact zero_le
    · obtain ⟨j,m,c,s⟩ := x
      change 1 ≤ q at cost
      have on : flag = true := by
        apply Bool.eq_true_of_not_eq_false
        intro off
        obtain ⟨bad, _⟩ := no off
        exact (by decide : ¬ 1 ≤ 0) bad
      let a := (((ks j).1,m),s)
      refine Joint.publicRead P ks flag inj inv a
        (fun r => watchWith finish P ks (k (decide (c = P.enc (ks j).1 m r) &&
          decide (P.dec (ks j).2 c = some m))) h (insert a seen) hid)
        (fun r => play P false ks (k (decide (c = P.enc (ks j).1 m r))) h)
        (fun r => probe P ks dummy (k (decide (c = P.enc (ks j).1 m r))) ctr (insert a seen) hid)
        q cost ?_
      intro rc' ic' r inv' good
      have same : (decide (c = P.enc (ks j).1 m r) && decide (P.dec (ks j).2 c = some m)) =
          decide (c = P.enc (ks j).1 m r) := by
        by_cases e : c = P.enc (ks j).1 m r
        · simp [e]
          exact good on j rfl
        · simp [e]
      rw [same]
      exact ih _ (q-1) (rest _) (next _) h ctr sync rc' ic' _ hid inv'

private theorem watchWith_play (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK)
    (A : OracleComp (Source u PK M S C R) (Fin u × M)) (h : Hist u cap M)
    (seen hid : Finset ((PK × M) × S)) :
    watchWith (fun v h _ _ => decide (v.2 ∈ h.entries v.1)) P ks A h seen hid =
      play P true ks A h := by
  induction A using OracleComp.inductionOn generalizing h seen hid with
  | pure v => rfl
  | failure => rfl
  | query_bind i x k ih =>
    rcases i with (n | ⟨⟩) | (⟨⟩ | ⟨⟩)
    · change (OracleComp.lift (query (spec:=PublicOracles (Points PK M S R)) (.inl n) x)
        >>= _) = (_ >>= _)
      congr 1; funext y; exact ih _ _ _ _
    · change (read x >>= _) = (_ >>= _)
      congr 1; funext y; exact ih _ _ _ _
    · change (if room : (h.entries x).length < cap then _ else failure) =
        (if room : (h.entries x).length < cap then _ else failure)
      split
      · congr 1
        funext m
        congr 1
        funext s
        change (read (((ks x).1,m),s) >>= _) = (read (((ks x).1,m),s) >>= _)
        congr 1
        funext r
        exact ih _ _ _ _
      · rfl
    · obtain ⟨j,m,c,s⟩ := x
      change (read (((ks j).1,m),s) >>= _) = (_ >>= _)
      congr 1; funext r; exact ih _ _ _ _

/-- Before the first overlap, only public G queries and checks can expose
a point whose decryption error affects the simulation. Without checks the
comparison holds for arbitrary key lists and pays zero correctness loss. -/
theorem joint_play (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) (dummy : M)
    (A : OracleComp (Source u PK M S C R) (Fin u × M)) (cap q : ℕ) (flag : Bool)
    (hq : Within jointCost A q) (inj : flag = true → Function.Injective (fun j => (ks j).1))
    (no : flag = false → Within pcoCost A 0) :
    probOutput (close ∅ (play P true ks A (Hist.empty (limit:=cap)))) true ≤
      probOutput (close ∅ (play P false ks A (Hist.empty (limit:=cap)))) true +
      probOutput (close ∅ (online P (fun j => (ks j).1) dummy true
        (compileAt P (fun j => (ks j).1) A) (Hist.empty (limit:=cap)) ∅ ∅)) true +
      (if flag then (q:ℝ≥0∞) * keyLoss P ks else 0) := by
  rw [← watchWith_play P ks A _ ∅ ∅]
  exact play_aux P ks dummy _ (fun _ _ _ _ _ h => of_decide_eq_true h) A q flag hq inj no
    (Hist.empty (limit:=cap)) Hist.empty (fun _ => rfl) ∅ ∅ ∅ ∅ (Joint.empty P ks flag)

/-- A public query at a hidden challenge address can be charged to the
same overlap monitor even if the secret plaintext check rejects it. -/
theorem watch_bound (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK) (dummy : M)
    (a : OracleComp (Source u PK M S C R) (Fin u × M)) (cap q : ℕ)
    (hq : Within jointCost a q) (inj : Function.Injective (fun j => (ks j).1)) :
    probOutput (close ∅ (watch P ks a (Hist.empty (limit:=cap)) ∅ ∅)) true ≤
      probOutput (close ∅ (play P false ks a (Hist.empty (limit:=cap)))) true +
      probOutput (close ∅ (online P (fun j => (ks j).1) dummy true
        (compileAt P (fun j => (ks j).1) a) (Hist.empty (limit:=cap)) ∅ ∅)) true +
      (q:ℝ≥0∞) * keyLoss P ks := by
  refine play_aux P ks dummy (fun _ _ seen hid => decide (¬ Disjoint seen hid)) ?_
    a q true hq (fun _ => inj) (by simp) (Hist.empty (limit:=cap)) Hist.empty
    (fun _ => rfl) ∅ ∅ ∅ ∅ (Joint.empty P ks true)
  intro _ _ _ _ disjoint hit
  exact (of_decide_eq_true hit disjoint).elim

end
end Frodo.Security.GHS.Theorem7
