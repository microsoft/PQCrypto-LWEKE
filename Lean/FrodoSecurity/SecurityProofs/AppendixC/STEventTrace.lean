import SecurityProofs.AppendixC.STEventProgram

/-! Relates the first overlap in the marked Figure 7 execution to the real
branch of the base IND experiment. The simulation keeps the public table's
domain and the two challengers' per-user counters synchronized. -/
namespace Frodo.Security.STEventTrace
open Games OracleComp OracleSpec UChallenge STChallenge STCoinReplace STEventIND
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1800000
variable {M S R C PK SK α β : Type}
private abbrev score (p : ProbComp Bool) := probOutput p true

private theorem draw_congr (d : ProbComp α) {l r : α → ProbComp Bool}
    (eq : ∀ x, score (l x) = score (r x)) : score (d >>= l) = score (d >>= r) := by
  simp only [score,probOutput_bind_eq_tsum] at eq ⊢
  simp only [eq]

private theorem detect_draw {D K : Type} [SelectableType K] [DecidableEq D]
    (d : ProbComp α) (f : α → Prog D K β) (c : Cache D K) (hid : Finset D) :
    score (detectTree (((liftM d : Prog D K α) >>= f).run) c hid) =
      score (d >>= fun a => detectTree (f a).run c hid) := by
  induction d using OracleComp.inductionOn with
  | pure x => simp
  | failure => simp [detectTree,score]
  | query_bind n t k ih =>
    change score ((liftM (query (spec:=unifSpec) n t) : ProbComp _) >>= fun y =>
      detectTree (((liftM (k y) : Prog D K α) >>= f).run) c hid) = _
    rw [bind_assoc]
    exact draw_congr _ ih

def keys (d : ProbComp (PK × SK)) : (u : ℕ) → ProbComp (Fin u → PK × SK)
  | 0 => pure Fin.elim0
  | u+1 => do
    let x ← d
    let xs ← keys d u
    return Fin.cases x xs

private theorem lift_bind {I : Type} {O : OracleSpec I} (p : ProbComp α) (f : α → ProbComp β) :
    (liftM (p >>= f) : PublicComp O β) = (liftM p >>= fun a => liftM (f a)) :=
  OracleComp.liftComp_bind (PublicOracles O) p f

theorem lift_keys {I : Type} {O : OracleSpec I} (d : ProbComp (PK × SK)) (u : ℕ) :
    drawKeys (H:=O) (liftM d) u = liftM (keys d u) := by
  induction u with
  | zero => simp [keys,drawKeys]
  | succ u ih => simp only [keys,drawKeys,ih,lift_bind,monadLift_pure]; rfl

private def Same (h : Hist u cap M) (ctr : Counter u cap) : Prop :=
  ∀ j, (h.entries j).length = (ctr.entries j).length

private theorem same_record {h : Hist u cap M} {ctr : Counter u cap} (eq : Same h ctr)
    (j : Fin u) (m : M) (rh rc) : Same (h.record j m rh) (ctr.record j () rc) := by
  intro i
  by_cases e : i = j
  · subst i; simp [eq j]
  · simp [Hist.record_other, e, eq i]

private def Domain {D K : Type} (c : Cache D K) (seen : Finset D) : Prop :=
  ∀ a, a ∈ seen ↔ (c () a).isSome

private theorem domain_insert {D K : Type} [DecidableEq D] {c : Cache D K} {seen : Finset D}
    (eq : Domain c seen) (a : D) (r : K) : Domain (c.cacheQuery () a r) (insert a seen) := by
  intro x
  by_cases e : x = a
  · subst x; simp
  · simp [e, eq x]

variable [DecidableEq M] [DecidableEq S] [DecidableEq C] [Fintype M] [Nonempty M]
  [Fintype S] [Nonempty S] [SelectableType R]

private theorem close_ret (v : Bool) (c : Cache (M × S) R) :
    close c (pure v) = pure v := by simp [close, StateT.run'_eq]

private theorem play_score (P : STU.Base PK SK C M R) (pub : Fin u → PK)
    (dummy : M) (A : Body u M S R C α) (h : Seen u cap M) (ctr : Counter u cap)
    (seen hid : Finset (M × S)) (c : Cache (M × S) R) (same : Same h ctr)
    (dom : Domain c seen) (post : α × Seen u cap M → Bool) :
    score (detectTree ((markedPlay P pub A h >>= fun z => pure (post z)).run) c hid) =
      score (close c (online P pub dummy true A ctr seen hid)) := by
  induction A using OracleComp.inductionOn generalizing h ctr seen hid c with
  | pure x => change score (pure false) = score (close c (pure false)); rw [close_ret]
  | failure => change score (pure false) = score (close c (pure false)); rw [close_ret]
  | query_bind i x k ih =>
    rcases i with (n | ⟨⟩) | ⟨⟩
    · change score ((liftM (query (spec:=unifSpec) n x) : ProbComp _) >>= fun y =>
        detectTree ((markedPlay P pub (k y) h >>= fun z => pure (post z)).run) c hid) =
        score (close c ((liftM (liftM (query (spec:=unifSpec) n x) : ProbComp _) :
          PublicComp (H M S R) _) >>= fun y => online P pub dummy true (k y) ctr seen hid))
      rw [close_draw]
      exact draw_congr _ fun y => ih y h ctr seen hid c same dom
    · change score (detectTree (.roll (.query (spec:=PublicOracles (((M × S) ⊕ (M × S)) →ₒ R)) (Sum.inr ()) (Sum.inl x)) _) c hid) =
        score (close c (if x ∈ hid then pure true else read x >>= fun y =>
          online P pub dummy true (k y) ctr (insert x seen) hid))
      rw [detectTree]
      by_cases hit : x ∈ hid
      · simp only [if_pos hit,close_ret]
      · simp only [if_neg hit]
        cases e : c () x with
        | none =>
          rw [close_miss c x e]
          exact draw_congr _ fun r => ih r h ctr _ hid _ same (domain_insert dom x r)
        | some y =>
          rw [close_hit c x y e]
          have mem : x ∈ seen := (dom x).mpr (by simp [e])
          rw [Finset.insert_eq_of_mem mem]
          exact ih y h ctr seen hid c same dom
    · change score (detectTree ((((if room : (h.entries x).length < cap then do
            let m ← liftM (Games.uniform M)
            let s ← liftM (Games.uniform S)
            let r ← tag (.inr (m,s))
            markedPlay P pub (k (P.enc (pub x) m r,s)) (h.record x m room)
          else failure) : Prog (M × S) R (α × Seen u cap M))
          >>= fun z => pure (post z)).run) c hid) =
          score (close c (if room : (ctr.entries x).length < cap then do
            let a ← pairDraw
            if a ∈ seen ∨ a ∈ hid then pure true else do
              let ct ← (basePKE (S:=S) P).enc (pub x) a.1
              online P pub dummy true (k (ct,a.2)) (ctr.record x () room) seen (insert a hid)
           else pure false))
      by_cases room : (h.entries x).length < cap
      · have rc : (ctr.entries x).length < cap := (same x) ▸ room
        rw [dif_pos room,dif_pos rc]
        simp only [pairDraw,bind_assoc,pure_bind]
        rw [detect_draw,close_draw]
        apply draw_congr; intro m
        rw [detect_draw,close_draw]
        apply draw_congr; intro s
        change score (if (m,s) ∈ hid ∨ (c () (m,s)).isSome then pure true else
          ($ᵗ R) >>= fun r => detectTree ((markedPlay P pub (k (P.enc (pub x) m r,s))
            (h.record x m room) >>= fun z => pure (post z)).run) c (insert (m,s) hid)) =
          score (close c (if (m,s) ∈ seen ∨ (m,s) ∈ hid then pure true else
            (basePKE (S:=S) P).enc (pub x) m >>= fun ct =>
            online P pub dummy true (k (ct,s)) (ctr.record x () rc) seen (insert (m,s) hid)))
        by_cases hit : (m,s) ∈ seen ∨ (m,s) ∈ hid
        · have hhit : (m,s) ∈ hid ∨ (c () (m,s)).isSome := by rwa [← dom,or_comm]
          rw [if_pos hit,if_pos hhit,close_ret]
        · have hh : ¬ ((m,s) ∈ hid ∨ (c () (m,s)).isSome) := by rwa [← dom,or_comm]
          rw [if_neg hit,if_neg hh]
          simp only [basePKE,PKE.enc,bind_assoc,pure_bind,close_draw]
          exact draw_congr _ fun r => ih _ _ _ _ _ _ (same_record same x m room rc) dom
      · have rc : ¬ (ctr.entries x).length < cap := (same x) ▸ room
        rw [dif_neg room,dif_neg rc,close_ret]
        rfl

/-- Both games stop as soon as a public or challenge address collides, even on
a branch where an adversary would subsequently abort. This also covers failing
key generation, whose paths contribute zero probability to the event. -/
theorem touch_eq_real (P : STU.Base PK SK C M R) (u cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Full u M S C R) (Fin u × M)) :
    probOutput (touch (marked P u cap A)) true =
      probOutput (runROM (STEventIND.branch P u cap dummy true A)) true := by
  change score (detectTree (marked P u cap A).run ∅ ∅) = score (close ∅ _)
  unfold marked STEventIND.branch
  change score (detectTree ((drawKeys (liftM P.keygen) u >>= _).run) ∅ ∅) =
    score (close ∅ (drawKeys (liftM P.keygen) u >>= _))
  rw [lift_keys,lift_keys,detect_draw,close_draw]
  apply draw_congr; intro ks
  exact play_score P _ dummy _ _ _ _ _ _ (fun _ => rfl) (fun _ => by simp; rfl) _

end
end Frodo.Security.STEventTrace
