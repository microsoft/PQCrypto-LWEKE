import SecurityProofs.AppendixC.UAfterChallengeST
import SecurityProofs.AppendixC.UEmbedSolver
import SecurityProofs.AppendixC.UCandidateLottery
import SecurityProofs.AppendixC.UKeyEmbed

/-! A Figure 6 participant exposes the target challenge ciphertext while the
challenger retains its sampled message. The projections below relate these
two histories to the transcript of all users. -/
namespace Frodo.Security.UCandidateSolverLaw
open Games OracleComp OracleSpec UChallenge UAfterChallengeST UChallengeGame UKeySeparation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 750000
variable {u cap : ℕ} {PK SK M S C R K X α : Type}

def visible (h : Hist u cap (Address M C S)) : Hist u cap (C × S) :=
  ⟨fun j => (h.entries j).map Prod.snd, fun j => by simpa using h.bounded j⟩

def hidden (target : Fin u) (h : Hist u cap (Address M C S)) : Hist 1 cap M :=
  ⟨fun _ => (h.entries target).map Prod.fst, fun _ => by simpa using h.bounded target⟩

private theorem histEq {h k : Hist u cap X} (he : h.entries = k.entries) : h = k := by
  cases h; cases k; cases he; rfl

theorem visible_record (h : Hist u cap (Address M C S)) (j : Fin u) (a : Address M C S)
    (room : (h.entries j).length < cap) :
    visible (h.record j a room) =
      (visible h).record j a.2 (by simpa [visible] using room) := by
  apply histEq; funext i
  by_cases hi : i = j
  · subst i; simp [visible,Hist.record]
  · simp [visible,Hist.record,hi]

theorem hidden_target (h : Hist u cap (Address M C S)) (j : Fin u) (a : Address M C S)
    (room : (h.entries j).length < cap) :
    hidden j (h.record j a room) =
      (hidden j h).record 0 a.1 (by simpa [hidden] using room) := by
  apply histEq; funext i
  have hi : i = (0 : Fin 1) := Subsingleton.elim _ _
  subst i; simp [hidden,Hist.record]

theorem hidden_other (h : Hist u cap (Address M C S)) (target j : Fin u)
    (a : Address M C S) (room : (h.entries j).length < cap) (hj : target ≠ j) :
    hidden target (h.record j a room) = hidden target h := by
  apply histEq; funext i; simp [hidden,Hist.record,hj]

variable [DecidableEq M] [DecidableEq C] [DecidableEq S] [Fintype C] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]

abbrev see (P : STU.Base PK SK C M R) (G : M × S → R) (x : PK × SK)
    (a : OracleComp (Short M S C R) (Fin 1 × M)) (h : Hist 1 cap M) : ProbComp Bool :=
  fixed G (STSecret.play P true (fun _ => x) a h)

theorem see_coin (P : STU.Base PK SK C M R) (G : M × S → R) (x : PK × SK)
    (n : ℕ) (t : Unit) (k : Fin (n+1) → OracleComp (Short M S C R) (Fin 1 × M)) (h : Hist 1 cap M) :
    see P G x (OracleComp.lift (query (spec:=Short M S C R) (.inl (.inl n)) t) >>= k) h =
    (OracleComp.lift (query (spec:=unifSpec) n t) >>= fun z => see P G x (k z) h) := by
  exact fb_coin G n t (fun z => STSecret.play P true (fun _ => x) (k z) h)

theorem see_draw (P : STU.Base PK SK C M R) (G : M × S → R) (x : PK × SK) (d : ProbComp X)
    (k : X → OracleComp (Short M S C R) (Fin 1 × M)) (h : Hist 1 cap M) :
    see P G x (privateDraw d >>= k) h = (d >>= fun z => see P G x (k z) h) := by
  induction d using OracleComp.inductionOn with
  | pure z =>
    rw [show privateDraw (M:=M) (S:=S) (C:=C) (R:=R) (pure z) = pure z from simulateQ_pure _ z,
      pure_bind, pure_bind]
  | failure => rfl
  | query_bind n t c ih =>
    change see P G x ((OracleComp.lift (query (spec:=Short M S C R) (.inl (.inl n)) t) >>= fun y => privateDraw (c y)) >>= k) h = _
    rw [bind_assoc, see_coin]
    exact congrArg (fun f => (OracleComp.lift (query (spec:=unifSpec) n t) >>= f)) (funext ih)

theorem see_G (P : STU.Base PK SK C M R) (G : M × S → R) (x : PK × SK)
    (a : M × S) (k : R → OracleComp (Short M S C R) (Fin 1 × M)) (h : Hist 1 cap M) :
    see P G x (OracleComp.lift (query (spec:=Short M S C R) (.inl (.inr ())) a) >>= k) h =
    see P G x (k (G a)) h :=
  fb_read G a (fun z => STSecret.play P true (fun _ => x) (k z) h)

theorem see_pco (P : STU.Base PK SK C M R) (G : M × S → R) (x : PK × SK)
    (m : M) (ct : C × S) (k : Bool → OracleComp (Short M S C R) (Fin 1 × M)) (h : Hist 1 cap M) :
    see P G x (OracleComp.lift (query (spec:=Short M S C R) (.inr (.inr ())) ((0:Fin 1),m,ct)) >>= k) h =
    see P G x (k (decide (STU.checked P (fun m s => G (m,s)) x.1 x.2 ct = some m))) h := by
  obtain ⟨c,s⟩ := ct
  change fixed G (UChallenge.read (m,s) >>= _) = _
  rw [fb_read]
  exact congrArg (fun b => see P G x (k b) h) (checking P G (fun _ => x) m (c,s))

theorem see_challenge (P : STU.Base PK SK C M R) (G : M × S → R) (x : PK × SK)
    (k : C × S → OracleComp (Short M S C R) (Fin 1 × M)) (h : Hist 1 cap M)
    (room : (h.entries 0).length < cap) :
    see P G x (OracleComp.lift (query (spec:=Short M S C R) (.inr (.inl ())) (0:Fin 1)) >>= k) h =
    (do let m ← Games.uniform M
        let s ← Games.uniform S
        see P G x (k (P.enc x.1 m (G (m,s)),s)) (h.record 0 m room)) := by
  change fixed G (if ok : (h.entries 0).length < cap then
    (liftM (Games.uniform M) : PublicComp (STCoinReplace.H M S R) M) >>= fun m =>
    (liftM (Games.uniform S) : PublicComp (STCoinReplace.H M S R) S) >>= fun s =>
    UChallenge.read (m,s) >>= fun r =>
    STSecret.play P true (fun _ => x) (k (P.enc x.1 m r,s)) (h.record 0 m ok) else failure) = _
  simp only [dif_pos room,fb_sample,fb_read]

theorem see_known (P : STU.Base PK SK C M R) (G : M × S → R) (x : PK × SK)
    (T : UEmbedSolver.Rows M C S K) (a : Address M C S)
    (k : K → OracleComp (Short M S C R) (Fin 1 × M)) (h : Hist 1 cap M) :
    see P G x (UEmbedSolver.known T a >>= k) h =
    see P G x (k (T (a.2,if STU.checked P (fun m s => G (m,s)) x.1 x.2 a.2 = some a.1 then none else some a.1))) h := by
  obtain ⟨m,c⟩ := a
  simp only [UEmbedSolver.known,bind_assoc,pure_bind]
  simpa only [decide_eq_true_eq] using see_pco P G x m c (fun b => k (T (c,if b then none else some m))) h

theorem see_local (P : STU.Base PK SK C M R) (G : M × S → R) (x : PK × SK)
    (ks : Keys u PK SK M) (i : Fin u) (ct : C × S)
    (k : M → OracleComp (Short M S C R) (Fin 1 × M)) (h : Hist 1 cap M) :
    see P G x (UEmbedSolver.localMessage P (ks i) ct >>= k) h =
    see P G x (k (receive P (fun m s => G (m,s)) ks i ct)) h := by
  cases hd : P.dec (ks i).2.1.1 ct.1 with
  | none => simp [UEmbedSolver.localMessage,receive,STU.checked,hd]
  | some y =>
    simp only [UEmbedSolver.localMessage,hd,bind_assoc,pure_bind,UEmbedSolver.getG,see_G,receive,STU.checked,Option.bind_some]
    apply (see_G P G x (y,ct.2) (fun r => k (if ct.1 = P.enc (ks i).2.1.2 y r then y else (ks i).2.2)) h).trans
    by_cases he : ct.1 = P.enc (ks i).2.1.2 y (G (y,ct.2)) <;> simp [he]

variable [SelectableType K]
open UCandidateRows

theorem recordWith_rows {L Y : Type} (P : STU.Base PK SK C M R) (G : M × S → R) (x : PK × SK)
    (target : Fin u) (ks ls : Keys u PK SK M) (pub : (ls target).1 = x.1)
    (other : ∀ i, i ≠ target → ks i = ls i) (T : UEmbedSolver.Rows M C S K)
    (publicRead : Address M C S → L → (K → L → OracleComp (Short M S C R) Y) → OracleComp (Short M S C R) Y)
    (observe : List (Address M C S) → L) (close : Hist u cap (C × S) → L → Y)
    (finish : Y → OracleComp (Short M S C R) (Fin 1 × M))
    (hread : ∀ (a : Address M C S) (xs : List (Address M C S)) (next : K → L → OracleComp (Short M S C R) Y)
      (hist : Hist 1 cap M), see P G x (publicRead a (observe xs) next >>= finish) hist =
        see P G x (next (T (a.2,if STU.checked P (fun m s => G (m,s)) x.1 x.2 a.2 = some a.1 then none else some a.1))
          (observe (a::xs)) >>= finish) hist)
    (A : OracleComp (Source u M S C R K) α) (h : Hist u cap (Address M C S)) (xs : List (Address M C S)) :
    see P G x (UEmbedSolver.recordWith P target ks (fun {_} p => p) (UEmbedSolver.known T) (fun ct => pure (T (ct,none)))
      publicRead close A (visible h) (observe xs) >>= finish) (hidden target h) =
    (rows (STU.checked P (fun m s => G (m,s)) x.1 x.2) T (UCandidateMachine.run P G target ls A h xs) >>=
      fun z => see P G x (finish (close (visible z.2) (observe z.1))) (hidden target z.2)) := by
  induction A using OracleComp.inductionOn generalizing h xs with
  | pure | failure =>
    change see _ _ _ (pure _ >>= _) _ = (rows _ _ (pure _) >>= _)
    rw [rows_pure,pure_bind,pure_bind]
  | query_bind i t k ih =>
    rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
    · change see _ _ _ ((OracleComp.lift (query (spec:=Short M S C R) (.inl (.inl n)) t) >>= _) >>= _) _ =
        (rows _ _ (draw _ >>= _) >>= _)
      simp only [bind_assoc,see_coin,rows_bind,rows_draw]
      exact congrArg (fun f => (OracleComp.lift (query (spec:=unifSpec) n t) >>= f)) (funext fun y => ih y h xs)
    · change see _ _ _ ((OracleComp.lift (query (spec:=Short M S C R) (.inl (.inr ())) t) >>= _) >>= _) _ = _
      rw [bind_assoc,see_G]
      exact ih (G t) h xs
    · change see _ _ _ (publicRead t (observe xs) _ >>= finish) _ = (rows _ _ (known t >>= _) >>= _)
      rw [hread,rows_bind,rows_known,pure_bind]
      exact ih _ h (t::xs)
    · change see _ _ _ ((if room : ((visible h).entries t).length < cap then _ else pure _) >>= finish) _ =
        (rows _ _ (if room : (h.entries t).length < cap then _ else pure _) >>= _)
      by_cases room : (h.entries t).length < cap
      · have hr : ((visible h).entries t).length < cap := by simpa [visible] using room
        simp only [dif_pos room,dif_pos hr,rows_bind,rows_draw,bind_assoc]
        by_cases sel : t = target
        · subst t
          simp only [UEmbedSolver.genCt,if_pos rfl,if_true]
          apply (see_challenge P G x _ (hidden target h) (by simpa [hidden] using room)).trans
          apply congrArg (STU.draw M).bind; funext m
          apply congrArg (STU.draw S).bind; funext s
          rw [see_draw]
          apply congrArg (fun f => ($ᵗ K) >>= f); funext z
          have hih := ih ((P.enc (ls target).1 m (G (m,s)),s),z)
            (h.record target (m,(P.enc (ls target).1 m (G (m,s)),s)) room) xs
          simp only [pub, visible_record, hidden_target] at hih ⊢
          exact hih
        · simp only [UEmbedSolver.genCt,if_neg sel,bind_assoc,pure_bind,UEmbedSolver.getG,see_draw,see_G]
          apply congrArg (STU.draw M).bind; funext m
          apply congrArg (STU.draw S).bind; funext s
          apply (see_G P G x (m,s) _ (hidden target h)).trans
          rw [see_draw]
          apply congrArg (fun f => ($ᵗ K) >>= f); funext z
          have pk : (ks t).1 = (ls t).1 := congrArg Prod.fst (other t sel)
          have hih := ih ((P.enc (ks t).1 m (G (m,s)),s),z)
            (h.record t (m,(P.enc (ks t).1 m (G (m,s)),s)) room) xs
          simp only [pk, visible_record, hidden_other _ target t _ room (Ne.symm sel)] at hih ⊢
          exact hih
      · have hr : ¬ ((visible h).entries t).length < cap := by simpa [visible] using room
        simp only [dif_neg room,dif_neg hr,pure_bind,rows_pure]
    · rcases t with ⟨i,ct⟩
      change see _ _ _ ((if ct ∈ (visible h).entries i then _ else _) >>= finish) _ =
        (rows _ _ (if ct ∈ (h.entries i).map Prod.snd then _ else _) >>= _)
      by_cases blocked : ct ∈ (h.entries i).map Prod.snd
      · have b : ct ∈ (visible h).entries i := blocked
        simp only [if_pos b,if_pos blocked]
        exact ih none h xs
      · have b : ct ∉ (visible h).entries i := blocked
        simp only [if_neg b,if_neg blocked]
        by_cases same : i = target
        · simp only [if_pos same,dif_pos same,rows_bind,rows_hidden,pure_bind]
          exact ih _ h xs
        · simp only [if_neg same,dif_neg same,rows_bind,rows_known,pure_bind,bind_assoc,see_local,see_known]
          have local_eq : receive P (fun m s => G (m,s)) ks i ct = receive P (fun m s => G (m,s)) ls i ct := by
            simp only [receive,other i same]
          simp only [local_eq]
          exact ih _ h xs

theorem record_rows (P : STU.Base PK SK C M R) (G : M × S → R) (x : PK × SK)
    (target : Fin u) (ks ls : Keys u PK SK M) (pub : (ls target).1 = x.1)
    (other : ∀ i, i ≠ target → ks i = ls i) (T : UEmbedSolver.Rows M C S K)
    (A : OracleComp (Source u M S C R K) α) (h : Hist u cap (Address M C S))
    (xs : List (Address M C S)) (finish : List M → OracleComp (Short M S C R) (Fin 1 × M)) :
    see P G x (UEmbedSolver.record P target ks T A (visible h) (xs.map Prod.fst) >>= finish) (hidden target h) =
    (rows (STU.checked P (fun m s => G (m,s)) x.1 x.2) T (UCandidateMachine.run P G target ls A h xs) >>=
      fun z => see P G x (finish (z.1.map Prod.fst)) (hidden target z.2)) := by
  apply recordWith_rows P G x target ks ls pub other T
    (fun a l next => UEmbedSolver.known T a >>= fun v => next v (a.1::l))
    (fun l => l.map Prod.fst) (fun _ l => l) finish _ A h xs
  intro a l next hist
  rw [bind_assoc,see_known]
  rfl

theorem fixed_one_game (P : STU.Base PK SK C M R) (G : M × S → R)
    (B : (Fin 1 → PK) → OracleComp (Short M S C R) (Fin 1 × M)) :
    fixed G (STSecret.game P true 1 cap B) =
      (P.keygen >>= fun x => see P G x (B (fun _ => x.1)) (Hist.empty : Hist 1 cap M)) := by
  simp only [STSecret.game,drawKeys,bind_assoc,pure_bind,fixed,simulateQ_bind,
    UChallengeGame.unif_forward,Function.comp_def]
  apply congrArg P.keygen.bind; funext x
  have point : ∀ i : Fin 1, Fin.cases x (fun j => Fin.elim0 j) i = x :=
    Fin.cases rfl (fun j => j.elim0)
  have single := funext point
  rw [single]


variable [Fintype K] [Nonempty K]

def endGame {q : ℕ} [NeZero q] (P : STU.Base PK SK C M R) (G : M × S → R)
    (x : PK × SK) (j : Fin u) (ks : Keys u PK SK M) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (cap : ℕ)
    (T : UEmbedSolver.Rows M C S K) : ProbComp Bool :=
  rows (STU.checked P (fun m s => G (m,s)) x.1 x.2) T
    (UCandidateMachine.run P G j (UKeyEmbed.replace ks j x dummy) (A (UKeyEmbed.publicKeys ks j x.1))
      (Hist.empty : Hist u cap (Address M C S)) []) >>= UCandidateLottery.test (q:=q) j dummy

/-- At a fixed target and G, all external target challenges have exactly
the joint distribution of the corresponding simulated ciphertext/log rows. -/
theorem fixed_target_program {q : ℕ} [NeZero q] (P : STU.Base PK SK C M R) (G : M × S → R)
    (j : Fin u) (cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) :
    fixed G (STSecret.game P true 1 cap (UEmbedSolver.solverAt (q:=q) P j cap dummy A)) =
      (do let x ← P.keygen
          let ks ← STEventTrace.keys (keyDraw P) u
          let T ← Games.uniform (UEmbedSolver.Rows M C S K)
          endGame (q:=q) P G x j ks dummy A cap T) := by
  rw [fixed_one_game]
  apply congrArg P.keygen.bind; funext x
  simp only [UEmbedSolver.solverAt,see_draw]
  apply congrArg (STEventTrace.keys (keyDraw P) u).bind; funext ks
  apply congrArg (Games.uniform (UEmbedSolver.Rows M C S K)).bind; funext T
  let finish : List M → OracleComp (Short M S C R) (Fin 1 × M) := fun xs => do
    let n ← privateDraw (Games.uniform (Fin q))
    pure (0,xs.getD n dummy)
  have run := record_rows P G x j ks (UKeyEmbed.replace ks j x dummy)
    (by simp) (fun i ne => (UKeyEmbed.replace_other ks j i x dummy ne).symm)
    T (A (UKeyEmbed.publicKeys ks j x.1)) (Hist.empty : Hist u cap (Address M C S)) [] finish
  apply run.trans
  unfold endGame
  congr 1
  funext z
  simp only [finish,see_draw,UCandidateLottery.test]
  rfl

/-- Normalized Figure 6 score for a fixed embedded user. The independent
table, external base key and local user rows have their genuine laws. -/
theorem fixed_target {q : ℕ} [NeZero q] [Fintype PK] [Fintype SK]
    (P : STU.Base PK SK C M R) (G : M × S → R) (j : Fin u) (cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) :
    (probOutput (fixed G (STSecret.game P true 1 cap (UEmbedSolver.solverAt (q:=q) P j cap dummy A))) true).toReal =
      UCCAAverage.expect P.keygen (fun x => UCCAAverage.expect (STEventTrace.keys (keyDraw P) u) (fun ks =>
        DeferredSampling.mean (fun T => (probOutput (endGame (q:=q) P G x j ks dummy A cap T) true).toReal))) := by
  rw [fixed_target_program,UCCAAverage.bind_mass]
  apply congrArg (UCCAAverage.expect P.keygen); funext x
  rw [UCCAAverage.bind_mass]
  apply congrArg (UCCAAverage.expect (STEventTrace.keys (keyDraw P) u)); funext ks
  exact UCCAAverage.uniform_mass _ _

end
end Frodo.Security.UCandidateSolverLaw
