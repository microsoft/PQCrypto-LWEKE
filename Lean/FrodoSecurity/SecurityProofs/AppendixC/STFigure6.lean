import SecurityProofs.AppendixC.STOnline

/-! Relate the on-demand challenge-only attacker to the existing Figure 6
experiment: embed every challenge and public query, and never issue PCO. -/
namespace Frodo.Security.STFigure6
open Games STChallenge STOnline OracleComp OracleSpec SimOracle
noncomputable section
variable {ι : Type} {H : OracleSpec ι} {PK SK C M : Type} {u c : Nat}

def embed (p : OracleComp (PublicOracles H ++ₒ OWSpec u C) α) :
    OracleComp (PublicOracles H ++ₒ pcaSpec u M C) α :=
  p.construct' pure (fun i x _ next => match i, x, next with
    | .inl i, x, k => OracleComp.lift (query (spec := PublicOracles H ++ₒ pcaSpec u M C) (.inl i) x) >>= k
    | .inr (), j, k => OracleComp.lift (query (spec := PublicOracles H ++ₒ pcaSpec u M C) (.inr (.inl ())) j) >>= k)
    failure

private def Sync (st : Counter u c) (t : Tape u c M) (seen : Hist u c M) : Prop :=
  (∀ j, (seen.entries j).length = (st.entries j).length) ∧
  (∀ j m, m ∈ seen.entries j ↔ ∃ q : Fin c, q.val < (st.entries j).length ∧ t j q = m)

private theorem sync_empty (t : Tape u c M) : Sync Hist.empty t Hist.empty := by
  simp [Sync, Hist.empty]

private theorem sync_record (s : Counter u c) (t : Tape u c M) (h : Hist u c M) (good : Sync s t h)
    (j : Fin u) (m : M) (room : (s.entries j).length < c) (can : (h.entries j).length < c) :
    Sync (s.record j () room) (put t j ⟨_,room⟩ m) (h.record j m can) := by
  constructor
  · intro i
    by_cases eq : i = j
    · subst i; simp [good.1]
    · simp [Hist.record_other _ _ _ _ _ eq, good.1]
  · intro i x
    by_cases eq : i = j
    · subst i
      simp only [Hist.record_self, List.mem_cons, List.length_cons]
      constructor
      · rintro (rfl | old)
        · exact ⟨⟨_,room⟩, Nat.lt_succ_self _, by simp [put]⟩
        · obtain ⟨q,hq,hx⟩ := (good.2 j x).mp old
          have ne : q ≠ ⟨_,room⟩ := fun e => hq.ne (Fin.ext_iff.mp e)
          exact ⟨q, by omega, by simpa [put, Function.update_of_ne ne] using hx⟩
      · rintro ⟨q,hq,hx⟩
        by_cases atSlot : q.val = (s.entries j).length
        · have e : q = ⟨_,room⟩ := Fin.ext atSlot
          subst q
          exact Or.inl (by simpa [put] using hx.symm)
        · have ne : q ≠ ⟨_,room⟩ := fun e => atSlot (Fin.ext_iff.mp e)
          exact Or.inr ((good.2 j x).mpr ⟨q, by omega, by simpa [put, Function.update_of_ne ne] using hx⟩)
    · simpa [Hist.record_other _ _ _ _ _ eq, put, Function.update_of_ne eq] using good.2 i x

variable [Fintype M] [Nonempty M] [DecidableEq M]
variable [DecidableEq ι] [H.DecidableEq] [∀ i, SelectableType (H.range i)]

private def figure (P : Games.PKE H PK SK C M) (keys : Fin u → PK × SK) (p : OWBody H u C M)
    (seen : Hist u c M) (cache : H.QueryCache) : ProbComp Bool := do
  let z ← closeAt (play (pcaHandler P keys) (embed p) seen) cache
  return decide (z.1.1.2 ∈ z.1.2.entries z.1.1.1)

omit [DecidableEq ι] [H.DecidableEq] [∀ i, SelectableType (H.range i)] in
private theorem play_pub (P : Games.PKE H PK SK C M) (keys : Fin u → PK × SK) (i : ℕ ⊕ ι)
    (x : (PublicOracles H).domain i) (k : (PublicOracles H).range i → OracleComp (PublicOracles H ++ₒ OWSpec u C) (Fin u × M))
    (seen : Hist u c M) :
    play (pcaHandler P keys) (embed (liftM (query (spec := PublicOracles H ++ₒ OWSpec u C) (.inl i) x) >>= k)) seen =
      (OracleComp.lift (query (spec := PublicOracles H) i x) >>= fun y => play (pcaHandler P keys) (embed (k y)) seen) := by
  change play _ (liftM (query (spec := PublicOracles H ++ₒ pcaSpec u M C) (.inl i) x) >>= _) seen = _
  simp only [play, simulateQ_query_bind, StateT.run_bind, Function.comp_apply]
  change ((StateT.lift (OracleComp.lift (query i x))).run seen >>= _) = _
  simp only [StateT.run_lift,bind_assoc,pure_bind]
  rfl

omit [DecidableEq ι] [H.DecidableEq] [∀ i, SelectableType (H.range i)] in
private theorem play_chal (P : Games.PKE H PK SK C M) (keys : Fin u → PK × SK) (j : Fin u)
    (k : C → OracleComp (PublicOracles H ++ₒ OWSpec u C) (Fin u × M)) (seen : Hist u c M) :
    play (pcaHandler P keys) (embed (liftM (query (spec := PublicOracles H ++ₒ OWSpec u C) (.inr ()) j) >>= k)) seen =
      (if room : (seen.entries j).length < c then do
        let m ← liftM (Games.uniform M)
        let ct ← P.enc (keys j).1 m
        play (pcaHandler P keys) (embed (k ct)) (seen.record j m room)
       else failure) := by
  change play _ (liftM (query (spec := PublicOracles H ++ₒ pcaSpec u M C) (.inr (.inl ())) j) >>= _) seen = _
  simp only [play, simulateQ_query_bind, StateT.run_bind, Function.comp_apply]
  change ((challenge j (do
    let m ← liftM (Games.uniform M)
    let ct ← P.enc (keys j).1 m
    return (ct,m))) seen >>= _) = _
  by_cases h : (seen.entries j).length < c
  · simp only [challenge, dif_pos h, bind_assoc, pure_bind]
    rfl
  · simp only [challenge, dif_neg h, failure_bind]

private theorem run_eq (P : Games.PKE H PK SK C M) (keys : Fin u → PK × SK) (p : OWBody H u C M)
    (st : Counter u c) (t : Tape u c M) (seen : Hist u c M) (good : Sync st t seen) (cache : H.QueryCache) :
    figure P keys p seen cache = online P (fun j => (keys j).1) p st t cache := by
  induction p using OracleComp.inductionOn generalizing st t seen cache with
  | pure a =>
    change (closeAt (play (pcaHandler P keys) (pure a) seen) cache >>= _) = pure (found t a st)
    simp only [play, simulateQ_pure, StateT.run_pure, close_pure, pure_bind]
    congr 1
    exact decide_eq_decide.mpr (good.2 _ _)
  | failure =>
    change (closeAt (play (pcaHandler P keys) failure seen) cache >>= _) = failure
    simp [play, closeAt, StateT.run_failure']
  | query_bind i x k ih =>
    cases i with
    | inl i =>
      unfold figure
      rw [play_pub, close_bind, bind_assoc]
      change _ = (closeAt (OracleComp.lift (query (spec := PublicOracles H) i x)) cache >>= _)
      congr 1
      funext z
      exact ih z.1 _ _ _ good _
    | inr i =>
      cases i
      unfold figure
      rw [play_chal]
      by_cases room : (st.entries x).length < c
      · have can : (seen.entries x).length < c := (good.1 x) ▸ room
        change _ = (if room : _ then _ else _)
        rw [dif_pos can, dif_pos room]
        simp only [close_bind, close_coin, bind_assoc, pure_bind]
        congr 1
        funext m
        congr 1
        funext z
        exact ih z.1 _ _ _ (sync_record st t seen good x m room can) _
      · have full : ¬(seen.entries x).length < c := (good.1 x) ▸ room
        change _ = (if room : _ then _ else _)
        rw [dif_neg room, dif_neg full]
        simp [closeAt]

/-- The Figure-6 search experiment with an arbitrary challenge-only observer
is precisely the live OW game, including its Figure-6 history membership test. -/
theorem figure6_game (P : Games.PKE H PK SK C M) (A : (Fin u → PK) → OWBody H u C M) (dummy : M) :
    runROM (Games.owPCA P u c (fun pub => embed (A pub))) = game P A dummy c := by
  simp only [Games.owPCA, Games.owPCATrace, STOnline.game, rom_eq, close_bind, close_pure, bind_assoc, pure_bind]
  congr 1
  funext z
  exact run_eq P z.1 (A (fun j => (z.1 j).1)) _ _ _ (sync_empty _) _

theorem challenge_only_owPCA_to_indCPA (P : Games.PKE H PK SK C M)
    (A : (Fin u → PK) → OWBody H u C M) (dummy : M)
    (complete : probFailure (runROM (Games.indCPA P u c (reduction (cap := c) dummy A))) = 0) :
    Games.searchAdvantage (runROM (Games.owPCA P u c (fun pub => embed (A pub)))) ≤
      Games.indAdvantage (runROM (Games.indCPA P u c (reduction (cap := c) dummy A))) complete +
      (c:ℝ) / Fintype.card M := by
  rw [figure6_game P A dummy]
  exact online_ow_to_indCPA P A dummy complete

end
end Frodo.Security.STFigure6
