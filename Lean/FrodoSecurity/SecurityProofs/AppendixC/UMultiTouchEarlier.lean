import SecurityProofs.AppendixC.UMultiTouchBound
import SecurityProofs.AppendixC.UQueryExtraction

/-! Decapsulation addresses used before the matching challenge. Its message
and salt are still uniform conditional on the entire preceding transcript.
This gives an explicit bound even when the decapsulation precedes key reuse. -/
namespace Frodo.Security.UMultiTouch
open OracleSpec OracleComp Games UChallengeGame DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

abbrev decapCost := UQueryExtraction.dCost

private def early : Cert D → Bool
  | some (.earlierSame, _) | some (.earlierOther, _) => true
  | _ => false

private abbrev win (p : ProbComp (Cert D)) := (probOutput (early <$> p) true).toReal

private theorem bounded (d : ProbComp X) (f : X → ProbComp (Cert D)) {b : ℝ}
    (hb : 0 ≤ b) (hk : ∀ x, win (f x) ≤ b) : win (d >>= f) ≤ b := by
  simpa only [win,map_bind,Function.comp_def] using STChance.bounded_continuation d (fun x => early <$> f x) b hb hk

variable {J D K α β : Type} [DecidableEq J] [DecidableEq D] [SelectableType K]

private theorem draw (d : ProbComp α) (f : α → Prog J D K β) (c : Seen J D K) (own : D → Option J) :
    probOutput (early <$> diagnoseTree (((liftM d : Prog J D K α) >>= f).run) c own) true =
      probOutput (d >>= fun a => early <$> diagnoseTree (f a).run c own) true := by
  induction d using OracleComp.inductionOn with
  | pure x => simp
  | failure => simp [early,diagnoseTree]
  | query_bind n z k ih =>
    change probOutput (early <$> ((liftM (query (spec:=unifSpec) n z) : ProbComp _) >>= fun y =>
      diagnoseTree (((liftM (k y) : Prog J D K α) >>= f).run) c own)) true = _
    rw [bind_assoc,map_bind]
    simp only [Function.comp_def,probOutput_bind_eq_tsum,ih]

private def recordD (src : SourceOfRead J) (a : D) (ds : Finset D) : Finset D :=
  match src with | .pub _ => ds | .dec _ => insert a ds

private def covers (c : Seen J D K) (ds : Finset D) : Prop :=
  ∀ a v j, c a = some (v,.dec j) → a ∈ ds

private theorem extend {c : Seen J D K} {ds : Finset D} (h : covers c ds) (a : D) (v : K)
    (src new : SourceOfRead J) (cert : ∀ j, new = .dec j → a ∈ recordD src a ds) :
    covers (Function.update c a (some (v,new))) (recordD src a ds) := by
  intro d w j eq
  by_cases e : d = a
  · subst d; simp at eq; exact cert j eq.2
  · rw [Function.update_of_ne e] at eq
    have hs := h d w j eq
    cases src <;> simp [recordD,hs]

private theorem not_early (src : SourceOfRead J) (j : J) (a : D) :
    early (some (classify true src j,a)) = false := by
  cases src with
  | pub f => cases e : f j <;> simp [classify,publicReason,e,early]
  | dec i => by_cases e : i = j <;> simp [classify,e,early]

private theorem ordinary_early (c : Seen J D K) (own : D → Option J) (src : SourceOfRead J)
    (a : D) (ds : Finset D) (h : covers c ds) (f : K → Prog J D K α)
    (b : ℝ) (hb : 0 ≤ b)
    (hk : ∀ y c', covers c' (recordD src a ds) → win (diagnoseTree (f y).run c' own) ≤ b) :
    win (ordinary c own a src (fun y c' => diagnoseTree (f y).run c' own)) ≤ b := by
  rw [ordinary]
  cases ho : own a with
  | some j => simpa [win,not_early] using hb
  | none =>
    cases hc : c a with
    | some z =>
      obtain ⟨v,old⟩ := z
      apply hk _ _ (extend h a v src (latest src old) ?_)
      intro j he
      cases src <;> cases old <;> simp_all [latest,recordD]
    | none =>
      apply bounded _ _ hb
      intro y
      apply hk _ _ (extend h a y src src ?_)
      intro j he
      subst src
      simp [recordD]

variable {M Salt C R PK SK : Type} [DecidableEq M] [DecidableEq Salt] [DecidableEq C]
  [Fintype M] [Nonempty M] [Fintype Salt] [Nonempty Salt] [Fintype K] [Nonempty K]

private abbrev den (M S : Type) [Fintype M] [Fintype S] : ℝ := (Fintype.card M : ℝ)*Fintype.card S

private theorem avg (c : Seen J D K) (own : D → Option J) (f : M → Prog J D K α) :
    win (diagnoseTree (((liftM (STU.draw M) : Prog J D K M) >>= f).run) c own) =
    mean (fun m => win (diagnoseTree (f m).run c own)) := by
  simp only [win,draw,URepeated.avg_draw]

private theorem challenge_early (i : J) (core : M → Salt → C) (c : Seen J (Address M C Salt) K)
    (own : Address M C Salt → Option J) (ds : Finset (Address M C Salt)) (hd : covers c ds)
    (k : M → Salt → K → Prog J (Address M C Salt) K α) (b : ℝ) (hb : 0 ≤ b)
    (hk : ∀ m s y, win (diagnoseTree (k m s y).run c (Function.update own (m,core m s,s) (some i))) ≤ b) :
    win (diagnoseTree ((do
      let m ← (liftM (STU.draw M) : Prog J (Address M C Salt) K M)
      let s ← liftM (STU.draw Salt)
      let y ← tagged (.challenge i (m,core m s,s))
      k m s y).run) c own) ≤ ds.card / den M Salt + b := by
  rw [avg]
  simp_rw [avg]
  apply le_trans _ (add_le_add_left (URepeated.risk core ds) b)
  simp_rw [← mean_add_const]
  apply mean_le; intro m; apply mean_le; intro s
  let a : Address M C Salt := (m,core m s,s)
  change win (diagnoseTree (.roll (query (spec:=PublicOracles (Request J (Address M C Salt) →ₒ K))
    (.inr ()) (.challenge i a)) (fun y => (k m s y).run)) c own) ≤ (if a ∈ ds then 1 else 0) + b
  rw [diagnoseTree]
  cases ho : own a with
  | some j => simp [win,early]; split <;> linarith
  | none =>
    cases hc : c a with
    | some z =>
      obtain ⟨v,src⟩ := z
      cases src with
      | pub f =>
        cases e : f i <;> simp [classify,publicReason,e,win,early] <;> split <;> linarith
      | dec j =>
        have hit := hd a v j hc
        by_cases e : j = i <;> simp [classify,e,win,early,hit,hb]
    | none =>
      exact (bounded _ _ hb (hk m s)).trans (le_add_of_nonneg_left (by split <;> norm_num))
private def left (h : Hist u cap α) := u*cap - ∑ i, (h.entries i).length

private def budget (h : Hist u cap α) (q : ℕ) (z : ℝ) : ℝ := left h * (q:ℝ) / z

private theorem left_step (h : Hist u cap α) (i : Fin u) (a : α) (room) :
    left h = left (h.record i a room) + 1 := by
  have n := URepeated.count (h.record i a room)
  rw [URepeated.record] at n
  simp only [left,URepeated.record]
  omega

set_option maxHeartbeats 800000 in
private theorem play_bound (P : STU.Base PK SK C M R) (G : M → Salt → R)
    (keys : Fin u → PK × (SK × PK) × M) (atk : OracleComp (Source u M Salt C R K) α)
    (h : Hist u cap (CT C Salt)) (own : Address M C Salt → Option (Fin u))
    (c : Seen (Fin u) (Address M C Salt) K) (ds : Finset (Address M C Salt)) (hc : covers c ds)
    (q n : ℕ) (within : USimulation.Within decapCost atk n) (hcount : ds.card + n ≤ q)
    (post : α × Hist u cap (CT C Salt) → Bool) :
    win (diagnoseTree ((markedPlay P G keys atk h >>= fun z => pure (post z)).run) c own) ≤
      budget h q (den M Salt) := by
  have nonneg (h : Hist u cap (CT C Salt)) : 0 ≤ budget h q (den M Salt) := by unfold budget den; positivity
  induction atk using OracleComp.inductionOn generalizing h c ds own n with
  | pure x => simpa [markedPlay,diagnoseTree,win,early] using nonneg h
  | failure => simpa [markedPlay,diagnoseTree,win,early,StateT.run_failure'] using nonneg h
  | query_bind i x k ih =>
    obtain ⟨cost,kw⟩ := within
    simp only [markedPlay,simulateQ_query_bind,StateT.run_bind,Function.comp_apply,bind_assoc]
    rcases i with (r|⟨⟩|⟨⟩) | (⟨⟩|⟨⟩)
    · change win ((liftM (query (spec:=unifSpec) r x) : ProbComp _) >>= fun y =>
        diagnoseTree ((markedPlay P G keys (k y) h >>= fun z => pure (post z)).run) c own) ≤ _
      exact bounded _ _ (nonneg h) (fun y => ih y h own c ds hc n (kw y) hcount)
    · rcases x with ⟨m,s⟩; exact ih (G m s) h own c ds hc n (kw _) hcount
    · rcases x with ⟨m,ct⟩
      let val := fun j => decide (STU.checked P G (keys j).2.1.2 (keys j).2.1.1 ct = some m)
      apply ordinary_early (src:=.pub val) (a:=(m,ct)) c own _ hc _ _ (nonneg h)
      intro y c' hc'
      exact ih y h own c' ds hc' n (kw y) hcount
    · change win (diagnoseTree ((Games.challenge x _ h >>= _).run) c own) ≤ _
      by_cases room : (h.entries x).length < cap
      · rw [Games.challenge,dif_pos room]
        simp only [bind_assoc,pure_bind]
        let core := fun m s => P.enc (keys x).1 m (G m s)
        let ct₀ := (core (Classical.choice ‹Nonempty M›) (Classical.choice ‹Nonempty Salt›),Classical.choice ‹Nonempty Salt›)
        let b := budget (h.record x ct₀ room) q (den M Salt)
        have same (ct) : budget (h.record x ct room) q (den M Salt) = b := by
          simp [b,budget,left,URepeated.record]
        let cont (m : M) (salt : Salt) (y : K) : Prog (Fin u) (Address M C Salt) K Bool := do
          let z ← markedPlay P G keys (k ((core m salt,salt),y)) (h.record x (core m salt,salt) room)
          pure (post z)
        have bound : ∀ m s y, win (diagnoseTree (cont m s y).run c
            (Function.update own (m,core m s,s) (some x))) ≤ b := by
          intro m s y
          simpa only [cont,same] using ih ((core m s,s),y) (h.record x (core m s,s) room)
            (Function.update own (m,core m s,s) (some x)) c ds hc n (kw _) hcount
        calc
          _ ≤ ds.card / den M Salt + b :=
            challenge_early (J:=Fin u) x core c own ds hc cont b (nonneg (h.record x ct₀ room)) bound
          _ ≤ q / den M Salt + b := add_le_add_left (div_le_div_of_nonneg_right
            (by exact_mod_cast (show ds.card ≤ q by omega)) (by unfold den; positivity)) _
          _ = budget h q (den M Salt) := by
            unfold b budget
            rw [left_step h x ct₀ room,Nat.cast_add,Nat.cast_one]
            ring
      · rw [Games.challenge,dif_neg room]
        simpa [win,early,diagnoseTree] using nonneg h
    · obtain ⟨j,ct⟩ := x
      let a := ((STU.checked P G (keys j).2.1.2 (keys j).2.1.1 ct).getD (keys j).2.2,ct)
      change win (diagnoseTree ((((if ct ∈ h.entries j then pure (none,h) else
         (tagged (.decaps j a) >>= fun y => pure (some y,h))) : Prog (Fin u) (Address M C Salt) K
          (Option K × Hist u cap (CT C Salt))) >>= _).run) c own) ≤ _
      change 1 ≤ n at cost
      by_cases mem : ct ∈ h.entries j
      · rw [if_pos mem,pure_bind]
        exact ih none h own c ds hc (n-1) (kw _) (by omega)
      · rw [if_neg mem]; simp only [bind_assoc,pure_bind]
        apply ordinary_early (src:=.dec j) (a:=a) c own _ hc _ _ (nonneg h)
        intro v c' hc'
        have card := Finset.card_insert_le a ds
        exact ih (some v) h own c' (insert a ds) hc' (n-1) (kw _) (by omega)

private theorem markKeys_coins (P : STU.Base PK SK C M R) :
    markKeys (u:=u) (Salt:=Salt) (K:=K) P = liftM (URepeated.keyCoins P) := by
  have liftBind {X Y : Type} (d : ProbComp X) (f : X → ProbComp Y) :
      (liftM (d >>= f) : Prog (Fin u) (Address M C Salt) K Y) = (liftM d >>= fun x => liftM (f x)) :=
    OracleComp.liftComp_bind _ _ _
  simp only [markKeys,URepeated.keyCoins,liftBind,monadLift_pure]
  rfl

/-- All decapsulation hits preceding the matching challenge cost at most one
message/salt guess per decapsulation and challenge slot, over all users. -/
theorem earlier_bound (P : STU.Base PK SK C M R) (G : M → Salt → R) (u cap qD : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M Salt C R K) Bool)
    (hD : ∀ pk, USimulation.Within decapCost (A pk) qD) :
    event P G u cap A .earlierSame + event P G u cap A .earlierOther ≤
      (u*cap:ℕ) * (qD:ℝ) / ((Fintype.card M:ℝ)*Fintype.card Salt) := by
  have eq (p : ProbComp (Cert (Address M C Salt))) : probOutput (early <$> p) true =
      probEvent p (hasReason .earlierSame) + probEvent p (hasReason .earlierOther) := by
    simp only [probOutput_map_eq_tsum_ite,probEvent_eq_tsum_ite,← ENNReal.tsum_add]
    apply tsum_congr
    rintro (_ | ⟨r,a⟩)
    · simp [early,hasReason]
    · cases r <;> simp [early,hasReason]
  unfold event
  rw [← ENNReal.toReal_add probEvent_ne_top probEvent_ne_top, ← eq, diagnose,marked,markKeys_coins,STEventTrace.lift_keys,draw]
  apply STChance.bounded_continuation _ _ _ (by positivity)
  intro ks
  simpa [win,Hist.empty,left,budget,den] using
    play_bound P G ks (A fun j => (ks j).1) (Hist.empty : Hist u cap (CT C Salt)) (fun _ => none)
      (fun _ => none) ∅ (by simp [covers]) qD qD (hD _) (by simp) (fun z => z.1)


variable [Fintype C] [Fintype R] [DecidableEq R] [Nonempty R]
  [∀ j, SelectableType ((UJointGame.H M Salt C R K).range j)]

/-- The only unresolved kinds of first overlap are a public match (accepted
or rejected by the challenge owner's PCO), or a later decapsulation under a
different key. The two explicit counting terms hold for the actual game. -/
theorem indCCA_three_events (P : STU.Base PK SK C M R) (u cap qD : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M Salt C R K) Bool)
    (hD : ∀ pk, USimulation.Within decapCost (A pk) qD)
    (legal : probFailure (runROM (Games.indCCA (STU.u (STU.st P)) u cap A)) = 0) :
    indAdvantage (runROM (Games.indCCA (STU.u (STU.st P)) u cap A)) legal ≤
      mean (fun g : M × Salt → R =>
        let e := event P (fun m s => g (m,s)) u cap A
        e .candidate + e .incorrect + e .laterOther) +
      (((u*cap:ℕ):ℝ)*qD + (u*cap).choose 2) / ((Fintype.card M:ℝ)*Fintype.card Salt) := by
  let f := fun g : M × Salt → R =>
    let e := event P (fun m s => g (m,s)) u cap A
    e .candidate + e .incorrect + e .laterOther
  let tail := (((u*cap:ℕ):ℝ)*qD + (u*cap).choose 2) / ((Fintype.card M:ℝ)*Fintype.card Salt)
  apply (UJointGame.indCCA_to_touch P u cap A legal).trans
  calc
    _ ≤ mean (fun g => f g + tail) := by
      apply mean_le; intro g
      rw [touch_six_events]
      have before := earlier_bound P (fun m s => g (m,s)) u cap qD A hD
      have rep := repeated_le P (fun m s => g (m,s)) u cap A
      dsimp only [f,tail]; rw [add_div]
      linarith only [before,rep]
    _ = _ := mean_add_const tail f

end
end Frodo.Security.UMultiTouch
