import SecurityProofs.GHS.Theorem8
import SecurityProofs.GHS.KeyCollisionBudget

/-! Accounting for public-key separation in the adaptive GHS game. Once
the public keys are distinct, each honest challenge can only touch earlier
decapsulations or earlier challenges of its own user. The private hash
history and the challenge history are charged jointly so that a duplicate
public key is paid for at most once over the entire execution. -/

namespace Frodo.Security.GHS.Theorem8
open OracleSpec OracleComp Games DeferredSampling UMultiTouch
open UChallengeGame (Address CT)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 560000

variable {u cap : ℕ} {PK SK C M S R K D J X α : Type}

/-- Probability of a duplicate public key over the real key generator. -/
def keyCollision [Fintype M] [Nonempty M] (P : STU.Base PK SK C M R) (u : ℕ) : ℝ :=
  (probEvent (STEventTrace.keys (UKeySeparation.keyDraw P) u)
    (fun ks => ¬ Function.Injective (fun i => (ks i).1))).toReal

private def routed (pub : Fin u → PK) : (i : _) → (Rows u PK M S C R K).domain i → Prop
  | .inr (.inr ()), (j,(pk,_),_) => pk = pub j
  | _, _ => True

private def routedTree (pub : Fin u → PK) :
    FreeMonad (OracleQuery (Rows u PK M S C R K)) α → Prop
  | .pure _ => True
  | .roll (.query i x) k => routed pub i x ∧ ∀ y, routedTree pub (k y)

private theorem compile_routed (pub : Fin u → PK) (a : OracleComp (Source u PK M S C R K) α) :
    routedTree pub (compile pub a).run := by
  induction a using OracleComp.inductionOn with
  | pure | failure => trivial
  | query_bind i x k ih =>
    rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
    · exact ⟨trivial, ih⟩
    · rcases x with ⟨⟨pk,m⟩,s⟩
      exact ⟨trivial, fun row => ih (row pk)⟩
    · rcases x with ⟨⟨pk,m⟩,c,s⟩
      exact ⟨trivial, ih⟩
    · exact ⟨trivial, fun v => ih ((v.1.1.2,v.1.2),v.2)⟩
    · rcases x with ⟨j,c,s⟩
      exact ⟨rfl, ih⟩

private def joint : Cert D → Bool
  | some (.earlierSame,_) | some (.earlierOther,_) | some (.laterOther,_) | some (.repeated,_) => true
  | _ => false

private abbrev win (p : ProbComp (Cert D)) := (probOutput (joint <$> p) true).toReal

private theorem joint_sum (p : ProbComp (Cert D)) :
    (probEvent p (hasReason .earlierSame)).toReal + (probEvent p (hasReason .earlierOther)).toReal +
    (probEvent p (hasReason .laterOther)).toReal + (probEvent p (hasReason .repeated)).toReal = win p := by
  have eq : probOutput (joint <$> p) true =
      probEvent p (hasReason .earlierSame) + probEvent p (hasReason .earlierOther) +
      probEvent p (hasReason .laterOther) + probEvent p (hasReason .repeated) := by
    simp only [probOutput_map_eq_tsum_ite,probEvent_eq_tsum_ite,← tsum_add]
    apply tsum_congr
    rintro (_ | ⟨r,a⟩)
    · simp [joint,hasReason]
    · cases r <;> simp [joint,hasReason]
  simp [win,eq,ENNReal.toReal_add,probEvent_ne_top]

private theorem bounded (d : ProbComp X) (f : X → ProbComp (Cert D)) {b : ℝ}
    (hb : 0 ≤ b) (hk : ∀ x, win (f x) ≤ b) : win (d >>= f) ≤ b := by
  simpa only [win,map_bind,Function.comp_def] using STChance.bounded_continuation d (fun x => joint <$> f x) b hb hk

variable [DecidableEq D] [DecidableEq J] [SelectableType K]

private theorem draw (d : ProbComp X) (f : X → Prog J D K α) (c : Seen J D K) (own : D → Option J) :
    probOutput (joint <$> diagnoseTree (((liftM d : Prog J D K X) >>= f).run) c own) true =
      probOutput (d >>= fun a => joint <$> diagnoseTree (f a).run c own) true := by
  induction d using OracleComp.inductionOn with
  | pure x => simp
  | failure => simp [joint,diagnoseTree]
  | query_bind n z k ih =>
    change probOutput (joint <$> ((liftM (query (spec:=unifSpec) n z) : ProbComp _) >>= fun y =>
      diagnoseTree (((liftM (k y) : Prog J D K X) >>= f).run) c own)) true = _
    rw [bind_assoc,map_bind]
    simp only [probOutput_bind_eq_tsum,ih]

private theorem avg [Fintype X] [Nonempty X]
    (c : Seen J D K) (own : D → Option J) (f : X → Prog J D K α) :
    win (diagnoseTree (((liftM (STU.draw X) : Prog J D K X) >>= f).run) c own) =
    mean (fun x => win (diagnoseTree (f x).run c own)) := by
  simp only [win,draw,URepeated.avg_draw]

private abbrev Addr (PK M C S : Type) := Address M (PK × C) S

variable [DecidableEq PK] [DecidableEq M] [DecidableEq C] [DecidableEq S]

/-- The proof records the user of each decisive private read and the
public key embedded in its address. Public queries are unrestricted. -/
private structure Covers (pub : Fin u → PK) (c : Seen (Fin u) (Addr PK M C S) K)
    (own : Addr PK M C S → Option (Fin u)) (ds : Fin u → Finset (Addr PK M C S)) : Prop where
  challenge : ∀ a i, own a = some i → a.2.1.1 = pub i ∧ a ∈ ds i
  decap : ∀ a v i, c a = some (v,.dec i) → a.2.1.1 = pub i ∧ a ∈ ds i

private theorem grow (ds : Fin u → Finset D) (i : Fin u) (a : D) (j : Fin u) :
    ds j ⊆ Function.update ds i (insert a (ds i)) j := by
  by_cases e : j = i
  · subst j; simp
  · simp [e]

private theorem next_challenge {pub : Fin u → PK} {c : Seen (Fin u) (Addr PK M C S) K}
    {own : Addr PK M C S → Option (Fin u)} {ds : Fin u → Finset (Addr PK M C S)}
    (inv : Covers pub c own ds) (i : Fin u) (a : Addr PK M C S) (key : a.2.1.1 = pub i) :
    Covers pub c (Function.update own a (some i)) (Function.update ds i (insert a (ds i))) := by
  constructor
  · intro d j h
    by_cases e : d = a
    · subst d; simp at h; subst j; simp [key]
    · rw [Function.update_of_ne e] at h
      obtain ⟨tagged,seen⟩ := inv.challenge d j h
      exact ⟨tagged,grow ds i a j seen⟩
  · intro d v j h
    obtain ⟨tagged,seen⟩ := inv.decap d v j h
    exact ⟨tagged,grow ds i a j seen⟩

private theorem ordinary_bound {pub : Fin u → PK} (inj : Function.Injective pub)
    {c : Seen (Fin u) (Addr PK M C S) K} {own : Addr PK M C S → Option (Fin u)}
    {ds : Fin u → Finset (Addr PK M C S)} (inv : Covers pub c own ds)
    (a : Addr PK M C S) (src : SourceOfRead (Fin u)) (ds' : Fin u → Finset (Addr PK M C S))
    (extend : ∀ i, ds i ⊆ ds' i)
    (key : ∀ j, src = .dec j → a.2.1.1 = pub j ∧ a ∈ ds' j)
    (f : K → Seen (Fin u) (Addr PK M C S) K → ProbComp (Cert (Addr PK M C S)))
    (b : ℝ) (hb : 0 ≤ b) (hk : ∀ v c', Covers pub c' own ds' → win (f v c') ≤ b) :
    win (ordinary c own a src f) ≤ b := by
  have next (v : K) (new : SourceOfRead (Fin u)) (ok : ∀ i, new = .dec i → src = .dec i) :
      Covers pub (Function.update c a (some (v,new))) own ds' := by
    constructor
    · intro d i h
      obtain ⟨tagged,seen⟩ := inv.challenge d i h
      exact ⟨tagged,extend i seen⟩
    · intro d w i h
      by_cases e : d = a
      · subst d; simp at h; exact key i (ok i h.2)
      · rw [Function.update_of_ne e] at h
        obtain ⟨tagged,seen⟩ := inv.decap d w i h
        exact ⟨tagged,extend i seen⟩
  unfold ordinary
  cases ho : own a with
  | some i =>
    cases src with
    | pub accept => cases e : accept i <;> simpa [win,joint,classify,publicReason,e] using hb
    | dec j =>
      have same : j = i := inj ((key j rfl).1.symm.trans (inv.challenge a i ho).1)
      simpa [win,joint,classify,same] using hb
  | none =>
    cases h : c a with
    | some z =>
      obtain ⟨v,old⟩ := z
      apply hk _ _ (next v (latest src old) ?_)
      intro i he
      cases src <;> cases old <;> simp_all [latest]
    | none => exact bounded _ _ hb (fun v => hk _ _ (next v src (fun _ e => e)))

variable [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype K] [Nonempty K]

private theorem challenge_bound {pub : Fin u → PK} (inj : Function.Injective pub)
    {c : Seen (Fin u) (Addr PK M C S) K} {own : Addr PK M C S → Option (Fin u)}
    {ds : Fin u → Finset (Addr PK M C S)} (inv : Covers pub c own ds)
    (i : Fin u) (core : M → S → PK × C) (tagged : ∀ m s, (core m s).1 = pub i)
    (k : M → S → K → Prog (Fin u) (Addr PK M C S) K α) (b : ℝ) (hb : 0 ≤ b)
    (hk : ∀ m s y, win (diagnoseTree (k m s y).run c (Function.update own (m,core m s,s) (some i))) ≤ b) :
    win (diagnoseTree ((do
      let m ← (liftM (STU.draw M) : Prog (Fin u) (Addr PK M C S) K M)
      let s ← liftM (STU.draw S)
      let y ← UMultiTouch.tagged (.challenge i (m,core m s,s))
      k m s y).run) c own) ≤ (ds i).card / URepeated.den M S + b := by
  rw [avg]
  simp_rw [avg]
  apply le_trans _ (add_le_add_left (URepeated.risk core (ds i)) b)
  simp_rw [← mean_add_const]
  apply mean_le; intro m; apply mean_le; intro s
  let a : Addr PK M C S := (m,core m s,s)
  have localHit (j : Fin u) (hit : a.2.1.1 = pub j ∧ a ∈ ds j) : a ∈ ds i := by
    have same : i = j := inj ((tagged m s).symm.trans hit.1)
    exact same.symm ▸ hit.2
  change win (diagnoseTree (.roll (query (spec:=PublicOracles (Request (Fin u) (Addr PK M C S) →ₒ K))
    (.inr ()) (.challenge i a)) (fun y => (k m s y).run)) c own) ≤ (if a ∈ ds i then 1 else 0) + b
  rw [diagnoseTree]
  cases ho : own a with
  | some j => simp [win,joint,localHit j (inv.challenge a j ho),hb]
  | none =>
    cases hc : c a with
    | some z =>
      obtain ⟨v,src⟩ := z
      cases src with
      | pub f =>
        cases e : f i <;> simp [classify,publicReason,e,win,joint] <;> split <;> linarith
      | dec j =>
        have hit := localHit j (inv.decap a v j hc)
        by_cases e : j = i <;> simp [classify,e,win,joint,hit,hb]
    | none =>
      exact (bounded _ _ hb (hk m s)).trans (le_add_of_nonneg_left (by split <;> norm_num))

private def serveDec {T : Type} [DecidableEq T] (i : Fin u) (ct : CT T S)
    (h : Hist u cap (CT T S)) (m : M) :
    Prog (Fin u) (Address M T S) K (Option K × Hist u cap (CT T S)) :=
  if ct ∈ h.entries i then pure (none,h) else do
    let v ← UMultiTouch.tagged (.decaps i (m,ct))
    pure (some v,h)

private theorem play_bound (P : STU.Base PK SK C M R) (G : M → S → PK → R)
    (ks : Fin u → PK × (SK × PK) × M) (inj : Function.Injective (fun i => (ks i).1))
    (atk : OracleComp (Rows u PK M S C R K) α)
    (routes : routedTree (fun i => (ks i).1) atk.run)
    (h : Hist u cap (CT (PK × C) S)) (own : Addr PK M C S → Option (Fin u))
    (c : Seen (Fin u) (Addr PK M C S) K) (ds : Fin u → Finset (Addr PK M C S))
    (inv : Covers (fun i => (ks i).1) c own ds) (n : ℕ)
    (within : USimulation.Within UQueryExtraction.dCost atk n)
    (post : α × Hist u cap (CT (PK × C) S) → Bool) :
    win (diagnoseTree ((markedPlay (GHS.tagged P) G ks atk h >>= fun z => pure (post z)).run) c own) ≤
      charge h ds n / URepeated.den M S := by
  have den : 0 ≤ URepeated.den M S := by unfold URepeated.den; positivity
  induction atk using OracleComp.inductionOn generalizing h c ds own n with
  | pure x => simp [markedPlay,diagnoseTree,win,joint]; positivity
  | failure => simp [markedPlay,diagnoseTree,win,joint]; positivity
  | query_bind i x k ih =>
    obtain ⟨cost,kw⟩ := within
    obtain ⟨route,tail⟩ := routes
    simp only [markedPlay,simulateQ_query_bind,StateT.run_bind,Function.comp_apply,bind_assoc]
    rcases i with (r|⟨⟩|⟨⟩) | (⟨⟩|⟨⟩)
    · change win ((liftM (query (spec:=unifSpec) r x) : ProbComp _) >>= fun y =>
        diagnoseTree ((markedPlay (GHS.tagged P) G ks (k y) h >>= fun z => pure (post z)).run) c own) ≤ _
      exact bounded _ _ (by positivity) (fun y => ih y (tail y) h own c ds inv n (kw y))
    · rcases x with ⟨m,s⟩; exact ih (G m s) (tail _) h own c ds inv n (kw _)
    · rcases x with ⟨m,ct⟩
      let val := fun j => decide (STU.checked (GHS.tagged P) G (ks j).2.1.2 (ks j).2.1.1 ct = some m)
      apply ordinary_bound inj inv (m,ct) (.pub val) ds (fun _ => Finset.Subset.refl _)
        (fun _ he => by cases he) _ _ (by positivity)
      intro y c' inv'
      exact ih y (tail y) h own c' ds inv' n (kw y)
    · change win (diagnoseTree ((Games.challenge x _ h >>= _).run) c own) ≤ _
      by_cases room : (h.entries x).length < cap
      · rw [Games.challenge,dite_eq_left room]
        simp only [bind_assoc,pure_bind]
        let core := fun m s => (GHS.tagged P).enc (ks x).1 m (G m s)
        let b := ((charge h ds n - (ds x).card : ℕ) : ℝ) / URepeated.den M S
        let cont (m : M) (s : S) (y : K) : Prog (Fin u) (Addr PK M C S) K Bool := do
          let z ← markedPlay (GHS.tagged P) G ks (k ((core m s,s),y)) (h.record x (core m s,s) room)
          pure (post z)
        have bound (m : M) (s : S) (y : K) :
            win (diagnoseTree (cont m s y).run c (Function.update own (m,core m s,s) (some x))) ≤ b := by
          let a := (m,core m s,s)
          have inc := charge_challenge h ds n x a.2 room a
          apply (ih (a.2,y) (tail _) (h.record x a.2 room) _ c _
            (next_challenge inv x a rfl) n (kw _)).trans
          have rest : charge (h.record x a.2 room) (Function.update ds x (insert a (ds x))) n ≤
              charge h ds n - (ds x).card := by omega
          exact div_le_div_of_nonneg_right (by exact_mod_cast rest) den
        apply (challenge_bound inj inv x core (fun _ _ => rfl) cont b (by unfold b; positivity) bound).trans
        have enough : (ds x).card ≤ charge h ds n := by
          let m := Classical.choice ‹Nonempty M›
          let s := Classical.choice ‹Nonempty S›
          exact (Nat.le_add_right _ _).trans (charge_challenge h ds n x (core m s,s) room (m,core m s,s))
        unfold b
        rw [← add_div,← Nat.cast_add,Nat.add_sub_of_le enough]
      · rw [Games.challenge,dite_eq_right room]
        simp [win,joint,diagnoseTree]; positivity
    · obtain ⟨j,ct⟩ := x
      let a := ((STU.checked (GHS.tagged P) G (ks j).2.1.2 (ks j).2.1.1 ct).getD (ks j).2.2,ct)
      change win (diagnoseTree ((serveDec j ct h a.1 >>= fun z =>
        markedPlay (GHS.tagged P) G ks (k z.1) z.2 >>= fun v => pure (post v)).run) c own) ≤ _
      unfold serveDec
      change 1 ≤ n at cost
      change ct.1.1 = (ks j).1 at route
      by_cases mem : ct ∈ h.entries j
      · rw [ite_eq_left mem,pure_bind]
        exact (ih none (tail _) h own c ds inv (n-1) (kw _)).trans
          (div_le_div_of_nonneg_right (by exact_mod_cast charge_deny h ds n) den)
      · rw [ite_eq_right mem]; simp only [bind_assoc,pure_bind]
        apply ordinary_bound inj inv a (.dec j) _ (grow ds j a) (by
          rintro i hi
          cases hi
          exact ⟨route, by simp⟩)
          (fun v c' => diagnoseTree ((markedPlay (GHS.tagged P) G ks (k (some v)) h >>=
            fun z => pure (post z)).run) c' own) _ (by positivity)
        intro v c' inv'
        exact (ih (some v) (tail _) h own c' _ inv' (n-1) (kw _)).trans
          (div_le_div_of_nonneg_right (by exact_mod_cast charge_dec h ds n cost j a) den)

/-- An attacker that stops immediately on duplicate public keys needs
only the per-user birthday and earlier-decapsulation terms. -/
theorem overlap_bound_of_skip (P : STU.Base PK SK C M R) (G : M → S → PK → R) (u cap qD : ℕ)
    (A : Attack u PK M S C R K) (hd : ∀ pub, USimulation.Within UQueryExtraction.dCost (A pub) qD)
    (skip : ∀ pub, ¬ Function.Injective pub → A pub = pure false) :
    let e := event (GHS.tagged P) G u cap (encode A)
    e .earlierSame + e .earlierOther + e .laterOther + e .repeated ≤
      ((u:ℝ) * cap.choose 2 + (cap:ℝ) * qD) / ((Fintype.card M:ℝ)*Fintype.card S) := by
  have keys : markKeys (u:=u) (Salt:=S) (K:=K) (GHS.tagged P) = liftM (UKeySeparation.keyDraw P) := by
    simp [markKeys,UKeySeparation.keyDraw,GHS.tagged]
  dsimp only [event]
  rw [joint_sum,win,diagnose,marked,keys,STEventTrace.lift_keys,draw]
  refine STChance.bounded_continuation _ _ _ (by positivity) ?_
  intro ks
  by_cases inj : Function.Injective (fun i => (ks i).1)
  · have h := play_bound P G ks inj (encode A (fun j => (ks j).1)) (compile_routed (fun j => (ks j).1) (A fun j => (ks j).1))
      (Hist.empty : Hist u cap (CT (PK × C) S)) (fun _ => none) (fun _ => none) (fun _ => ∅)
      ⟨by simp,by simp⟩ qD (encode_budget _ _ _ _ (hd _)) (fun z => z.1)
    simpa only [encode,win,charge_empty,Nat.cast_add,Nat.cast_mul,URepeated.den] using h
  · have ad : encode A (fun i => (ks i).1) = pure false := by
      unfold encode
      rw [skip _ inj]
      rfl
    rw [ad]
    simp [markedPlay,diagnoseTree,joint]
    positivity

end
end Frodo.Security.GHS.Theorem8
