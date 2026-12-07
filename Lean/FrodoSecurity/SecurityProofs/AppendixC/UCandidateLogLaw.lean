import SecurityProofs.AppendixC.UCandidateLog
import SecurityProofs.AppendixC.UCandidateEvent

/-! The full-key completed log is the fixed-table interpretation of the same
adversary with its first-overlap instrumentation. -/
namespace Frodo.Security.UCandidateLog
open OracleComp OracleSpec Games UChallengeGame UMultiTouch UKeySeparation UCandidateEvent
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M S R K α β J D : Type} [SelectableType K] [DecidableEq J]

private theorem fixed_draw (F : D → K) (d : ProbComp X) (k : X → Prog J D K α) (z : Log J D)
    (p : Log J D → Prop) :
    probEvent (runFixedTree F (((liftM d : Prog J D K X) >>= k).run) z) p =
      probEvent (d >>= fun x => runFixedTree F (k x).run z) p + probFailure d * (if p z then 1 else 0) := by
  induction d using OracleComp.inductionOn with
  | pure x => simp
  | failure => simp [runFixedTree]
  | query_bind n t f ih =>
    change probEvent ((OracleComp.lift (query (spec:=unifSpec) n t)) >>= fun y =>
      runFixedTree F (((liftM (f y) : Prog J D K X) >>= k).run) z) p = _
    rw [bind_assoc,probEvent_bind_eq_tsum,probEvent_bind_eq_tsum,probFailure_bind_eq_tsum]
    simp only [ih,mul_add,ENNReal.tsum_add,probFailure_query,zero_add]
    congr 1
    simp only [←mul_assoc,ENNReal.tsum_mul_right]
    rfl

variable [DecidableEq M] [DecidableEq C] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]

private def rowsAgree (hc : Hist u cap (CT C S)) (h : Hist u cap (Address M C S)) : Prop :=
  ∀ j, hc.entries j = (h.entries j).map Prod.snd

private theorem rows_record (hc : Hist u cap (CT C S)) (h : Hist u cap (Address M C S))
    (agree : rowsAgree hc h) (j : Fin u) (a : Address M C S) (rc r) :
    rowsAgree (hc.record j a.2 rc) (h.record j a r) := by
  intro i; by_cases e : i = j
  · subst i; simp [agree j]
  · simp [e,agree i]

private theorem row_update (h : Hist u cap (Address M C S)) (j : Fin u) (a : Address M C S) (r) :
    Function.update h.entries j (a::h.entries j) = (h.record j a r).entries := by
  funext i
  by_cases e : i = j
  · subst i; simp
  · simp [Function.update_of_ne e,e]

private theorem score_eq (P : STU.Base PK SK C M R) (G : M × S → R) (F : Address M C S → K)
    (ks : Keys u PK SK M) (A : OracleComp (Source u M S C R K) α)
    (hc : Hist u cap (CT C S)) (h : Hist u cap (Address M C S)) (xs : List (Address M C S))
    (agree : rowsAgree hc h) (post : α × Hist u cap (CT C S) → Bool) :
    probEvent (runFixedTree F ((markedPlay P (fun m s => G (m,s)) ks A hc >>= fun z => pure (post z)).run)
      (xs,h.entries)) matched = probEvent (trace P G F ks A h xs) anyFound := by
  induction A using OracleComp.inductionOn generalizing hc h xs with
  | pure =>
    change probEvent (pure (xs,h.entries) : ProbComp _) matched = probEvent (pure (xs,h) : ProbComp _) anyFound
    simp [matched,anyFound,found]
  | failure =>
    change probEvent (pure (xs,h.entries) : ProbComp _) matched = probEvent (pure (xs,h) : ProbComp _) anyFound
    simp [matched,anyFound,found]
  | query_bind q t k ih =>
    simp only [markedPlay,simulateQ_query_bind,StateT.run_bind,Function.comp_apply,bind_assoc]
    rcases q with (n|⟨⟩|⟨⟩) | (⟨⟩|⟨⟩)
    · change probEvent (OracleComp.lift (query (spec:=unifSpec) n t) >>= fun y =>
        runFixedTree F ((markedPlay P _ ks (k y) hc >>= fun v => pure (post v)).run) (xs,h.entries)) matched =
        probEvent (OracleComp.lift (query (spec:=unifSpec) n t) >>= fun y => trace P G F ks (k y) h xs) anyFound
      simp only [probEvent_bind_eq_tsum,ih _ _ _ _ agree]
    · exact ih _ _ _ _ agree
    · exact ih _ _ _ _ agree
    · change probEvent (runFixedTree F ((Games.challenge t _ hc >>= _).run) _) _ =
        probEvent (if r : (h.entries t).length < cap then _ else _) _
      by_cases r : (h.entries t).length < cap
      · have rc : (hc.entries t).length < cap := by simpa [agree t] using r
        rw [Games.challenge,dif_pos rc,dif_pos r]
        simp only [bind_assoc,pure_bind]
        rw [fixed_draw]
        rw [show probFailure (STU.draw M) = 0 by simp [STU.draw,Games.uniform],zero_mul,add_zero]
        rw [probEvent_bind_eq_tsum,probEvent_bind_eq_tsum]
        apply tsum_congr; intro m; congr 1
        rw [fixed_draw]
        rw [show probFailure (STU.draw S) = 0 by simp [STU.draw,Games.uniform],zero_mul,add_zero]
        rw [probEvent_bind_eq_tsum,probEvent_bind_eq_tsum]
        apply tsum_congr; intro s; congr 1
        let a : Address M C S := (m,P.enc (ks t).1 m (G (m,s)),s)
        change probEvent (($ᵗ K) >>= fun key =>
          runFixedTree F ((markedPlay P _ ks (k (a.2,key)) (hc.record t a.2 rc) >>= fun v => pure (post v)).run)
            (xs,Function.update h.entries t (a::h.entries t))) matched =
          probEvent (($ᵗ K) >>= fun key => trace P G F ks (k (a.2,key)) (h.record t a r) xs) anyFound
        rw [row_update h t a r]
        simp only [probEvent_bind_eq_tsum,ih _ _ _ _ (rows_record hc h agree t a rc r)]
      · have rc : ¬ (hc.entries t).length < cap := by simpa [agree t] using r
        rw [Games.challenge,dif_neg rc,dif_neg r]
        change probEvent (pure (xs,h.entries) : ProbComp _) matched = probEvent (pure (xs,h) : ProbComp _) anyFound
        simp [matched,anyFound,found]
    · obtain ⟨j,ct⟩ := t
      change probEvent (runFixedTree F (((if ct ∈ hc.entries j then pure (none,hc) else do
          let v ← tagged (.decaps j (receive P _ ks j ct,ct)); pure (some v,hc)) >>= fun v =>
        markedPlay P _ ks (k v.1) v.2 >>= fun w => pure (post w)).run) _) _ =
        probEvent (if ct ∈ (h.entries j).map Prod.snd then _ else _) _
      by_cases mem : ct ∈ hc.entries j
      · rw [if_pos mem,if_pos ((agree j) ▸ mem)]; exact ih _ _ _ _ agree
      · rw [if_neg mem,if_neg ((agree j) ▸ mem)]; exact ih _ _ _ _ agree

/-- Exact equality of the completed fixed-table score on the two operational
presentations. Even failure of the base key generator is allowed. -/
theorem fixed_log_eq (P : STU.Base PK SK C M R) (G : M × S → R) (F : Address M C S → K) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) :
    probEvent (runFixedTree F (marked P (fun m s => G (m,s)) u cap A).run empty) matched =
      probEvent (logged P G F u cap A) anyFound := by
  have keys : markKeys (u:=u) (Salt:=S) (K:=K) P = liftM (keyDraw P) := by
    simp [markKeys,keyDraw,monadLift_bind,monadLift_pure]
  unfold marked logged
  rw [keys,STEventTrace.lift_keys,fixed_draw]
  have missed : ¬ matched (empty : Log (Fin u) (Address M C S)) := by simp [matched,empty]
  simp only [if_neg missed,mul_zero,add_zero,probEvent_bind_eq_tsum]
  apply tsum_congr; intro ks; congr 1
  exact score_eq P G F ks (A fun j => (ks j).1) Hist.empty Hist.empty [] (fun _ => rfl) (fun z => z.1)

/-- Simultaneously charge correct and incorrect public matches to one of
the completed public-hash logs, counting each distinguished user once. -/
theorem public_le_log_targets [Fintype C] [Fintype K] [Nonempty K]
    (P : STU.Base PK SK C M R) (G : M × S → R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) :
    event P (fun m s => G (m,s)) u cap A .candidate + event P (fun m s => G (m,s)) u cap A .incorrect ≤
      DeferredSampling.mean (fun F : Address M C S → K => ∑ j, (probEvent (logged P G F u cap A) (found j)).toReal) := by
  apply (public_le_fixed_log P G u cap A).trans
  apply DeferredSampling.mean_le; intro F
  rw [fixed_log_eq]; exact any_le_sum_real _

end
end Frodo.Security.UCandidateLog
