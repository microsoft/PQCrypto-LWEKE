import SecurityProofs.AppendixC.UKeySeparationBound
import SecurityProofs.AppendixC.URepeated

/-! A public query classified as incorrect must touch an honestly generated
challenge on which checked decryption failed. This holds in either ordering
of the public query and challenge, with arbitrary adaptive decapsulations. -/
namespace Frodo.Security.UIncorrect
open Games OracleComp OracleSpec UChallengeGame UMultiTouch DeferredSampling UKeySeparation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 400000
variable {α β D J K : Type} [DecidableEq D] [DecidableEq J] [SelectableType K]

local notation "mark" => UMultiTouch.Budget.mark Reason.incorrect

private def SrcOK (good : D → J → Prop) (a : D) : SourceOfRead J → Prop
  | .pub f => ∀ i, f i = decide (good a i)
  | .dec _ => True

private def ReadOK (good : D → J → Prop) (c : Seen J D K) :=
  ∀ a v src, c a = some (v,src) → SrcOK good a src

private def OwnerOK (good : D → J → Prop) (own : D → Option J) :=
  ∀ a i, own a = some i → good a i

private theorem update_ok (good : D → J → Prop) (c : Seen J D K) (a : D) (v : K) (src : SourceOfRead J)
    (h : ReadOK good c) (hs : SrcOK good a src) :
    ReadOK good (Function.update c a (some (v,src))) := by
  intro b w old he
  by_cases e : b = a
  · subst b; simp at he; rw [←he.2]; exact hs
  · exact h b w old (by simpa [Function.update_of_ne e] using he)

private theorem record_ok {good : D → J → Prop} {own : D → Option J}
    (h : OwnerOK good own) (a : D) (i : J) (ok : good a i) :
    OwnerOK good (Function.update own a (some i)) := by
  intro b j hb
  by_cases e : b = a
  · subst b; simp at hb; simpa [←hb] using ok
  · exact h b j (by simpa [Function.update_of_ne e] using hb)

private theorem classify_ok (good : D → J → Prop) (later : Bool) (a : D) (i : J) (src : SourceOfRead J)
    (hs : SrcOK good a src) (h : good a i) : classify later src i ≠ .incorrect := by
  cases src with
  | pub f => simp [classify,publicReason,hs i,h]
  | dec j => cases later <;> by_cases e : j = i <;> simp [classify,e]

private theorem ordinary_bound (good : D → J → Prop) (c : Seen J D K) (own : D → Option J) (a : D) (src : SourceOfRead J)
    (k : K → Seen J D K → ProbComp (Cert D)) (b : ℝ) (hb : 0 ≤ b)
    (safe : OwnerOK good own) (reads : ReadOK good c) (hs : SrcOK good a src)
    (hk : ∀ y c', ReadOK good c' → mark (k y c') ≤ b) : mark (ordinary c own a src k) ≤ b := by
  unfold ordinary
  cases h : own a with
  | some i => simpa [Budget.mark,hasReason,classify_ok good true a i src hs (safe _ _ h)] using hb
  | none =>
    cases hc : c a with
    | some z =>
      obtain ⟨v,old⟩ := z
      apply hk; apply update_ok _ _ _ _ _ reads
      have ho := reads a v old hc
      cases src <;> cases old <;> first | exact hs | exact ho
    | none => apply Budget.bounded .incorrect _ _ _ hb; intro v; exact hk v _ (update_ok _ _ _ _ _ reads hs)

private theorem challenge_bound (good : D → J → Prop) (i : J) (a : D) (c : Seen J D K) (own : D → Option J)
    (k : K → Prog J D K α) (b : ℝ) (hb : 0 ≤ b) (reads : ReadOK good c) (ok : good a i)
    (hk : ∀ y, mark (diagnoseTree (k y).run c (Function.update own a (some i))) ≤ b) :
    mark (diagnoseTree ((tagged (.challenge i a) >>= k).run) c own) ≤ b := by
  change mark (diagnoseTree (.roll (query (spec:=PublicOracles (Request J D →ₒ K)) (Sum.inr ()) (Request.challenge i a)) (fun y => (k y).run)) c own) ≤ b
  simp only [diagnoseTree]
  cases ho : own a with
  | some n => simpa [Budget.mark,hasReason] using hb
  | none =>
    cases hc : c a with
    | some z =>
      obtain ⟨v,src⟩ := z
      simpa [Budget.mark,hasReason,classify_ok good false a i src (reads a v src hc) ok] using hb
    | none => exact Budget.bounded .incorrect _ _ _ hb hk

variable {PK SK M C S R : Type} [DecidableEq C] [DecidableEq S] [DecidableEq M]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype K] [Nonempty K]

def valid (P : STU.Base PK SK C M R) (G : M → S → R) (ks : Keys u PK SK M)
    (a : Address M C S) (i : Fin u) := STU.checked P G (ks i).2.1.2 (ks i).2.1.1 a.2 = some a.1

def risk (P : STU.Base PK SK C M R) (G : M → S → R) (ks : Keys u PK SK M) (i : Fin u) : ℝ :=
  mean fun m => mean fun s => if valid P G ks (m,sourceCt P G ks i m s) i then 0 else 1

private theorem risk_nonneg (P : STU.Base PK SK C M R) (G : M → S → R) (ks : Keys u PK SK M) (i : Fin u) :
    0 ≤ risk P G ks i := by
  unfold risk mean
  apply div_nonneg _ (by positivity)
  apply Finset.sum_nonneg; intro m _
  apply div_nonneg _ (by positivity)
  apply Finset.sum_nonneg; intro s _
  split <;> norm_num

private theorem play_bound (P : STU.Base PK SK C M R) (G : M → S → R) (ks : Keys u PK SK M)
    (A : OracleComp (Source u M S C R K) α) (h : Hist u cap (C × S))
    (c : Seen (Fin u) (Address M C S) K) (own : Address M C S → Option (Fin u))
    (ok : OwnerOK (valid P G ks) own) (reads : ReadOK (valid P G ks) c) (post : α × Hist u cap (C × S) → Bool) :
    mark (diagnoseTree ((markedPlay P G ks A h >>= fun z => pure (post z)).run) c own) ≤
      Budget.allowance (risk P G ks) h := by
  have hnon := fun h' : Hist u cap (C×S) => Budget.allowance_nonneg _ h' (risk_nonneg P G ks)
  induction A using OracleComp.inductionOn generalizing h c own with
  | pure => simpa [markedPlay,diagnoseTree,Budget.mark,hasReason] using hnon h
  | failure => simpa [markedPlay,diagnoseTree,Budget.mark,hasReason,StateT.run_failure'] using hnon h
  | query_bind q t k ih =>
    simp only [markedPlay,simulateQ_query_bind,StateT.run_bind,Function.comp_apply,bind_assoc]
    rcases q with (n|⟨⟩|⟨⟩) | (⟨⟩|⟨⟩)
    · change mark ((liftM (query (spec:=unifSpec) n t) : ProbComp _) >>= fun y =>
        diagnoseTree ((markedPlay P G ks (k y) h >>= fun z => pure (post z)).run) c own) ≤ _
      exact Budget.bounded .incorrect _ _ _ (hnon h) (fun y => ih y h c own ok reads)
    · exact ih _ h c own ok reads
    · apply ordinary_bound (valid P G ks) c own _ (.pub _) _ _ (hnon h) ok reads
      · intro j; by_cases h : valid P G ks (t.1,t.2) j <;> simp_all [valid]
      · intro y c' r; exact ih _ h c' own ok r
    · change mark (diagnoseTree ((Games.challenge t _ h >>= _).run) c own) ≤ _
      by_cases room : (h.entries t).length < cap
      · rw [Games.challenge,dif_pos room]
        simp only [bind_assoc,pure_bind]
        rw [Budget.avg_diag .incorrect]; simp_rw [Budget.avg_diag .incorrect]
        let b := Budget.allowance (risk P G ks) h - risk P G ks t
        have slot (ct : C × S) : Budget.allowance (risk P G ks) (h.record t ct room) = b := by
          have he := Budget.allowance_record (risk P G ks) h t ct room
          dsimp [b]; linarith
        have hb : 0 ≤ b := (slot (sourceCt P G ks t (Classical.choice ‹Nonempty M›) (Classical.choice ‹Nonempty S›))) ▸
          hnon (h.record t _ room)
        calc
          _ ≤ mean (fun m => mean (fun s => (if valid P G ks (m,sourceCt P G ks t m s) t then (0:ℝ) else 1) + b)) := by
            apply mean_le; intro m; apply mean_le; intro s
            let a : Address M C S := (m,sourceCt P G ks t m s)
            by_cases good : valid P G ks a t
            · rw [if_pos good,zero_add]
              let tail := fun y : K => markedPlay P G ks (k (a.2,y)) (h.record t a.2 room) >>= fun z => pure (post z)
              have cont (y : K) : mark (diagnoseTree (tail y).run c (Function.update own a (some t))) ≤ b := by
                rw [← slot a.2]
                exact ih _ _ _ _ (record_ok ok a t good) reads
              exact challenge_bound (J:=Fin u) _ t a c own tail b hb reads good cont
            · rw [if_neg good]; exact (ENNReal.toReal_mono (by simp) probEvent_le_one).trans (by simpa using hb)
          _ = _ := by simp only [URepeated.mean_plus]; change risk P G ks t + b = _; dsimp [b]; ring
      · rw [Games.challenge,dif_neg room]
        simpa [diagnoseTree,Budget.mark,hasReason] using hnon h
    · obtain ⟨j,ct⟩ := t
      change mark (diagnoseTree (((if ct ∈ h.entries j then pure (none,h) else do
          let v ← tagged (.decaps j (receive P G ks j ct,ct)); pure (some v,h)) >>= fun z =>
        markedPlay P G ks (k z.1) z.2 >>= fun v => pure (post v)).run) c own) ≤ _
      by_cases denied : ct ∈ h.entries j
      · rw [if_pos denied]; exact ih _ h c own ok reads
      · rw [if_neg denied]
        simp only [bind_assoc,pure_bind]
        let a : Address M C S := (receive P G ks j ct,ct)
        apply ordinary_bound (valid P G ks) c own a (.dec j)
          (fun y c' => diagnoseTree ((markedPlay P G ks (k (some y)) h >>= fun z => pure (post z)).run) c' own)
          _ (hnon h) ok reads trivial
        intro y c' r; exact ih _ h c' own ok r

theorem incorrect_risk [Fintype PK] [Fintype SK] (P : STU.Base PK SK C M R)
    (G : M → S → R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) :
    (probEvent (diagnose (marked P G u cap A)) (hasReason .incorrect)).toReal ≤
      ∑ ks : Keys u PK SK M, (probOutput (STEventTrace.keys (keyDraw P) u) ks).toReal *
        ((cap:ℝ) * ∑ i, risk P G ks i) := by
  have keys : markKeys (u:=u) (Salt:=S) (K:=K) P = liftM (keyDraw P) := by
    simp [markKeys,keyDraw,monadLift_bind,monadLift_pure]
  unfold marked diagnose
  rw [keys,STEventTrace.lift_keys,Budget.draw_diag .incorrect,probEvent_bind_eq_tsum,tsum_fintype,ENNReal.toReal_sum (fun _ _ =>
    ENNReal.mul_ne_top probOutput_ne_top probEvent_ne_top)]
  simp only [ENNReal.toReal_mul]
  apply Finset.sum_le_sum; intro ks _
  apply mul_le_mul_of_nonneg_left _ ENNReal.toReal_nonneg
  have h := play_bound P G ks (A fun j => (ks j).1) (Hist.empty : Hist u cap (C×S))
    (fun _ => none) (fun _ => none) (fun _ _ e => by cases e) (fun _ _ _ e => by cases e) (fun z => z.1)
  simpa only [Budget.allowance,Hist.empty,List.length_nil,Nat.sub_zero,← Finset.mul_sum] using h

end
end Frodo.Security.UIncorrect
