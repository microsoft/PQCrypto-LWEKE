import SecurityProofs.AppendixC.UKeySeparationRisk
import SecurityProofs.AppendixC.UMultiTouchBudget
import SecurityProofs.AppendixC.STEventTrace

/-! In the adaptive first-overlap game, charge a cross-user decapsulation to
the challenge that made its address available. Each user's own row has a cap.
The receiving user and the decapsulation time can be chosen after the challenge. -/
namespace Frodo.Security.UKeySeparation
open Games OracleComp OracleSpec UChallengeGame UMultiTouch DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 400000
variable {α β D J K : Type} [DecidableEq D] [DecidableEq J] [SelectableType K]

local notation "mark" => UMultiTouch.Budget.mark Reason.laterOther

private theorem ordinary_bound (c : Seen J D K) (own : D → Option J) (a : D) (src : SourceOfRead J)
    (k : K → Seen J D K → ProbComp (Cert D)) (b : ℝ) (hb : 0 ≤ b)
    (safe : ∀ i, own a = some i → classify true src i ≠ .laterOther)
    (hk : ∀ y c', mark (k y c') ≤ b) : mark (ordinary c own a src k) ≤ b := by
  unfold ordinary
  cases h : own a with
  | some i => simpa [Budget.mark,hasReason,safe i h] using hb
  | none =>
    cases hc : c a with
    | some z => exact hk _ _
    | none => apply Budget.bounded .laterOther _ _ _ hb; intro y; exact hk _ _

private theorem challenge_bound (i : J) (a : D) (c : Seen J D K) (own : D → Option J)
    (k : K → Prog J D K α) (b : ℝ) (hb : 0 ≤ b)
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
      have never : classify false src i ≠ .laterOther := by
        cases src with
        | pub f => change publicReason (f i) ≠ .laterOther; cases e : f i <;> decide
        | dec j => by_cases e : j = i <;> simp [classify,e]
      simpa [Budget.mark,hasReason,never] using hb
    | none => exact Budget.bounded .laterOther _ _ _ hb hk

variable {PK SK M C S R : Type} [DecidableEq C] [DecidableEq S] [DecidableEq M]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype K] [Nonempty K]

private def safe (P : STU.Base PK SK C M R) (G : M → S → R) (ks : Keys u PK SK M)
    (own : Address M C S → Option (Fin u)) : Prop :=
  ∀ a i, own a = some i → ∀ j, j ≠ i → receive P G ks j a.2 ≠ a.1

private theorem set_safe (P : STU.Base PK SK C M R) (G : M → S → R) (ks : Keys u PK SK M)
    (own : Address M C S → Option (Fin u)) (holds : safe P G ks own)
    (i : Fin u) (m : M) (s : S) (good : ¬ exposed P G ks i m s) :
    safe P G ks (Function.update own (m,sourceCt P G ks i m s) (some i)) := by
  intro a n h j hj
  by_cases eq : a = (m,sourceCt P G ks i m s)
  · subst a; simp at h; subst n
    exact fun he => good ⟨j,hj,he⟩
  · exact holds a n (by simpa [Function.update_of_ne eq] using h) j hj

private theorem play_bound (P : STU.Base PK SK C M R) (G : M → S → R) (ks : Keys u PK SK M)
    (A : OracleComp (Source u M S C R K) α) (h : Hist u cap (C × S))
    (c : Seen (Fin u) (Address M C S) K) (own : Address M C S → Option (Fin u))
    (ok : safe P G ks own) (post : α × Hist u cap (C × S) → Bool) :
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
      exact Budget.bounded .laterOther _ _ _ (hnon h) (fun y => ih y h c own ok)
    · exact ih _ h c own ok
    · apply ordinary_bound _ _ _ (.pub _) _ _ (hnon h)
      · intro i _; change publicReason _ ≠ .laterOther; unfold publicReason; split <;> decide
      · intro y c'; exact ih _ h c' own ok
    · change mark (diagnoseTree ((Games.challenge t _ h >>= _).run) c own) ≤ _
      by_cases room : (h.entries t).length < cap
      · rw [Games.challenge,dif_pos room]
        simp only [bind_assoc,pure_bind]
        rw [Budget.avg_diag .laterOther]; simp_rw [Budget.avg_diag .laterOther]
        let b := Budget.allowance (risk P G ks) h - risk P G ks t
        have slot (ct : C × S) : Budget.allowance (risk P G ks) (h.record t ct room) = b := by
          have he := Budget.allowance_record (risk P G ks) h t ct room
          dsimp [b]; linarith
        have hb : 0 ≤ b := (slot (sourceCt P G ks t (Classical.choice ‹Nonempty M›) (Classical.choice ‹Nonempty S›))) ▸
          hnon (h.record t _ room)
        calc
          _ ≤ mean (fun m => mean (fun s => (if exposed P G ks t m s then (1:ℝ) else 0) + b)) := by
            apply mean_le; intro m; apply mean_le; intro s
            let a : Address M C S := (m,sourceCt P G ks t m s)
            by_cases bad : exposed P G ks t m s
            · rw [if_pos bad]
              exact (ENNReal.toReal_mono (by simp) probEvent_le_one).trans (by simpa using hb)
            · rw [if_neg bad,zero_add]
              let tail := fun y : K => markedPlay P G ks (k (a.2,y)) (h.record t a.2 room) >>= fun z => pure (post z)
              have cont (y : K) : mark (diagnoseTree (tail y).run c (Function.update own a (some t))) ≤ b := by
                rw [← slot a.2]
                exact ih _ _ _ _ (set_safe P G ks own ok t m s bad)
              exact challenge_bound (J:=Fin u) t a c own tail b hb cont
          _ = _ := by simp only [mean_add_const]; change risk P G ks t + b = _; dsimp [b]; ring
      · rw [Games.challenge,dif_neg room]
        simpa [diagnoseTree,Budget.mark,hasReason] using hnon h
    · obtain ⟨j,ct⟩ := t
      change mark (diagnoseTree (((if ct ∈ h.entries j then pure (none,h) else do
          let v ← tagged (.decaps j (receive P G ks j ct,ct)); pure (some v,h)) >>= fun z =>
        markedPlay P G ks (k z.1) z.2 >>= fun v => pure (post v)).run) c own) ≤ _
      by_cases denied : ct ∈ h.entries j
      · rw [if_pos denied]; exact ih _ h c own ok
      · rw [if_neg denied]
        simp only [bind_assoc,pure_bind]
        let a : Address M C S := (receive P G ks j ct,ct)
        apply ordinary_bound c own a (.dec j)
          (fun y c' => diagnoseTree ((markedPlay P G ks (k (some y)) h >>= fun z => pure (post z)).run) c' own)
          _ (hnon h)
        · intro i ha
          by_cases eq : j = i
          · simp [classify,eq]
          · exact False.elim ((ok a i ha j eq) rfl)
        · intro y c'; exact ih _ h c' own ok

def keyDraw (P : STU.Base PK SK C M R) : ProbComp (PK × (SK × PK) × M) := do
  let (pk,sk) ← P.keygen
  return (pk,(sk,pk), ← STU.draw M)

/-- Sum of per-user risk bounds, averaged over the actual independent keys
and fallback secrets that Figure 8 draws. -/
def collisionCharge [Fintype PK] [Fintype SK] (P : STU.Base PK SK C M R) (G : M → S → R) (u cap : ℕ) : ℝ :=
  ∑ ks : Keys u PK SK M, (probOutput (STEventTrace.keys (keyDraw P) u) ks).toReal *
    ((cap:ℝ) * ∑ i, (encryptionRisk P G ks i + ((u-1:ℕ):ℝ)/Fintype.card M))

theorem laterOther_risk [Fintype PK] [Fintype SK] (P : STU.Base PK SK C M R)
    (G : M → S → R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) :
    (probEvent (diagnose (marked P G u cap A)) (hasReason .laterOther)).toReal ≤
      ∑ ks : Keys u PK SK M, (probOutput (STEventTrace.keys (keyDraw P) u) ks).toReal *
        ((cap:ℝ) * ∑ i, risk P G ks i) := by
  have keys : markKeys (u:=u) (Salt:=S) (K:=K) P = liftM (keyDraw P) := by
    simp [markKeys,keyDraw,monadLift_bind,monadLift_pure]
  unfold marked diagnose
  rw [keys,STEventTrace.lift_keys,Budget.draw_diag .laterOther,probEvent_bind_eq_tsum,tsum_fintype,ENNReal.toReal_sum (fun _ _ =>
    ENNReal.mul_ne_top probOutput_ne_top probEvent_ne_top)]
  simp only [ENNReal.toReal_mul]
  apply Finset.sum_le_sum; intro ks _
  apply mul_le_mul_of_nonneg_left _ ENNReal.toReal_nonneg
  have h := play_bound P G ks (A fun j => (ks j).1) (Hist.empty : Hist u cap (C×S))
    (fun _ => none) (fun _ => none) (fun _ _ e => by cases e) (fun z => z.1)
  simpa only [Budget.allowance,Hist.empty,List.length_nil,Nat.sub_zero,← Finset.mul_sum] using h

theorem laterOther_bound [Fintype PK] [Fintype SK] (P : STU.Base PK SK C M R)
    (G : M → S → R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) :
    (probEvent (diagnose (marked P G u cap A)) (hasReason .laterOther)).toReal ≤ collisionCharge P G u cap := by
  apply (laterOther_risk P G u cap A).trans
  unfold collisionCharge
  apply Finset.sum_le_sum; intro ks _
  apply mul_le_mul_of_nonneg_left _ ENNReal.toReal_nonneg
  exact mul_le_mul_of_nonneg_left (Finset.sum_le_sum fun i _ => risk_le P G ks i) (by positivity)

/-- One user's own blacklist cannot produce an overlap labelled as a
decapsulation under a different key. The quantitative term reduces to zero. -/
@[simp] theorem collisionCharge_one [Fintype PK] [Fintype SK] (P : STU.Base PK SK C M R)
    (G : M → S → R) (cap : ℕ) : collisionCharge P G 1 cap = 0 := by
  have never (ks : Keys 1 PK SK M) (i : Fin 1) (m : M) (s : S) :
      ¬ keyCollision P G ks i m s := by
    rintro ⟨j,hj,_⟩; exact hj (Subsingleton.elim ..)
  simp [collisionCharge,encryptionRisk,never]


end
end Frodo.Security.UKeySeparation
