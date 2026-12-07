import SecurityProofs.AppendixC.UCandidateAverage
import SecurityProofs.AppendixC.UCandidateSelect

/-! The target's honest decryption failures are charged in the original
completed transcript, before replacing the shared final-hash table. -/
namespace Frodo.Security.UCandidateSelect
open Games OracleSpec OracleComp UChallengeGame UCandidateLog UKeySeparation DeferredSampling UCCAAverage
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK M C S R K α : Type} [DecidableEq M] [DecidableEq C] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype K] [Nonempty K] [SelectableType K]

abbrev decoder (P : STU.Base PK SK C M R) (G : M × S → R) (ks : Keys u PK SK M) (j : Fin u) :=
  STU.checked P (fun m s => G (m,s)) (ks j).2.1.2 (ks j).2.1.1

private abbrev mass (d : ProbComp X) (E : X → Prop) := (probEvent d E).toReal

private theorem avg_draw {V : Type} [Fintype V] [Nonempty V] [SelectableType V]
    (f : V → ProbComp X) (E : X → Prop) :
    mass (($ᵗ V) >>= f) E = mean (fun y => mass (f y) E) := by
  rw [mass,probEvent_bind_eq_tsum,tsum_fintype,ENNReal.toReal_sum (fun _ _ =>
    ENNReal.mul_ne_top probOutput_ne_top probEvent_ne_top)]
  unfold mean
  rw [Finset.sum_div]
  apply Finset.sum_congr rfl
  intro y _
  simp [ENNReal.toReal_mul,div_eq_mul_inv,mul_comm,mass]

private theorem avg_finite {V : Type} [Fintype V] [Nonempty V]
    (f : V → ProbComp X) (E : X → Prop) :
    mass (STU.draw V >>= f) E = mean (fun y => mass (f y) E) := by
  letI := STChallenge.finiteSampler V
  exact avg_draw f E

private theorem le_const {V : Type} [Fintype V] [Nonempty V] (f : V → ℝ) (b : ℝ) (h : ∀ v, f v ≤ b) :
    mean f ≤ b := (mean_le _ _ h).trans_eq (mean_const b)

private theorem target_trace (P : STU.Base PK SK C M R) (G : M × S → R) (F : Address M C S → K)
    (ks : Keys u PK SK M) (j : Fin u) (A : OracleComp (Source u M S C R K) α)
    (h : Hist u cap (Address M C S)) (xs : List (Address M C S))
    (ok : ¬ bad (decoder P G ks j) j h) :
    mass (trace P G F ks A h xs) (fun z => bad (decoder P G ks j) j z.2) ≤
      ((cap - (h.entries j).length : ℕ):ℝ) * UIncorrect.risk P (fun m s => G (m,s)) ks j := by
  let risk := UIncorrect.risk P (fun m s => G (m,s)) ks j
  have hr : 0 ≤ risk := by
    unfold risk UIncorrect.risk mean
    apply div_nonneg _ (by positivity)
    apply Finset.sum_nonneg; intro m _
    apply div_nonneg _ (by positivity)
    apply Finset.sum_nonneg; intro s _
    split <;> norm_num
  let E := fun z : Output u cap M C S => bad (decoder P G ks j) j z.2
  induction A using OracleComp.inductionOn generalizing xs h with
  | pure | failure =>
    change mass (pure (xs,h) : ProbComp _) E ≤ _
    simp only [mass,probEvent_pure,E,if_neg ok,ENNReal.toReal_zero]
    exact mul_nonneg (by positivity) hr
  | query_bind i x k ih =>
    rcases i with (n|(⟨⟩|⟨⟩)) | (⟨⟩|⟨⟩)
    · cases x
      change mass (($ᵗ Fin (n+1)) >>= fun y => trace P G F ks (k y) h xs) E ≤ _
      rw [avg_draw]; exact le_const _ _ fun y => ih y h xs ok
    · exact ih (G x) h xs ok
    · exact ih (F x) h (x::xs) ok
    · change mass (if room : (h.entries x).length < cap then _ else _) E ≤ _
      split
      next room =>
        let a := fun m s => (m,sourceCt P (fun m s => G (m,s)) ks x m s)
        change mass (STU.draw M >>= fun m => STU.draw S >>= fun s => ($ᵗ K) >>= fun y =>
          trace P G F ks (k ((a m s).2,y)) (h.record x (a m s) room) xs) E ≤ _
        simp_rw [avg_finite,avg_draw]
        by_cases same : x = j
        · subst x
          let b := ((cap - ((h.entries j).length+1) : ℕ):ℝ) * risk
          have hb : 0 ≤ b := mul_nonneg (by positivity) hr
          have step : ((cap-(h.entries j).length : ℕ):ℝ)*risk = risk + b := by
            have e : cap-(h.entries j).length = (cap - ((h.entries j).length+1)) + 1 := by omega
            rw [e,Nat.cast_add,Nat.cast_one]; dsimp [b]; ring
          rw [step]
          calc
            _ ≤ mean (fun m => mean (fun s =>
              (if UIncorrect.valid P (fun m s => G (m,s)) ks (a m s) j then (0:ℝ) else 1) + b)) := by
              apply mean_le; intro m; apply mean_le; intro s
              by_cases correct : UIncorrect.valid P (fun m s => G (m,s)) ks (a m s) j
              · rw [if_pos correct,zero_add]
                have clean : ¬ bad (decoder P G ks j) j (h.record j (a m s) room) := by
                  rintro ⟨v,mem,wrong⟩
                  rw [Hist.record_self,List.mem_cons] at mem
                  rcases mem with rfl|before
                  · exact wrong correct
                  · exact ok ⟨_,before,wrong⟩
                exact le_const _ _ (fun y => by simpa [b,risk] using ih ((a m s).2,y) _ xs clean)
              · rw [if_neg correct]
                apply le_const; intro y
                exact (ENNReal.toReal_mono (by simp) probEvent_le_one).trans (by simpa using hb)
            _ = _ := by simp only [URepeated.mean_plus]; rfl
        · apply le_const; intro m; apply le_const; intro s; apply le_const; intro y
          have eq : (h.record x (a m s) room).entries j = h.entries j := Hist.record_other h j x _ room (Ne.symm same)
          have clean : ¬ bad (decoder P G ks j) j (h.record x (a m s) room) :=
            by simpa only [bad,eq] using ok
          simpa only [eq] using ih ((a m s).2,y) _ xs clean
      next =>
        change mass (pure (xs,h) : ProbComp _) E ≤ _
        simp only [mass,probEvent_pure,E,if_neg ok,ENNReal.toReal_zero]
        exact mul_nonneg (by positivity) hr
    · obtain ⟨i,ct⟩ := x
      change mass (if ct ∈ (h.entries i).map Prod.snd then _ else _) E ≤ _
      split <;> exact ih _ h xs ok

variable [Fintype PK] [Fintype SK] [Fintype C] [Fintype R] [Nonempty R]

/-- The target decoder inside a raw execution depends on its sampled keys. -/
def rawScore (P : STU.Base PK SK C M R) (G : M × S → R) (F : Address M C S → K) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool)
    (E : Keys u PK SK M → Output u cap M C S → Prop) : ℝ :=
  expect (STEventTrace.keys (keyDraw P) u) (fun ks =>
    (probEvent (trace P G F ks (A fun j => (ks j).1) Hist.empty []) (E ks)).toReal)

private theorem bad_fixed (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (G : M × S → R) (F : Address M C S → K) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (j : Fin u) :
    rawScore P G F u cap A (fun ks z => bad (decoder P G ks j) j z.2) ≤
      (cap:ℝ)*expect P.keygen (fun k => mean fun m => mean fun s => UCCAError.error P G k m s) := by
  rw [← UIncorrect.single_risk P total G j]
  let d := STEventTrace.keys (keyDraw P) u
  calc
    _ ≤ expect d (fun ks => (cap:ℝ) * UIncorrect.risk P (fun m s => G (m,s)) ks j) := by
      apply UCandidateAverage.expect_le
      intro ks
      have h := target_trace P G F ks j (A fun i => (ks i).1) (Hist.empty (limit:=cap)) []
        (by simp [bad,Hist.empty])
      simpa only [Hist.empty,Nat.sub_zero,List.length_nil] using h
    _ = _ := by simp only [expect,Finset.mul_sum]; congr 1; funext ks; ring

/-- In a fully adaptive raw transcript, the chance that any honest challenge
to one fixed target decrypts incorrectly is at most cap times the expected
worst-message failure of one base key. -/
theorem bad_raw_bound (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u cap : ℕ) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (j : Fin u) :
    mean (fun G : M × S → R => mean (fun F : Address M C S → K =>
      rawScore P G F u cap A (fun ks z => bad (decoder P G ks j) j z.2))) ≤
      (cap:ℝ)*(STSecret.oneKeyFailure P total).toReal := by
  let w := fun G : M × S → R => expect P.keygen (fun k => mean fun m => mean fun s => UCCAError.error P G k m s)
  calc
    _ ≤ mean (fun G => (cap:ℝ) * w G) := by
      apply mean_le; intro G; exact le_const _ _ (fun F => bad_fixed P total G F u cap A j)
    _ = (cap:ℝ)*mean w := by simp only [mean,← Finset.mul_sum,mul_div_assoc]
    _ ≤ _ := mul_le_mul_of_nonneg_left (UCCAError.bound (S:=S) P total) (by positivity)

private theorem logged_found (P : STU.Base PK SK C M R) (G : M × S → R) (F : Address M C S → K)
    (u cap : ℕ) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (j : Fin u) :
    (probEvent (logged P G F u cap A) (found j)).toReal = rawScore P G F u cap A (fun _ => found j) := by
  simp only [logged,rawScore,expect,probEvent_bind_eq_tsum,tsum_fintype,ENNReal.toReal_sum
    (fun _ _ => ENNReal.mul_ne_top probOutput_ne_top probEvent_ne_top),ENNReal.toReal_mul]

/-- The completed raw matching event reduces to the first accepted public
candidate plus a target-local correctness loss. No public query is guessed. -/
theorem target_found_bound (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (u cap : ℕ) (A : (Fin u → PK) → OracleComp (Source u M S C R K) Bool) (dummy : M) (j : Fin u) :
    mean (fun G : M × S → R => mean (fun F : Address M C S → K =>
      (probEvent (logged P G F u cap A) (found j)).toReal)) ≤
      mean (fun G : M × S → R => mean (fun F : Address M C S → K =>
        rawScore P G F u cap A (fun ks => recovered dummy (decoder P G ks j) j))) +
      (cap:ℝ)*(STSecret.oneKeyFailure P total).toReal := by
  let win := fun (G : M × S → R) (F : Address M C S → K) =>
    rawScore P G F u cap A (fun ks => recovered dummy (decoder P G ks j) j)
  let err := fun (G : M × S → R) (F : Address M C S → K) =>
    rawScore P G F u cap A (fun ks z => bad (decoder P G ks j) j z.2)
  calc
    _ ≤ mean (fun G => mean fun F => win G F + err G F) := by
      apply mean_le; intro G; apply mean_le; intro F
      rw [logged_found]
      change _ ≤ expect _ _ + expect _ _
      simp only [expect,← Finset.sum_add_distrib,← mul_add,rawScore]
      apply Finset.sum_le_sum
      intro ks _
      apply mul_le_mul_of_nonneg_left _ ENNReal.toReal_nonneg
      apply (found_le_won_bad _ (decoder P G ks j) j).trans
      apply add_le_add_left
      exact ENNReal.toReal_mono probEvent_ne_top (probEvent_mono (fun z _ h => won_recovered dummy _ _ z h))
    _ = mean (fun G => mean (win G)) + mean (fun G => mean (err G)) := by simp only [mean_add]
    _ ≤ _ := add_le_add_right (bad_raw_bound P total u cap A j) _

end
end Frodo.Security.UCandidateSelect
