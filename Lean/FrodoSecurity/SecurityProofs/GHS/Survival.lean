import SecurityProofs.AppendixC.UCandidateSelectRisk

/-! Conditional on both hash tables and all keys, a fresh challenge to
user j fails with a fixed probability r j. Giving each user all remaining
challenges bounds the probability of any error for every adaptive schedule. -/
namespace Frodo.Security.GHS.Survival
open Games OracleComp UChallengeGame UCandidateLog UKeySeparation DeferredSampling
open UCandidateSelect
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 600000

variable {PK SK M C S R K α X : Type} {u cap : ℕ}

private theorem le_const [Fintype X] [Nonempty X] (f : X → ℝ) (b : ℝ) (h : ∀ x, f x ≤ b) :
    mean f ≤ b := (mean_le _ _ h).trans_eq (mean_const b)

private theorem mean_mul [Fintype X] (f : X → ℝ) (b : ℝ) :
    mean (fun x => f x * b) = mean f * b := by
  simp only [mean, ← Finset.sum_mul, div_mul_eq_mul_div]

private abbrev mass (d : ProbComp X) (E : X → Prop) := (probEvent d E).toReal

private theorem avg [Fintype X] [Nonempty X] [SelectableType X]
    (f : X → ProbComp α) (E : α → Prop) :
    mass (($ᵗ X) >>= f) E = mean (fun y => mass (f y) E) := by
  rw [mass,probEvent_bind_eq_tsum,tsum_fintype,ENNReal.toReal_sum (fun _ _ =>
    ENNReal.mul_ne_top probOutput_ne_top probEvent_ne_top)]
  unfold mean
  rw [Finset.sum_div]
  apply Finset.sum_congr rfl
  intro y _
  simp [ENNReal.toReal_mul,div_eq_mul_inv,mul_comm,mass]

private theorem avg_finite [Fintype X] [Nonempty X] (f : X → ProbComp α) (E : α → Prop) :
    mass (STU.draw X >>= f) E = mean (fun y => mass (f y) E) := by
  let := STChallenge.finiteSampler X
  exact avg f E

variable [DecidableEq M] [DecidableEq C] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]

theorem risk_mem (P : STU.Base PK SK C M R) (G : M → S → R) (ks : Keys u PK SK M)
    (j : Fin u) : UIncorrect.risk P G ks j ∈ Set.Icc (0:ℝ) 1 := by
  unfold UIncorrect.risk
  constructor
  · refine (mean_const (X:=M) 0).symm.trans_le (mean_le _ _ fun m => ?_)
    refine (mean_const (X:=S) 0).symm.trans_le (mean_le _ _ fun s => ?_)
    split <;> norm_num
  · apply le_const; intro m; apply le_const; intro s
    split <;> norm_num

private def survival (r : Fin u → ℝ) (h : Hist u cap X) :=
  ∏ j, (1 - r j) ^ (cap - (h.entries j).length)

/-- Survival after consuming one more slot, independent of the ciphertext. -/
private def remaining (r : Fin u → ℝ) (h : Hist u cap X) (i : Fin u) :=
  ∏ j, (1 - r j) ^ (cap - ((h.entries j).length + if j = i then 1 else 0))

private theorem record (r : Fin u → ℝ) (h : Hist u cap X) (i : Fin u) (a : X)
    (room : (h.entries i).length < cap) :
    survival r (h.record i a room) = remaining r h i := by
  unfold survival remaining
  apply Finset.prod_congr rfl
  intro j _
  by_cases eq : j = i
  · subst j; simp
  · simp [eq]

private theorem step (r : Fin u → ℝ) (h : Hist u cap X) (i : Fin u)
    (room : (h.entries i).length < cap) :
    survival r h = remaining r h i * (1 - r i) := by
  have single : (∏ j, if j = i then 1 - r j else 1) = 1 - r i := by simp
  unfold survival remaining
  rw [← single, ← Finset.prod_mul_distrib]
  apply Finset.prod_congr rfl
  intro j _
  by_cases eq : j = i
  · subst j
    rw [ite_eq_left rfl, ite_eq_left rfl, ← pow_succ]
    exact congrArg (fun n : ℕ => (1 - r i)^n) (by omega)
  · simp [eq]

variable [Fintype K] [Nonempty K] [SelectableType K]

private theorem trace_aux (P : STU.Base PK SK C M R) (G : M × S → R) (F : Address M C S → K)
    (ks : Keys u PK SK M) (A : OracleComp (Source u M S C R K) α)
    (h : Hist u cap (Address M C S)) (xs : List (Address M C S))
    (ok : ¬ ∃ j, bad (decoder P G ks j) j h) :
    mass (trace P G F ks A h xs) (fun z => ∃ j, bad (decoder P G ks j) j z.2) ≤
      1 - survival (UIncorrect.risk P (fun m s => G (m,s)) ks) h := by
  let r := UIncorrect.risk P (fun m s => G (m,s)) ks
  let E := fun z : Output u cap M C S => ∃ j, bad (decoder P G ks j) j z.2
  have stop (h : Hist u cap (Address M C S)) (xs : List (Address M C S))
      (good : ¬ ∃ j, bad (decoder P G ks j) j h) :
      mass (pure (xs,h) : ProbComp _) E ≤ 1 - survival r h := by
    simp only [mass,probEvent_pure,E,ite_eq_right good,ENNReal.toReal_zero]
    refine sub_nonneg.mpr (Finset.prod_le_one₀ (fun j _ => ?_) (fun j _ => ?_))
    · exact pow_nonneg (sub_nonneg.mpr (risk_mem P _ ks j).2) _
    · exact pow_le_one₀ (sub_nonneg.mpr (risk_mem P _ ks j).2)
        (sub_le_self _ (risk_mem P _ ks j).1)
  induction A using OracleComp.inductionOn generalizing xs h with
  | pure | failure => exact stop h xs ok
  | query_bind i x k ih =>
    rcases i with (n|(⟨⟩|⟨⟩)) | (⟨⟩|⟨⟩)
    · cases x
      change mass (($ᵗ Fin (n+1)) >>= fun y => trace P G F ks (k y) h xs) E ≤ _
      rw [avg]
      exact le_const _ _ fun y => ih y h xs ok
    · exact ih (G x) h xs ok
    · exact ih (F x) h (x::xs) ok
    · change mass (if room : (h.entries x).length < cap then _ else _) E ≤ 1 - survival r h
      split
      next room =>
        let a := fun m s => (m,sourceCt P (fun m s => G (m,s)) ks x m s)
        let b := remaining r h x
        change mass (STU.draw M >>= fun m => STU.draw S >>= fun s => ($ᵗ K) >>= fun y =>
          trace P G F ks (k ((a m s).2,y)) (h.record x (a m s) room) xs) E ≤ _
        simp_rw [avg_finite,avg]
        calc
          _ ≤ mean (fun m => mean (fun s =>
              (if UIncorrect.valid P (fun m s => G (m,s)) ks (a m s) x then (0:ℝ) else 1)
                * b + (1 - b))) := by
            apply mean_le; intro m; apply mean_le; intro s
            by_cases correct : UIncorrect.valid P (fun m s => G (m,s)) ks (a m s) x
            · rw [ite_eq_left correct,zero_mul,zero_add]
              have clean : ¬ ∃ j, bad (decoder P G ks j) j (h.record x (a m s) room) := by
                rintro ⟨j,v,mem,wrong⟩
                by_cases eq : j = x
                · subst j
                  rw [Hist.record_self,List.mem_cons] at mem
                  rcases mem with rfl|before
                  · exact wrong correct
                  · exact ok ⟨x,_,before,wrong⟩
                · rw [Hist.record_other h j x _ room eq] at mem
                  exact ok ⟨j,_,mem,wrong⟩
              apply le_const
              intro y
              exact (ih ((a m s).2,y) _ xs clean).trans_eq
                (congrArg (fun z => 1 - z) (record r h x (a m s) room))
            · rw [ite_eq_right correct,one_mul,add_sub_cancel]
              apply le_const
              intro y
              exact (ENNReal.toReal_mono ENNReal.one_ne_top probEvent_le_one).trans_eq ENNReal.toReal_one
          _ = 1 - survival r h := by
            simp only [mean_add_const,mean_mul,step r h x room]
            change r x * b + (1 - b) = 1 - b * (1 - r x)
            ring
      next => exact stop h xs ok
    · obtain ⟨i,ct⟩ := x
      change mass (if ct ∈ (h.entries i).map Prod.snd then _ else _) E ≤ _
      split <;> exact ih _ h xs ok

/-- Honest failures over the entire adaptive transcript are bounded by
the failure probability for a full set of challenge slots at each user. -/
theorem trace_bound (P : STU.Base PK SK C M R) (G : M × S → R) (F : Address M C S → K)
    (ks : Keys u PK SK M) (cap : ℕ) (A : OracleComp (Source u M S C R K) α) :
    (probEvent (trace P G F ks A (Hist.empty (limit:=cap)) [])
      (fun z => ∃ j, bad (decoder P G ks j) j z.2)).toReal ≤
      1 - ∏ j, (1 - UIncorrect.risk P (fun m s => G (m,s)) ks j)^cap := by
  simpa only [survival, Hist.empty, List.length_nil, Nat.sub_zero] using
    trace_aux P G F ks A (Hist.empty (limit:=cap)) [] (by simp [bad,Hist.empty])

end
end Frodo.Security.GHS.Survival
