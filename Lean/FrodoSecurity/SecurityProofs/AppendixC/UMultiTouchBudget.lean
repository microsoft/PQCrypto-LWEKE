import SecurityProofs.AppendixC.UMultiTouchGame

/-! Shared probability and accounting lemmas for first-overlap certificates.
Each successful challenge consumes the remaining allowance of its own user. -/
namespace Frodo.Security.UMultiTouch.Budget
open Games OracleComp OracleSpec UChallengeGame DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {α β D J K : Type} [DecidableEq D] [DecidableEq J] [SelectableType K]

abbrev mark (r : Reason) (p : ProbComp (Cert D)) := (probEvent p (hasReason r)).toReal

theorem bounded (r : Reason) (d : ProbComp X) (k : X → ProbComp (Cert D)) (b : ℝ)
    (hb : 0 ≤ b) (h : ∀ x, mark r (k x) ≤ b) : mark r (d >>= k) ≤ b := by
  rw [mark,← ENNReal.le_ofReal_iff_toReal_le probEvent_ne_top hb,probEvent_bind_eq_tsum]
  calc
    _ ≤ ∑' x, probOutput d x * ENNReal.ofReal b := ENNReal.tsum_le_tsum
      (fun x => mul_le_mul_left' ((ENNReal.le_ofReal_iff_toReal_le probEvent_ne_top hb).mpr (h x)) _)
    _ = (∑' x, probOutput d x) * ENNReal.ofReal b := ENNReal.tsum_mul_right
    _ ≤ _ := mul_le_of_le_one_left' tsum_probOutput_le_one

theorem draw_diag (r : Reason) (d : ProbComp X) (f : X → Prog J D K α) (c : Seen J D K) (own : D → Option J) :
    probEvent (diagnoseTree (((liftM d : Prog J D K X) >>= f).run) c own) (hasReason r) =
      probEvent (d >>= fun x => diagnoseTree (f x).run c own) (hasReason r) := by
  induction d using OracleComp.inductionOn with
  | pure => simp
  | failure => simp [diagnoseTree,hasReason]
  | query_bind n t k ih =>
    change probEvent ((liftM (query (spec:=unifSpec) n t) : ProbComp _) >>= fun y =>
      diagnoseTree (((liftM (k y) : Prog J D K X) >>= f).run) c own) _ = _
    rw [bind_assoc,probEvent_bind_eq_tsum,probEvent_bind_eq_tsum]
    simp only [ih]

theorem avg_diag (r : Reason) [Fintype X] [Nonempty X] (f : X → Prog J D K α) (c : Seen J D K) (own : D → Option J) :
    mark r (diagnoseTree (((liftM (STU.draw X) : Prog J D K X) >>= f).run) c own) =
      mean (fun x => mark r (diagnoseTree (f x).run c own)) := by
  rw [mark,draw_diag,probEvent_bind_eq_tsum,tsum_fintype,ENNReal.toReal_sum (fun _ _ => ENNReal.mul_ne_top probOutput_ne_top probEvent_ne_top)]
  simp [mean,STU.draw,Games.uniform,ENNReal.toReal_mul,← Finset.mul_sum,div_eq_mul_inv,mul_comm]

def allowance (w : Fin u → ℝ) (h : Hist u cap T) : ℝ :=
  ∑ j, ((cap - (h.entries j).length : ℕ) : ℝ) * w j

theorem allowance_nonneg (w : Fin u → ℝ) (h : Hist u cap T) (hw : ∀ i, 0 ≤ w i) :
    0 ≤ allowance w h := Finset.sum_nonneg fun j _ => mul_nonneg (by positivity) (hw j)

theorem allowance_record (w : Fin u → ℝ) (h : Hist u cap T) (i : Fin u) (t : T)
    (room : (h.entries i).length < cap) :
    allowance w h = w i + allowance w (h.record i t room) := by
  unfold allowance
  have unit : (∑ j : Fin u, if j = i then w j else 0) = w i := by simp
  rw [←unit,← Finset.sum_add_distrib]
  apply Finset.sum_congr rfl
  intro j _
  by_cases eq : j = i
  · subst j
    simp only [if_pos rfl,Hist.record_self,List.length_cons]
    have ct : cap - (h.entries i).length = (cap - ((h.entries i).length + 1)) + 1 := by omega
    rw [ct,Nat.cast_add,Nat.cast_one]; simp; ring
  · simp [eq,Ne.symm eq,Hist.record_other]

end
end Frodo.Security.UMultiTouch.Budget
