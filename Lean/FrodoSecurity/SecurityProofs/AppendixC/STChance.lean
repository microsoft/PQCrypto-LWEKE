import SecurityProofs.Shared.DeferredSampling

/-! Random-message baseline in the dummy-message branch of the OW-to-IND reduction.
The transcript can fail or choose its target user and guess adaptively. The tape is
independent of that transcript. Each possible output guesses in one user's row. -/
namespace Frodo.Security.STChance
open OracleComp OracleSpec DeferredSampling
open scoped Classical ENNReal

noncomputable section
abbrev Tape (u c : ℕ) (M : Type) := Fin u → Fin c → M

def hit [DecidableEq M] (tab : Tape u c M) (j : Fin u) (m : M) (counts : Fin u → ℕ) : Bool :=
  decide (∃ q : Fin c, q.val < counts j ∧ tab j q = m)

private def change (e : M ≃ M) : Tape u c M ≃ Tape u c M where
  toFun t i k := e (t i k)
  invFun t i k := e.symm (t i k)
  left_inv _ := by ext; simp
  right_inv _ := by ext; simp

private def score [DecidableEq M] (t : Tape u c M) (j : Fin u) (m : M) (cs : Fin u → ℕ) : ℝ :=
  if hit t j m cs then 1 else 0

theorem fixed_row [Fintype M] [Nonempty M] [DecidableEq M]
    (j : Fin u) (m : M) (cs : Fin u → ℕ) :
    mean (fun t : Tape u c M => score t j m cs) ≤ (c : ℝ) / Fintype.card M := by
  classical
  let f := fun (t : Tape u c M) (x : M) => score t j x cs
  have same (x : M) : mean (fun t => f t m) = mean (fun t => f t x) := by
    let e := change (u:=u) (c:=c) (Equiv.swap m x)
    have H (t : Tape u c M) : f (e t) x = f t m := by
      have h : (∃ q : Fin c, q.val < cs j ∧ (e t) j q = x) ↔
        (∃ q : Fin c, q.val < cs j ∧ t j q = m) := by
        apply exists_congr
        intro q
        apply and_congr_right
        intro _
        change Equiv.swap m x (t j q) = x ↔ _
        rw [← (Equiv.swap m x).injective.eq_iff (a:=t j q) (b:=m), Equiv.swap_apply_left]
      simp only [f, score, hit, decide_eq_true_eq]
      by_cases hp : ∃ q : Fin c, q.val < cs j ∧ t j q = m
      · rw [if_pos (h.mpr hp), if_pos hp]
      · rw [if_neg (fun h' => hp (h.mp h')), if_neg hp]
    unfold mean
    simpa only [H] using congrArg (fun a : ℝ => a / Fintype.card (Tape u c M))
      (e.sum_comp (fun t => f t x))
  calc
    _ = mean (fun x => mean (fun t => f t x)) := by
      simpa only [← same] using (mean_const (X:=M) (mean (fun t => f t m))).symm
    _ = mean (fun t => mean (fun x => f t x)) := mean_comm _
    _ ≤ mean (fun _ : Tape u c M => (c:ℝ) / Fintype.card M) := by
      apply mean_le
      intro t
      unfold mean
      apply div_le_div_of_nonneg_right _ (Nat.cast_nonneg _)
      let xs := Finset.univ.image (t j)
      have bound : xs.card ≤ c := by simpa [xs] using (Finset.card_image_le
        (s:= (Finset.univ : Finset (Fin c))) (f:=t j))
      calc
        _ ≤ ∑ x : M, if x ∈ xs then (1:ℝ) else 0 := by
          apply Finset.sum_le_sum
          intro x _
          by_cases h : ∃ q : Fin c, q.val < cs j ∧ t j q = x
          · obtain ⟨q,hq,hx⟩ := h
            have hh : ∃ q : Fin c, q.val < cs j ∧ t j q = x := ⟨q,hq,hx⟩
            have mem : x ∈ xs := Finset.mem_image.mpr ⟨q,Finset.mem_univ _,hx⟩
            simp [f, score, hit, hh, mem]
          · simp [f, score, hit, h]; split <;> norm_num
        _ = (xs.card : ℝ) := by simp
        _ ≤ _ := by exact_mod_cast bound
    _ = _ := mean_const _

/-- Independent experiments can exchange sample order, including when either fails. -/
theorem output_comm (p : ProbComp X) (r : ProbComp Y) (f : X → Y → ProbComp Z) (z : Z) :
    probOutput (p >>= fun x => r >>= fun y => f x y) z =
    probOutput (r >>= fun y => p >>= fun x => f x y) z := by
  simp only [probOutput_bind_eq_tsum, ← ENNReal.tsum_mul_left, ← mul_assoc]
  rw [ENNReal.tsum_comm]
  simp only [mul_comm (probOutput p _) (probOutput r _)]

theorem bounded_continuation (p : ProbComp X) (f : X → ProbComp Bool) (b : ℝ)
    (hb : 0 ≤ b) (h : ∀ x, (probOutput (f x) true).toReal ≤ b) :
    (probOutput (p >>= f) true).toReal ≤ b := by
  rw [← ENNReal.le_ofReal_iff_toReal_le probOutput_ne_top hb, probOutput_bind_eq_tsum]
  calc
    _ ≤ ∑' x, probOutput p x * ENNReal.ofReal b := ENNReal.tsum_le_tsum
      (fun x => mul_le_mul_left' ((ENNReal.le_ofReal_iff_toReal_le probOutput_ne_top hb).mpr (h x)) _)
    _ = (∑' x, probOutput p x) * ENNReal.ofReal b := ENNReal.tsum_mul_right
    _ ≤ _ := mul_le_of_le_one_left' tsum_probOutput_le_one

/-- The guess, chosen user and adaptively determined row lengths are arbitrary
functions of one independent transcript. Uniformly sampling the master tape
before the transcript gives the same bound. -/
theorem independent_transcript [Fintype M] [Nonempty M] [DecidableEq M]
    [SelectableType (Tape u c M)] (transcript : ProbComp X) (user : X → Fin u)
    (guess : X → M) (counts : X → Fin u → ℕ) :
    (probOutput (do
      let tab ← $ᵗ (Tape u c M)
      let x ← transcript
      return hit tab (user x) (guess x) (counts x)) true).toReal ≤ (c:ℝ)/Fintype.card M := by
  rw [output_comm]
  apply bounded_continuation _ _ _ (by positivity)
  intro x
  rw [uniform_then]
  convert fixed_row (c:=c) (user x) (guess x) (counts x) using 1
  congr 1
  funext t
  simp only [score, probOutput_pure]
  cases h : hit t (user x) (guess x) (counts x) <;> simp

end
end Frodo.Security.STChance
