import SecurityProofs.Quantum.Tagged.CPABound

namespace Frodo.Security.QuantumTagged.CPA
open QROM Figure5MixtureSecurity
open QuantumParallel.Controlled (Fits)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false

/-- The salted cap makes the five-per-bucket tail at most `|S|⁻²`. -/
theorem salted_tail {n s : ℕ} (pos : 0 < s) (cap : n^2 ≤ s) :
    (n.choose 6 : ℝ)/(s:ℝ)^5 ≤ 1/(s:ℝ)^2 := by
  have ch : n.choose 6 ≤ n^6 := by
    calc
      n.choose 6 ≤ Nat.factorial 6 * n.choose 6 := Nat.le_mul_of_pos_left _ (Nat.factorial_pos _)
      _ = n.descFactorial 6 := (Nat.descFactorial_eq_factorial_mul_choose _ _).symm
      _ ≤ n^6 := Nat.descFactorial_le_pow _ _
  have cs : (n.choose 6 : ℝ) ≤ (s:ℝ)^3 := by
    calc
      _ ≤ (n:ℝ)^6 := by exact_mod_cast ch
      _ = ((n:ℝ)^2)^3 := by ring
      _ ≤ (s:ℝ)^3 := pow_le_pow_left₀ (by positivity) (by exact_mod_cast cap) 3
  have hs : (0:ℝ) < s := by exact_mod_cast pos
  apply (div_le_div_iff₀ (pow_pos hs 5) (pow_pos hs 2)).mpr
  calc
    _ ≤ (s:ℝ)^3*(s:ℝ)^2 := mul_le_mul_of_nonneg_right cs (by positivity)
    _ = _ := by ring

variable {PK M S C R K W : Type} {u cap lanes w : ℕ}
variable [Fintype PK] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype C]
    [Fintype R] [Nonempty R] [Fintype K] [Nonempty K] [Fintype W]

/-- Salted Eq. (4)-style theorem for the key-tagged, front-loaded CPA game.
The birthday term counts all slots, including between users, since G is
untagged. Neither this theorem nor the simulator claims adaptive CCA. -/
theorem theoremtwo_salted_eq4 (keys : PMF (Fin u → PK)) (enc : PK → M → R → C)
    (eg : R → Word w) (ef : K → Word w) (A : Attack PK M S C K W u cap lanes w)
    (dummy : M) (D Q : ℕ) (fit : ∀ pk ct s z, Fits (A.tree pk ct s z) D Q)
    (salted : (u*cap)^2 ≤ Fintype.card S) :
    |game keys enc eg ef A true-game keys enc eg ef A false| ≤
      2*Real.sqrt ((D:ℝ)*(|Hybrid.win (pkeTest keys enc eg ef A dummy true)-
                            Hybrid.win (pkeTest keys enc eg ef A dummy false)|+
        20*(Q:ℝ)/Fintype.card M+1/(Fintype.card S:ℝ)^2)) +
      ((u*cap).choose 2:ℝ)/((Fintype.card M:ℝ)*(Fintype.card S:ℝ)) := by
  apply (theoremtwo_cpa keys enc eg ef A dummy D Q 5 fit).trans
  have h := salted_tail (Fintype.card_pos (α:=S)) salted
  have first : 4*((Q*5:ℕ):ℝ)/(Fintype.card M:ℝ) = 20*(Q:ℝ)/Fintype.card M := by
    push_cast; ring
  have up : blindLoss M S u cap Q 5 ≤ 20*(Q:ℝ)/Fintype.card M+1/(Fintype.card S:ℝ)^2 := by
    unfold blindLoss
    rw [first]
    exact add_le_add le_rfl h
  refine add_le_add (mul_le_mul_of_nonneg_left (Real.sqrt_le_sqrt (mul_le_mul_of_nonneg_left ?_
    (Nat.cast_nonneg D))) (by norm_num : (0:ℝ)≤2)) le_rfl
  simpa only [add_assoc] using add_le_add le_rfl up

end
end Frodo.Security.QuantumTagged.CPA
