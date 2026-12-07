import SecurityProofs.Quantum.ExtractSoundness

/-! Measured verification and extraction repeated after arbitrary intervening
unitaries, with the target, ordering and next operation chosen from the public
transcript. The experiment stops on the first verified input lacking a match. -/
namespace Frodo.Security.QuantumExtract
open scoped Classical
noncomputable section
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]
set_option linter.unusedSectionVars false
set_option maxHeartbeats 350000
set_option maxRecDepth 4000

private def selectCell (P : Option Y → Bool) (b : Bool) (v : Cell Y) : Cell Y :=
  (WithLp.equiv 2 _).symm fun o => if P o = b then v o else 0

private theorem select_total (P : Option Y → Bool) (v : Cell Y) :
    ∑ b : Bool, ‖selectCell P b v‖^2 = ‖v‖^2 := by
  simp only [PiLp.norm_sq_eq_of_L2 (fun _ : Option Y => ℂ)]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl
  intro o _
  cases e : P o <;> simp [selectCell,Fintype.sum_bool,e]

private def checked (S : Finset Y) (ok : Bool) (v : Cell Y) :=
  decompress Y (selectCell (fun o => decide (inFiber S o)) ok (decompress Y v))

private def missing (S : X → Finset Y) (l : Block X Y) (miss : Bool) (v : Cell Y) :=
  selectCell (fun o => decide (extraction S (table l o) = none)) miss v

private theorem checked_true (S : Finset Y) (v : Cell Y) : checked S true v = verifyCell S v := by
  apply congrArg (decompress Y)
  ext o
  cases o with
  | none => simp [selectCell,project,inFiber]
  | some y => by_cases h : y ∈ S <;> simp [selectCell,project,inFiber,h]

private theorem missing_true (S : X → Finset Y) (l : Block X Y) (v : Cell Y) :
    missing S l true v = missCell S l v := by
  ext o
  simp [missing,selectCell,missCell]

private theorem check_total (S : Finset Y) (v : Cell Y) :
    ∑ b : Bool, ‖checked S b v‖^2 = ‖v‖^2 := by
  simp only [checked,LinearIsometryEquiv.norm_map,select_total]

/-- The two bits record successful verification and an empty database search. -/
abbrev Verdict := Bool × Bool

private def measuredCell (order : CheckOrder) (S : X → Finset Y) (l : Block X Y) (o : Verdict) (v : Cell Y) :=
  match order with
  | .verifyFirst => missing S l o.2 (checked (S l.1) o.1 v)
  | .extractFirst => checked (S l.1) o.1 (missing S l o.2 v)

private theorem cell_total (order : CheckOrder) (S : X → Finset Y) (l : Block X Y) (v : Cell Y) :
    ∑ o : Verdict, ‖measuredCell order S l o v‖^2 = ‖v‖^2 := by
  rw [Fintype.sum_prod_type]
  cases order with
  | verifyFirst => simp only [measuredCell,missing,select_total,check_total]
  | extractFirst => rw [Finset.sum_comm]; simp only [measuredCell,check_total,missing,select_total]

def measured (order : CheckOrder) (S : Z → X → Finset Y) (o : Verdict) (v : VerificationWorld X Y Z) :
    VerificationWorld X Y Z :=
  (WithLp.equiv 2 _).symm fun l => (WithLp.equiv 2 _).symm fun z => measuredCell order (S z) l o (v l z)

theorem measured_total (order : CheckOrder) (S : Z → X → Finset Y) (v : VerificationWorld X Y Z) :
    ∑ o : Verdict, ‖measured order S o v‖^2 = ‖v‖^2 := by
  simp only [PiLp.norm_sq_eq_of_L2 (fun _ : Block X Y => Joint Y Z),PiLp.norm_sq_eq_of_L2 (fun _ : Z => Cell Y)]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl
  intro l _
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl
  intro z _
  exact cell_total order (S z) l (v l z)

theorem measured_fail (order : CheckOrder) (S : Z → X → Finset Y) (v : VerificationWorld X Y Z) :
    measured order S (true,true) v = failedCheck order S v := by
  ext l z
  cases order <;> simp [measured,measuredCell,failedCheck,checked_true,missing_true]

structure CheckRound (X Y Z : Type) [LinearOrder X] [Fintype X] [Fintype Y] [Fintype Z] where
  advance : VerificationWorld X Y Z ≃ₗᵢ[ℂ] VerificationWorld X Y Z
  order : CheckOrder
  fiber : Z → X → Finset Y

private theorem round_fail (r : CheckRound X Y Z) (ε : ℝ)
    (cap : ∀ z x, (r.fiber z x).card/(Fintype.card Y:ℝ) ≤ ε) (v : VerificationWorld X Y Z) :
    ‖measured r.order r.fiber (true,true) (r.advance v)‖^2 ≤ 2*ε*‖v‖^2 := by
  rw [measured_fail (X:=X) (Y:=Y) (Z:=Z)]
  exact (verification_failure (X:=X) (Y:=Y) (Z:=Z) r.order r.fiber ε cap (r.advance v)).trans_eq
    (congrArg (fun t : ℝ => 2*ε*t^2) (r.advance.norm_map v))

private theorem round_total (r : CheckRound X Y Z) (v : VerificationWorld X Y Z) :
    ∑ o : Verdict, ‖measured r.order r.fiber o (r.advance v)‖^2 = ‖v‖^2 :=
  (measured_total (X:=X) (Y:=Y) (Z:=Z) r.order r.fiber (r.advance v)).trans
    (congrArg (fun t : ℝ => t^2) (r.advance.norm_map v))

def missedMass (next : List Verdict → CheckRound X Y Z) : ℕ → List Verdict → VerificationWorld X Y Z → ℝ
  | 0, _, _ => 0
  | n+1, history, v =>
    let r := next history
    let w := fun o => measured r.order r.fiber o (r.advance v)
    ‖w (true,true)‖^2 +
      ∑ o : Verdict, if o=(true,true) then 0 else missedMass next n (o::history) (w o)

/-- Adaptive union bound on the first missed match in the actual binary
measurement tree, with both choices of measurement order on every path. -/
theorem adaptive_verification (next : List Verdict → CheckRound X Y Z) (ε : ℝ) (hn : 0 ≤ ε)
    (cap : ∀ h z x, ((next h).fiber z x).card/(Fintype.card Y:ℝ) ≤ ε)
    (n : ℕ) (history : List Verdict) (v : VerificationWorld X Y Z) :
    missedMass next n history v ≤ n*(2*ε)*‖v‖^2 := by
  induction n generalizing history v with
  | zero => simp [missedMass]
  | succ n ih =>
    let r := next history
    let w := fun o => measured r.order r.fiber o (r.advance v)
    change ‖w (true,true)‖^2 + _ ≤ _
    have one : ‖w (true,true)‖^2 ≤ 2*ε*‖v‖^2 :=
      round_fail (X:=X) (Y:=Y) (Z:=Z) r ε (cap history) v
    have all : ∑ o : Verdict, ‖w o‖^2 = ‖v‖^2 := round_total (X:=X) (Y:=Y) (Z:=Z) r v
    have more : (∑ o : Verdict, if o=(true,true) then 0 else missedMass next n (o::history) (w o)) ≤
        (n:ℝ)*(2*ε)*‖v‖^2 := by
      rw [←all,Finset.mul_sum]
      apply Finset.sum_le_sum
      intro o _
      split
      · exact mul_nonneg (mul_nonneg (Nat.cast_nonneg n) (mul_nonneg (by norm_num) hn)) (sq_nonneg _)
      · exact ih (o::history) (w o)
    exact (add_le_add one more).trans_eq (by push_cast; ring)

end
end Frodo.Security.QuantumExtract
