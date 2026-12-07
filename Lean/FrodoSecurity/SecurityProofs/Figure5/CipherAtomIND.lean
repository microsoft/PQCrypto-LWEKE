import SecurityProofs.Figure5.CipherAtom
import SecurityProofs.Figure5.SimCorrectRisk

/-! One ordinary base IND challenge bounds the collision probability of two
independent encryptions under the same key and message. The cross-message
collision term is charged to the two actual decryption failures. -/
namespace Frodo.Security.Figure5CipherAtom
open Games OracleSpec OracleComp STChallenge Figure5RevealIND DeferredSampling UCCAAverage
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M R : Type} [DecidableEq C] [decM : DecidableEq M] [Fintype M] [Nonempty M]
  [Fintype R] [Nonempty R] [SelectableType R]

def tester (P : ExplicitPKE PK SK C M R) (m₀ m₁ : M) (pub : Fin 1 → PK) : OracleComp (Env M C) Bool := do
  let c ← OracleComp.lift (query (spec:=Env M C) (.inr ()) ((0:Fin 1),m₁,m₀))
  let t ← privateDraw ($ᵗ R)
  return decide (c = P.encrypt (pub 0) m₀ t)

def branch (P : ExplicitPKE PK SK C M R) (m₀ m₁ : M) (b : Bool) : ProbComp Bool := do
  let k ← P.keygen
  let r ← $ᵗ R
  let t ← $ᵗ R
  return decide (P.encrypt k.1 (if b then m₀ else m₁) r = P.encrypt k.1 m₀ t)

private theorem played (P : ExplicitPKE PK SK C M R) (m₀ m₁ : M) (pub : Fin 1 → PK) (b : Bool) :
    play (cpaHandler (STBaseIND.plain (STU.ofFrodo P)) pub b) (tester P m₀ m₁ pub) (Hist.empty : Hist 1 1 Unit) =
      (do let r ← (liftM ($ᵗ R) : PublicComp STBaseIND.Trivial R)
          let t ← liftM ($ᵗ R)
          return (decide (P.encrypt (pub 0) (if b then m₀ else m₁) r = P.encrypt (pub 0) m₀ t),first)) := by
  unfold tester
  rw [STChallenge.play_challenge _ _ _ _ _ _ _ (by decide)]
  simp only [STBaseIND.plain,STU.ofFrodo,PKE.enc,STU.Base.enc,bind_assoc,pure_bind,play_draw]
  rfl

theorem closed (P : ExplicitPKE PK SK C M R) (m₀ m₁ : M) :
    runROM (indCPA (STBaseIND.plain (STU.ofFrodo P)) 1 1 (tester P m₀ m₁)) = bitGame (branch P m₀ m₁) := by
  have kg : (STBaseIND.plain (STU.ofFrodo P)).keygen = liftM P.keygen := rfl
  rw [STChallenge.rom_eq]
  simp only [indCPA,drawKeys,bind_assoc,pure_bind,kg,played,bitGame,branch,close_bind,close_coin,close_pure]
  rfl

theorem tester_total (P : ExplicitPKE PK SK C M R) (total : probFailure P.keygen = 0) (m₀ m₁ : M) :
    probFailure (runROM (indCPA (STBaseIND.plain (STU.ofFrodo P)) 1 1 (tester P m₀ m₁))) = 0 := by
  rw [closed]
  simp [bitGame,branch,Games.uniform,probFailure_bind_eq_tsum,total]

def testAdv (P : ExplicitPKE PK SK C M R) (total : probFailure P.keygen = 0) (m₀ m₁ : M) :=
  indAdvantage (runROM (indCPA (STBaseIND.plain (STU.ofFrodo P)) 1 1 (tester P m₀ m₁))) (tester_total P total m₀ m₁)

variable [Fintype PK] [Fintype SK]

private theorem scored (P : ExplicitPKE PK SK C M R) (m₀ m₁ : M) (b : Bool) :
    searchAdvantage (branch P m₀ m₁ b) = expect P.keygen (fun k => pair P k.1 (if b then m₀ else m₁) m₀) := by
  unfold searchAdvantage branch
  rw [bind_mass]
  apply congrArg (expect P.keygen); funext k
  simp only [uniform_then,pair,eqScore,probOutput_pure,ite_apply,eq_comm (a:=true),decide_eq_true_eq,
    apply_ite ENNReal.toReal,ENNReal.toReal_one,ENNReal.toReal_zero]

def failScore (P : ExplicitPKE PK SK C M R) (k : PK×SK) (m : M) (r : R) : ℝ :=
  if P.decrypt k.2 (P.encrypt k.1 m r) = m then 0 else 1

theorem mixed_le (P : ExplicitPKE PK SK C M R) (k : PK×SK) (m₀ m₁ : M) (apart : m₀ ≠ m₁) :
    pair P k.1 m₁ m₀ ≤ mean (failScore P k m₁) + mean (failScore P k m₀) := by
  have sub (r t) : eqScore (P.encrypt k.1 m₁ r) (P.encrypt k.1 m₀ t) ≤
        failScore P k m₁ r + failScore P k m₀ t := by
    dsimp [eqScore,failScore]
    split_ifs <;> simp_all
  apply (mean_le _ _ (fun r => mean_le _ _ (sub r))).trans_eq
  simp_rw [mean_add,mean_const]

private theorem fail_le (P : ExplicitPKE PK SK C M R) (k : PK×SK) (m : M) :
    mean (failScore P k m) ≤ (Figure5SimCorrect.keyRisk P k).toReal := by
  unfold failScore
  simpa only [Figure5SimCorrect.badRow,Option.some.injEq,exists_eq_left',ite_not] using!
    Figure5SimCorrect.risk_bound P k (fun _ => some m) []

private theorem average_loss (P : ExplicitPKE PK SK C M R) (ok : probFailure P.keygen = 0) :
    expect P.keygen (fun k => (Figure5SimCorrect.keyRisk P k).toReal) =
      (STSecret.oneKeyFailure (STU.ofFrodo P) ok).toReal := by
  obtain rfl : decM = Classical.decEq M := Subsingleton.elim _ _
  unfold STSecret.oneKeyFailure CorrectnessBudget.mean expect
  rw [ENNReal.toReal_sum]
  · apply Finset.sum_congr rfl; intro k _
    simp only [STSecret.keyLaw,PMF.ofFintype_apply,STU.ofFrodo,Figure5SimCorrect.keyRisk,ENNReal.toReal_mul]
  · intro k _
    exact ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (Figure5SimCorrect.risk_finite P k)

theorem equal_pairs_le (P : ExplicitPKE PK SK C M R) (ok : probFailure P.keygen = 0) (m₀ m₁ : M) (apart : m₀ ≠ m₁) :
    expect P.keygen (fun k => pair P k.1 m₀ m₀) ≤ testAdv P ok m₀ m₁ + 2*(STSecret.oneKeyFailure (STU.ofFrodo P) ok).toReal := by
  have leg := tester_total P ok m₀ m₁
  rw [closed] at leg
  have h := bit_game_bound (branch P m₀ m₁) leg
  simp only [scored,if_true,Bool.false_eq_true,if_false] at h
  have cross := UCandidateAverage.expect_le P.keygen _ _ (fun k => (mixed_le P k m₀ m₁ apart).trans
    (add_le_add (fail_le P k m₁) (fail_le P k m₀)))
  have add (f : PK×SK → ℝ) : expect P.keygen (fun k => f k + f k) = 2 * expect P.keygen f := by
    simp [expect,mul_add,Finset.sum_add_distrib,two_mul]
  rw [add,average_loss P ok] at cross
  unfold testAdv at *
  simp only [Games.indAdvantage_eq] at *
  rw [closed]
  exact h.trans (add_le_add_right cross _)

theorem average_cap (P : ExplicitPKE PK SK C M R) (ok : probFailure P.keygen = 0) (m₀ m₁ : M) (apart : m₀ ≠ m₁) :
    expect P.keygen (fun k => cap P k.1 m₀) ≤
      Real.sqrt (testAdv P ok m₀ m₁ + 2*(STSecret.oneKeyFailure (STU.ofFrodo P) ok).toReal) := by
  apply Real.le_sqrt_of_sq_le
  apply (expect_sq P.keygen ok _).trans
  apply le_trans _ (equal_pairs_le P ok m₀ m₁ apart)
  apply UCandidateAverage.expect_le; intro k
  apply le_of_eq (Real.sq_sqrt _)
  unfold pair mean
  apply div_nonneg _ (by positivity)
  apply Finset.sum_nonneg; intro r _
  apply div_nonneg _ (by positivity)
  exact Finset.sum_nonneg fun t _ => by unfold eqScore; split <;> norm_num

end
end Frodo.Security.Figure5CipherAtom
