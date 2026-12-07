import SecurityProofs.AppendixC.Lemma2Model
import SecurityProofs.Shared.MixedROM
import SecurityProofs.AppendixC.STChallenge
import SecurityProofs.Correctness.CorrectnessBudget

namespace Frodo.Security.Lemma2Model
open Games OracleSpec OracleComp DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

private theorem two_rows {D : Type} [Fintype D] [DecidableEq D]
    (a b : D) (hab : b ≠ a) (f : Bool → Bool → ℝ) :
    mean (fun g : D → Bool => f (g a) (g b)) = mean (fun x => mean (fun y => f x y)) := by
  rw [MixedROM.swap_mean a (fun g x => f x (g b))]
  simp only [Function.update_of_ne hab]
  apply congrArg mean
  funext x
  rw [MixedROM.swap_mean b (fun _ y => f x y)]
  simp only [mean_const]

theorem fixed_salt [Fintype Salt] (s : Salt) :
    mean (fun g : Bool × Salt → Bool =>
      mean (fun m : Bool => if wins (fun b => g (b,s)) m then (1:ℝ) else 0)) = 3/4 := by
  let f := fun (x y : Bool) => mean (fun m : Bool => if wins (fun b => if b then y else x) m then (1:ℝ) else 0)
  have row (g : Bool × Salt → Bool) : (fun b => g (b,s)) = (fun b : Bool => if b then g (true,s) else g (false,s)) := by
    funext b; cases b <;> rfl
  simp_rw [row]
  change mean (fun g : Bool × Salt → Bool => f (g (false,s)) (g (true,s))) = _
  rw [two_rows _ _ (by simp)]
  have one (b : Bool) : ({x ∈ ({true,false} : Finset Bool) | x = b}).card = 1 := by
    cases b <;> decide
  norm_num [f,mean,Fintype.sum_bool,wins,one]

theorem uniform_search [Fintype Salt] [Nonempty Salt] :
    mean (fun g : Bool × Salt → Bool => mean (fun s : Salt =>
      mean (fun m : Bool => if wins (fun b => g (b,s)) m then (1:ℝ) else 0))) = 3/4 := by
  rw [mean_comm]; simp only [fixed_salt, mean_const]

theorem failure_half (m : Bool) :
    (probOutput (do let r ← Games.uniform Bool
                    return decide (base.dec () (base.enc () m r) ≠ some m)) true).toReal = 1/2 := by
  cases m <;> norm_num [base,STU.Base.enc,STU.Base.dec,Games.uniform,probOutput_bind_eq_sum_fintype,Fintype.sum_bool,
    probOutput_uniformSelectFinset,probOutput_pure,probOutput_map_eq_sum_fintype_ite,ENNReal.toReal_inv]

/-- Definition 8, for every user count, including both maxima inside the expectation. -/
theorem delta_correct (u : ℕ) :
    CorrectnessBudget.multiUserFailure (PMF.pure ((),()))
      (CorrectnessBudget.failAt
        (fun k m => (PMF.uniformOfFintype Bool).map (base.enc k.1 m))
        (fun k c => base.dec k.2 c)) u ≤ (1/2 : ℝ≥0∞) := by
  let fail := CorrectnessBudget.failAt
    (fun (k : Unit × Unit) m => (PMF.uniformOfFintype Bool).map (base.enc k.1 m))
    (fun k c => base.dec k.2 c)
  have uniform (k : Unit × Unit) (m : Bool) : fail k m = 1/2 := by
    cases m <;> norm_num [fail,CorrectnessBudget.failAt,CorrectnessBudget.mean,base,STU.Base.enc,STU.Base.dec,
      PMF.map_apply,tsum_fintype,Fintype.sum_bool,PMF.uniformOfFintype_apply]
  let p := CorrectnessBudget.sampleKeys (PMF.pure ((),())) u
  change (∑ ks, p ks * Finset.univ.sup (fun j => CorrectnessBudget.worstMessage fail (ks j))) ≤ _
  calc
    _ ≤ ∑ ks, p ks * (1/2) := by
      apply Finset.sum_le_sum
      intro ks _
      apply mul_le_mul_left'
      exact Finset.sup_le (fun j _ => Finset.sup_le (fun m _ => (uniform (ks j) m).le))
    _ = _ := by rw [← Finset.sum_mul,← tsum_fintype (L := SummationFilter.unconditional _),p.tsum_coe,one_mul]

variable {ι : Type} {H : OracleSpec ι} [DecidableEq ι] [H.DecidableEq] [∀ i, SelectableType (H.range i)]
/-- Base PKE supplied with its independent uniform bit of encryption randomness. -/
def asPKE (H : OracleSpec ι) : Games.PKE H Unit Unit Bool Bool where
  keygen := liftM base.keygen
  encrypt pk m := do return base.enc pk m (← liftM (Games.uniform Bool))
  decrypt sk c := pure (base.dec sk c)

private def transcript (u c : ℕ) (B : (Fin u → Unit) →
    OracleComp (PublicOracles H ++ₒ cpaSpec u Bool Bool) Bool) : PublicComp H Bool := do
  let ks ← drawKeys (asPKE H).keygen u
  let pk := fun j => (ks j).1
  let (v,_) ← play (cpaHandler (asPKE H) pk false) (B pk) (Hist.empty : Hist u c Unit)
  return v

private theorem independent (u c : ℕ) (B : (Fin u → Unit) →
    OracleComp (PublicOracles H ++ₒ cpaSpec u Bool Bool) Bool) :
    Games.indCPA (asPKE H) u c B = (do let b ← liftM (Games.uniform Bool)
                                        let guess ← transcript u c B
                                        return guess == b) := by
  simp only [Games.indCPA,transcript,bind_assoc,pure_bind]
  rfl

private theorem fair_outputs (guess : Bool) :
    probOutput (Games.uniform Bool >>= fun b => (pure (guess == b) : ProbComp Bool)) true =
    probOutput (Games.uniform Bool >>= fun b => (pure (guess == b) : ProbComp Bool)) false := by
  cases guess <;> simp [Games.uniform,probOutput_bind_eq_sum_fintype,Fintype.sum_bool,
    probOutput_uniformSelectFinset,probOutput_pure,probOutput_map_eq_sum_fintype_ite]

/-- Every complete adversary, including one with arbitrary running time,
has exactly zero normalized IND-CPA advantage. Its transcript is independent
of the challenge bit because encryption returns the fresh uniform coin. -/
theorem ind_zero (u c : ℕ) (B : (Fin u → Unit) →
    OracleComp (PublicOracles H ++ₒ cpaSpec u Bool Bool) Bool)
    (legal : probFailure (Games.runROM (Games.indCPA (asPKE H) u c B)) = 0) :
    Games.indAdvantage (Games.runROM (Games.indCPA (asPKE H) u c B)) legal = 0 := by
  let g := Games.runROM (Games.indCPA (asPKE H) u c B)
  let t := STChallenge.closeAt (transcript u c B) ∅
  have eqn : g = (do let b ← Games.uniform Bool
                     let z ← t
                     return z.1 == b) := by
    simp only [g,t,independent,STChallenge.rom_eq,STChallenge.close_bind,STChallenge.close_coin,
      STChallenge.close_pure,bind_assoc,pure_bind]
  have h (v : Bool) : probOutput g v = probOutput (t >>= fun z =>
      Games.uniform Bool >>= fun b => (pure (z.1 == b) : ProbComp Bool)) v := by
    rw [eqn]
    exact STChance.output_comm _ _ _ _
  have same : probOutput g true = probOutput g false := by
    rw [h true,h false]
    simp only [probOutput_bind_eq_tsum]
    apply tsum_congr
    intro z
    exact congrArg (_ * ·) (by simpa only [probOutput_bind_eq_tsum] using fair_outputs z.1)
  change g.advantage' = 0
  simp only [ProbComp.advantage',same,sub_self,abs_zero]

end
end Frodo.Security.Lemma2Model
