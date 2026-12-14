import SecurityProofs.GHS.PointLaw
import SecurityProofs.AppendixC.UTwoKeys
import SecurityProofs.AppendixC.UCCAAverage
import SecurityProofs.AppendixC.UQueryExtraction

/-! A fixed output wins OW-PCA whenever any one of the challenges for the
first user encrypts that message. This solver makes no plaintext checks. -/
namespace Frodo.Security.GHS.Theorem8.Blind
open Games OracleComp OracleSpec UChallenge UChallengeGame USimulation UCCAAverage DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

variable {PK SK C M S R : Type} {u cap : ℕ} [NeZero u]

def solver : ℕ → M → Theorem7.Attack u PK M S C R
  | 0, dummy => fun _ => pure (0, dummy)
  | n + 1, dummy => fun p => do
    let _ ← OracleComp.lift (query (spec:=Theorem7.Source u PK M S C R) (.inr (.inl ())) (0:Fin u))
    solver n dummy p

theorem budget (w : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) → ℕ) (chal : w (.inr (.inl ())) = 0)
    (cap : ℕ) (dummy : M) (p : Fin u → PK) :
    Within w (solver (C:=C) (S:=S) (R:=R) cap dummy p) 0 := by
  induction cap with
  | zero => trivial
  | succ n ih =>
    refine ⟨chal.le, fun _ => ?_⟩
    rw [Nat.zero_sub]
    exact ih

variable [DecidableEq PK] [DecidableEq C] [DecidableEq M]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]

private theorem hit_mean (dummy : M) (b : ℝ) :
    mean (fun m : M => if dummy = m then (1 : ℝ) else b) = (1 - b) / Fintype.card M + b := by
  have split : ∀ m : M, (if dummy = m then (1 : ℝ) else b) =
      (if dummy = m then 1 - b else 0) + b := by
    intro m
    split <;> simp
  simp_rw [split]
  rw [mean_add_const]
  simp [mean]

private theorem play_fixed (P : STU.Base PK SK C M R) (g : M × S → PK → R)
    (ks : Fin u → PK × SK) (dummy : M) (n : ℕ) (h : Hist u cap M)
    (room : n + (h.entries 0).length ≤ cap) :
    (probOutput (fixed g (STSecret.play (tagged P) true ks
      (Theorem7.encode (solver n dummy) (fun j => (ks j).1)) h)) true).toReal =
    if dummy ∈ h.entries 0 then 1 else 1 - (1 - 1 / (Fintype.card M : ℝ)) ^ n := by
  induction n generalizing h with
  | zero =>
    change (probOutput (pure (decide (dummy ∈ h.entries 0))) true).toReal = _
    by_cases hit : dummy ∈ h.entries 0 <;> simp [hit]
  | succ n ih =>
    have more : (h.entries 0).length < cap := by omega
    change (probOutput (fixed g (if ok : (h.entries 0).length < cap then _
      else failure)) true).toReal = _
    rw [dite_eq_left more, UQueryExtraction.fixed_draw, uniform_mass]
    trans mean (fun m : M => if dummy ∈ m :: h.entries 0 then (1 : ℝ)
      else 1 - (1 - 1 / (Fintype.card M : ℝ)) ^ n)
    · apply congrArg mean
      funext m
      rw [UQueryExtraction.fixed_draw, uniform_mass]
      refine Eq.trans ?_ (mean_const (X:=S) _)
      apply congrArg mean
      funext s
      rw [MixedROM.fixed_read]
      have rest := ih (h.record 0 m more) (by rw [Hist.record_self, List.length_cons]; omega)
      rw [Hist.record_self] at rest
      exact rest
    · by_cases hit : dummy ∈ h.entries 0
      · simp [hit]
      · simp only [List.mem_cons, hit, or_false, ite_false, hit_mean, pow_succ]
        ring

theorem game [Fintype PK] [Fintype SK] [Fintype R] [DecidableEq S] [Nonempty R] [SelectableType R]
    (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) (cap : ℕ) (dummy : M) :
    searchAdvantage (runROM (owPCA (Theorem7.st P) u cap (solver (S:=S) cap dummy))) =
      1 - (1 - (1 : ℝ) / Fintype.card M) ^ cap := by
  refine (MixedROM.runROM_as_mean (owPCA (Theorem7.st P) u cap (solver (S:=S) cap dummy)) true).trans ?_
  refine Eq.trans ?_ (mean_const (X:=((PK × M) × S → R)) _)
  apply congrArg mean
  funext g
  rw [Theorem7.fixed_law]
  simp only [STSecret.game, STEventTrace.lift_keys, UQueryExtraction.fixed_draw, bind_mass]
  refine Eq.trans ?_ (expect_const _ (UTwoKeys.keys_total P.keygen total u) _)
  apply congrArg (expect (STEventTrace.keys P.keygen u))
  funext ks
  simpa [Hist.empty] using play_fixed P (rows PK M S R g) ks dummy cap
    (Hist.empty (limit:=cap)) (by simp [Hist.empty])

end
end Frodo.Security.GHS.Theorem8.Blind
