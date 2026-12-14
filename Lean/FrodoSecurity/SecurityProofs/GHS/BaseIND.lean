import SecurityProofs.GHS.Tagged
import SecurityProofs.AppendixC.Lemma2Corrected

/-! Eliminate both internal changes to the base PKE. The public key used to
tag a challenge is already known to the IND participant. Each challenge
uses just one coordinate of a fresh uniform row of encryption coins. -/
namespace Frodo.Security.GHS
open Games OracleComp OracleSpec STChallenge STBaseIND UChallenge
open scoped ENNReal Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 400000

variable {PK SK M C R α β : Type} {u cap : ℕ}
variable [Fintype PK] [DecidableEq PK] [Fintype R] [Nonempty R]

theorem uniform_coordinate (pk : PK) (f : R → ℝ≥0∞) :
    (∑' row : PK → R, (Fintype.card (PK → R) : ℝ≥0∞)⁻¹ * f (row pk)) =
      ∑' r : R, (Fintype.card R : ℝ≥0∞)⁻¹ * f r := by
  let Rest := {j // j ≠ pk} → R
  let e : (PK → R) ≃ R × Rest := Equiv.funSplitAt pk R
  rw [tsum_fintype, tsum_fintype, Fintype.card_congr e]
  let g := fun z : R × Rest => (Fintype.card (R × Rest) : ℝ≥0∞)⁻¹ * f z.1
  change (∑ row, g (e row)) = _
  rw [e.sum_comp, Fintype.sum_prod_type]
  apply Finset.sum_congr rfl
  intro r _
  have canc : (Fintype.card Rest : ℝ≥0∞) * (Fintype.card Rest : ℝ≥0∞)⁻¹ = 1 :=
    ENNReal.mul_inv_cancel (by exact_mod_cast Fintype.card_ne_zero) (by simp)
  simp only [g, Fintype.card_prod, Nat.cast_mul, Finset.sum_const, Finset.card_univ,
    nsmul_eq_mul]
  rw [ENNReal.mul_inv (Or.inr (by simp)) (Or.inl (by simp))]
  calc
    _ = ((Fintype.card Rest : ℝ≥0∞) * (Fintype.card Rest : ℝ≥0∞)⁻¹) *
        ((Fintype.card R : ℝ≥0∞)⁻¹ * f r) := by ac_rfl
    _ = _ := by rw [canc, one_mul]

/-- Even the conditional failure probability for each key and each
plaintext is preserved, before taking a maximum or averaging over keys. -/
theorem loss_tagged [DecidableEq M] (P : STU.Base PK SK C M R) (key : PK × SK) (m : M) :
    AdaptivePCO.loss (tagged P) (PMF.uniformOfFintype (PK → R)) key m =
      AdaptivePCO.loss P (PMF.uniformOfFintype R) key m := by
  simp only [AdaptivePCO.loss, PMF.uniformOfFintype_apply, tagged, STU.Base.enc, STU.Base.dec]
  exact uniform_coordinate key.1 (fun r => if P.dec key.2 (P.enc key.1 m r) = some m then 0 else 1)

theorem failure_tagged [Fintype M] [DecidableEq M] [Fintype SK]
    (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0) :
    STSecret.oneKeyFailure (tagged P) total = STSecret.oneKeyFailure P total := by
  have eq := funext fun k => funext fun m => loss_tagged P k m
  simp only [STSecret.oneKeyFailure, eq]
  rfl

/-- Translate a base tester, attaching the queried public key to every
challenge reply. The chosen messages and the user index are forwarded. -/
def restoreAt (pub : Fin u → PK) (B : INDComp Trivial u M (PK × C) α) :
    INDComp Trivial u M C α :=
  let O := PublicOracles Trivial ++ₒ cpaSpec u M C
  B.construct' pure (fun i x _ next => match i,x,next with
    | .inl i,t,k => OracleComp.lift (query (spec:=O) (.inl i) t) >>= k
    | .inr (),(j,m₀,m₁),k => do
      let c ← OracleComp.lift (query (spec:=O) (.inr ()) (j,m₀,m₁))
      k (pub j,c)) failure

def restore (B : Lemma2.BaseTest u PK M (PK × C)) : Lemma2.BaseTest u PK M C :=
  fun pub => restoreAt pub (B pub)

variable [SelectableType R] [SelectableType (PK → R)]

private theorem same_draw (d : ProbComp α) (f g : α → ProbComp β) (y : β)
    (h : ∀ x, probOutput (f x) y = probOutput (g x) y) :
    probOutput (d >>= f) y = probOutput (d >>= g) y := by
  simp only [probOutput_bind_eq_tsum, h]

private theorem fixed_bind (F : Unit → Unit) (d : PublicComp Trivial α)
    (k : α → PublicComp Trivial β) :
    fixed F (d >>= k) = (fixed F d >>= fun x => fixed F (k x)) := simulateQ_bind ..

private theorem fixed_draw (F : Unit → Unit) (d : ProbComp α)
    (k : α → PublicComp Trivial β) :
    fixed F (liftM d >>= k) = (d >>= fun x => fixed F (k x)) := by
  rw [fixed_bind, show fixed F (liftM d) = d from UChallengeGame.unif_forward _ _]

private theorem play_law (P : STU.Base PK SK C M R) (pub : Fin u → PK) (b : Bool)
    (B : INDComp Trivial u M (PK × C) Bool) (h : Counter u cap)
    (F : Unit → Unit) (z : Bool) :
    probOutput (fixed F (Games.play (cpaHandler (plain (tagged P)) pub b) B h >>=
      fun v => pure (v.1 == b))) z =
    probOutput (fixed F (Games.play (cpaHandler (plain P) pub b) (restoreAt pub B) h >>=
      fun v => pure (v.1 == b))) z := by
  induction B using OracleComp.inductionOn generalizing h with
  | pure x => rfl
  | failure => rfl
  | query_bind i x k ih =>
    rcases i with (n|⟨⟩)|⟨⟩
    · cases x
      change probOutput (fixed F (Games.play _ (OracleComp.lift
        (query (spec:=PublicOracles Trivial ++ₒ cpaSpec u M (PK × C)) (.inl (.inl n)) ()) >>= k) h >>= _)) z =
        probOutput (fixed F (Games.play _ (OracleComp.lift
        (query (spec:=PublicOracles Trivial ++ₒ cpaSpec u M C) (.inl (.inl n)) ()) >>= _) h >>= _)) z
      rw [play_public, play_public, bind_assoc, bind_assoc]
      change probOutput (fixed F (coin n () >>= _)) z = probOutput (fixed F (coin n () >>= _)) z
      rw [MixedROM.fixed_coin F n, MixedROM.fixed_coin F n]
      apply same_draw
      intro r
      exact ih r h
    · change probOutput (fixed F (Games.play _ (OracleComp.lift
        (query (spec:=PublicOracles Trivial ++ₒ cpaSpec u M (PK × C)) (.inl (.inr ())) x) >>= k) h >>= _)) z =
        probOutput (fixed F (Games.play _ (OracleComp.lift
        (query (spec:=PublicOracles Trivial ++ₒ cpaSpec u M C) (.inl (.inr ())) x) >>= _) h >>= _)) z
      rw [play_public, play_public, bind_assoc, bind_assoc]
      change probOutput (fixed F (read x >>= _)) z = probOutput (fixed F (read x >>= _)) z
      rw [MixedROM.fixed_read F x, MixedROM.fixed_read F x]
      exact ih _ h
    · obtain ⟨j,m₀,m₁⟩ := x
      change probOutput (fixed F (Games.play _ (OracleComp.lift
        (query (spec:=PublicOracles Trivial ++ₒ cpaSpec u M (PK × C)) (.inr ()) (j,m₀,m₁)) >>= k) h >>= _)) z =
        probOutput (fixed F (Games.play _ (OracleComp.lift
        (query (spec:=PublicOracles Trivial ++ₒ cpaSpec u M C) (.inr ()) (j,m₀,m₁)) >>= _) h >>= _)) z
      by_cases room : (h.entries j).length < cap
      · rw [play_challenge _ _ _ _ _ _ _ room, play_challenge _ _ _ _ _ _ _ room]
        simp only [plain, Games.PKE.enc, tagged, STU.Base.enc, bind_assoc, pure_bind]
        rw [fixed_draw, fixed_draw]
        rw [probOutput_bind_eq_tsum, probOutput_bind_eq_tsum]
        simp only [probOutput_uniformOfFintype]
        refine Eq.trans ?_ (uniform_coordinate (pub j) _)
        apply tsum_congr
        intro row
        exact congrArg (_ * ·) (ih _ _)
      · rw [SaltPostprocess.play_full _ _ _ _ _ _ _ room,
          SaltPostprocess.play_full _ _ _ _ _ _ _ room]

/-- Public tagging and coin projection preserve both possible outcomes of
the closed IND game, including partial programs and arbitrary challenge order. -/
theorem experiment_law (P : STU.Base PK SK C M R) (cap : ℕ)
    (B : Lemma2.BaseTest u PK M (PK × C)) (z : Bool) :
    probOutput (Lemma2.experiment (tagged P) cap B) z =
      probOutput (Lemma2.experiment P cap (restore B)) z := by
  apply (ENNReal.toReal_eq_toReal_iff' probOutput_ne_top probOutput_ne_top).mp
  unfold Lemma2.experiment
  refine (MixedROM.runROM_as_mean (indCPA (plain (tagged P)) u cap B) z).trans
    (Eq.trans ?_ (MixedROM.runROM_as_mean (indCPA (plain P) u cap (restore B)) z).symm)
  apply congrArg DeferredSampling.mean
  funext F
  apply congrArg ENNReal.toReal
  unfold indCPA
  rw [fixed_draw, fixed_draw]
  refine same_draw _ _ _ _ fun b => ?_
  rw [fixed_bind, fixed_bind]
  refine same_draw _ _ _ _ fun keys => ?_
  exact play_law P (fun j => (keys j).1) b (B _) (Hist.empty (limit:=cap)) F z

theorem restore_total (P : STU.Base PK SK C M R) (cap : ℕ)
    (B : Lemma2.BaseTest u PK M (PK × C))
    (ok : probFailure (Lemma2.experiment (tagged P) cap B) = 0) :
    probFailure (Lemma2.experiment P cap (restore B)) = 0 := by
  simpa only [probFailure_eq_sub_sum, experiment_law] using ok

theorem restore_advantage (P : STU.Base PK SK C M R) (cap : ℕ)
    (B : Lemma2.BaseTest u PK M (PK × C))
    (ok : probFailure (Lemma2.experiment (tagged P) cap B) = 0) :
    indAdvantage (Lemma2.experiment (tagged P) cap B) ok =
      indAdvantage (Lemma2.experiment P cap (restore B)) (restore_total P cap B ok) := by
  simp only [indAdvantage_eq, experiment_law]

end
end Frodo.Security.GHS
