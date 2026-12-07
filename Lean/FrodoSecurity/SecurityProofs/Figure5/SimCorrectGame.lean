import SecurityProofs.Figure5.SimCorrectListed
import SecurityProofs.Figure5.SimDecGames
import SecurityProofs.Figure5.KeyTypes

/-! The actual listed-error experiment of the one-challenge public
decapsulation simulator, averaged over the real key generator and the
honest challenge's shared derivation row. -/
namespace Frodo.Security.Figure5SimCorrect
open Games OracleComp OracleSpec Figure5SimDec Figure5DecapGuess USimulation DeferredSampling
open Figure5Public (addr)
open Figure5DecapGuessCCA (Observer)
open Figure5DecapGuessROMGame (logged)
open Figure5Public (initial)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
set_option maxHeartbeats 800000
set_option maxRecDepth 4500
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K SS Z : Type} [DecidableEq C] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype Z] [Nonempty Z]
  [Fintype SS] [Nonempty SS] [Fintype D] [Nonempty D]
  [Fintype R] [Nonempty R] [Fintype K] [Nonempty K]
  [SelectableType D] [SelectableType (R×K)] [SelectableType SS] [SelectableType R] [SelectableType K]

open private Figure5SimReveal.close_coins from SecurityProofs.Figure5.SimRevealIND
open private put_other put_good from SecurityProofs.Figure5.SimCorrect

theorem listed_round (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode msg : List Bool → Option M)
    (left : ∀ d m s, msg (addr w m s d) = some m) (A : Observer PK D R K SS C S) (q : ℕ)
    (bd : ∀ pk ct z, Within gCost (A pk ct z) q)
    (pk : PK) (sk : SK) (fb : Z) (m : M) (s : S) :
    (probOutput (runROM (auditRound P w decode A (listedTest P w) pk sk fb m s)) true).toReal ≤
      ((q+1:ℕ):ℝ)*(keyRisk P (pk,sk)).toReal := by
  let bad := badRow P (pk,sk) msg
  let ε := (keyRisk P (pk,sk)).toReal
  have nn : 0 ≤ ε := ENNReal.toReal_nonneg
  let a := addr w m s
  change (probOutput (JointROM.close ∅ (hquery .G₁ (w.pk pk) >>= _)) true).toReal ≤ _
  erw [JointROM.miss_step (H:=Raw D R K SS) ∅ .G₁ (w.pk pk) (by rfl)]
  apply STChance.bounded_continuation _ _ _ (mul_nonneg (Nat.cast_nonneg _) nn)
  intro d
  let c := (∅ : Cache D R K SS).cacheQuery .G₁ (w.pk pk) d
  change (probOutput (JointROM.close c (hquery .G₂ (a d) >>= _)) true).toReal ≤ _
  erw [JointROM.miss_step (H:=Raw D R K SS) c .G₂ (a d) (by simp [c,QueryCache.cacheQuery,Function.update]; rfl)]
  change (probOutput (($ᵗ (R×K)) >>= fun v => JointROM.close (initial (w.pk pk) (a d) d v)
    ((liftM (Games.uniform SS)) >>= fun z => detect (listedTest P w pk sk d) (compile P w decode pk d fb
      (logged (P.encrypt pk m v.1,s)) (A pk (P.encrypt pk m v.1,s) z) []))) true).toReal ≤ _
  rw [uniform_then]
  calc
    _ ≤ mean (fun v : R×K => (if bad (a d) v.1 then (1:ℝ) else 0) + q*ε) := by
      apply mean_le
      intro v
      by_cases b : bad (a d) v.1
      · rw [if_pos b]
        exact ((ENNReal.toReal_mono ENNReal.one_ne_top probOutput_le_one).trans_eq ENNReal.toReal_one).trans
          (le_add_of_nonneg_right (mul_nonneg (Nat.cast_nonneg q) nn))
      · rw [if_neg b,zero_add,Figure5SimReveal.close_coins]
        apply STChance.bounded_continuation _ _ _ (mul_nonneg (Nat.cast_nonneg q) nn)
        intro z
        let ct := (P.encrypt pk m v.1,s)
        apply (ENNReal.toReal_mono probOutput_ne_top (listed_le_watch P w decode msg left pk sk d fb
          (logged ct) (A pk ct z) [] (by simp [cleanLog]) _)).trans
        have clean : Clean bad c :=
          put_other bad ∅ (by intro a v h; cases h) .G₁ (by decide) (w.pk pk) d
        apply watch_bound bad ε nn (risk_bound P (pk,sk) msg) _ _ (put_good bad c clean (a d) v b) q
        exact run_budget P w decode pk d fb (logged ct) (A pk ct z) [] q (bd ..)
    _ ≤ ((q+1:ℕ):ℝ)*ε := by
      rw [UCCAAverage.mean_add,mean_const,mean_prod]
      change mean (fun r : R => mean (fun _ : K => if bad (a d) r then (1:ℝ) else 0)) + _ ≤ _
      simp_rw [mean_const (X:=K)]
      have bound : mean (fun r => if bad (a d) r then (1:ℝ) else 0) ≤ ε := risk_bound .. 
      push_cast; linarith

variable [Fintype PK] [Fintype SK]

set_option maxHeartbeats 2500000 in
/-- Average a bound conditional on arbitrary honest keypairs, fallbacks,
messages and salts, using the key generator of the base PKE. -/
theorem listed_of_round (P : ExplicitPKE PK SK C M R) (total : probFailure P.keygen = 0)
    (w : Wire PK C M S D K Z) (decode : List Bool → Option M) (A : Observer PK D R K SS C S) (n : ℕ)
    (point : ∀ pk sk fb m s, (probOutput (runROM (auditRound P w decode A (listedTest P w) pk sk fb m s)) true).toReal ≤
      (n:ℝ)*(keyRisk P (pk,sk)).toReal) :
    (probOutput (auditGame P w decode A (listedTest P w)) true).toReal ≤
      (n:ℝ)*(STSecret.oneKeyFailure (STU.ofFrodo P) total).toReal := by
  have given (ks : PK×SK) : probOutput (do
      let fb ← uniform Z
      let m ← uniform M
      let s ← uniform S
      runROM (auditRound P w decode A (listedTest P w) ks.1 ks.2 fb m s)) true ≤
        (n:ℝ≥0∞)*keyRisk P ks := by
    apply (ENNReal.toReal_le_toReal probOutput_ne_top (ENNReal.mul_ne_top (by simp) (risk_finite P ks))).mp
    rw [ENNReal.toReal_mul,ENNReal.toReal_natCast]
    have nn : 0 ≤ (n : ℝ) * (keyRisk P ks).toReal := mul_nonneg (Nat.cast_nonneg n) ENNReal.toReal_nonneg
    apply STChance.bounded_continuation (uniform Z) _ _ nn
    intro fb
    apply STChance.bounded_continuation (uniform M) _ _ nn
    intro m
    apply STChance.bounded_continuation (uniform S) _ _ nn
    intro s
    exact point ks.1 ks.2 fb m s
  have bound : probOutput (auditGame P w decode A (listedTest P w)) true ≤ (n:ℝ≥0∞)*STSecret.oneKeyFailure (STU.ofFrodo P) total := by
    unfold auditGame Figure5DecapGuessCCA.setup
    simp only [bind_assoc,pure_bind]
    rw [probOutput_bind_eq_tsum,tsum_fintype]
    calc
      _ ≤ ∑ ks, probOutput P.keygen ks * ((n:ℝ≥0∞)*keyRisk P ks) :=
        Finset.sum_le_sum fun _ _ => mul_le_mul_left' (given _) _
      _ = _ := by
        unfold STSecret.oneKeyFailure CorrectnessBudget.mean STSecret.keyLaw keyRisk
        rw [Finset.mul_sum]; apply Finset.sum_congr rfl
        intro ks _
        simp only [PMF.ofFintype_apply, STU.ofFrodo]
        ac_rfl
  have hfin : STSecret.oneKeyFailure (STU.ofFrodo P) total ≠ ⊤ :=
    ne_top_of_le_ne_top ENNReal.one_ne_top (STSecret.oneKeyFailure_le_one (STU.ofFrodo P) total)
  have hn : (n : ℝ≥0∞) ≠ ⊤ := ENNReal.natCast_ne_top n
  calc
    _ ≤ ((n : ℝ≥0∞) * STSecret.oneKeyFailure (STU.ofFrodo P) total).toReal :=
      ENNReal.toReal_mono (ENNReal.mul_ne_top hn hfin) bound
    _ = _ := by rw [ENNReal.toReal_mul, ENNReal.toReal_natCast]

/-- The simulator's real listed-candidate test, with all its preceding
decapsulation replies, is charged to one honest G₂ row and q public rows.
The same-user decapsulation count contributes no G₂ queries in this game. -/
theorem listed_game (P : ExplicitPKE PK SK C M R) (total : probFailure P.keygen = 0)
    (w : Wire PK C M S D K Z) (decode msg : List Bool → Option M)
    (left : ∀ d m s, msg (addr w m s d) = some m) (A : Observer PK D R K SS C S) (q : ℕ)
    (bd : ∀ pk ct z, Within gCost (A pk ct z) q) :
    (probOutput (auditGame P w decode A (listedTest P w)) true).toReal ≤
      ((q+1:ℕ):ℝ)*(STSecret.oneKeyFailure (STU.ofFrodo P) total).toReal :=
  listed_of_round P total w decode A (q+1) (listed_round P w decode msg left A q bd)

attribute [local instance] Figure5Profile.bytesSampler Figure5Profile.finitePub Figure5Profile.finiteSK
open private Figure5Profile.key_total from SecurityProofs.Figure5.ProfilePublic

theorem profile (p : Profile) (h : Frodo.Ietf.Primitives) (A : Figure5Profile.DecapObserver p)
    (q : ℕ) (bd : ∀ pk ct z, Within gCost (A pk ct z) q) :
    let P := Figure5Profile.pke p h
    (probOutput (auditGame P (Figure5Profile.wire p) (Figure5Wire.decodeField p.secBytes) A
      (listedTest P (Figure5Profile.wire p))) true).toReal ≤
      ((q+1:ℕ):ℝ)*(STSecret.oneKeyFailure (STU.ofFrodo P) (Figure5Profile.key_total p h)).toReal :=
  by
    dsimp only
    have result := listed_game (Figure5Profile.pke p h) (Figure5Profile.key_total p h) (Figure5Profile.wire p)
      (Figure5Wire.decodeField p.secBytes) (message p) (message_addr p) A q bd
    have same : (fun a b : Figure5Profile.Field p => Classical.propDecidable (a=b)) =
        (fun a b : Figure5Profile.Field p => (inferInstance : Decidable (a = b))) := Subsingleton.elim _ _
    rw [same] at result
    exact result

end
end Frodo.Security.Figure5SimCorrect
