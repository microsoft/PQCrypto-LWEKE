import SecurityProofs.Figure5.FreshAcceptGame
import SecurityProofs.Figure5.CipherAtom

/-! Average the simulator's hidden re-encryption probability over the actual
key and challenge prefix. Each key may have its own ciphertext-atom bound. -/
namespace Frodo.Security.Figure5FreshAccept
open Games OracleComp OracleSpec JointROM DeferredSampling USimulation Figure5SimDec UCCAAverage
open Figure5Public (addr initial)
open Figure5DecapGuessCCA (Observer setup)
open Figure5DecapGuessROMGame (logged)
open Figure5DecapPatch (bindsDerivation)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 800000
variable {PK SK C M S D R K Z SS : Type} [DecidableEq C] [DecidableEq S]
  [Fintype SS] [Nonempty SS]

def round (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : Bits → Option M)
    (A : Observer PK D R K SS C S) (keys : PK×SK) (fb : Z) (m : M) (s : S) : PublicComp (Raw D R K SS) Bool := do
  let d ← hquery .G₁ (w.pk keys.1)
  let (r,_) ← hquery .G₂ (addr w m s d)
  let z ← liftM (uniform SS)
  let ct := (P.encrypt keys.1 m r,s)
  score P w decode keys.1 keys.2 d fb (logged ct) (A keys.1 ct z) []

variable [Fintype D] [Nonempty D] [SelectableType D] [Fintype R] [Nonempty R]
    [Fintype K] [Nonempty K] [SelectableType (R×K)] [SelectableType SS]

open private Figure5PriorInputs.pass from SecurityProofs.Figure5.PriorInputsROM

theorem round_bound (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (binds : bindsDerivation w)
    (decode : Bits → Option M) (A : Observer PK D R K SS C S) (keys : PK×SK) (fb : Z) (m : M) (s : S)
    (q : ℕ) (budget : ∀ ct z, Within Figure5CrossReject.decapsCost (A keys.1 ct z) q)
    (ε : ℝ) (nn : 0 ≤ ε) (risk : ∀ t c, Figure5CipherAtom.atom P keys.1 t c ≤ ε) :
    (probOutput (runROM (round P w decode A keys fb m s)) true).toReal ≤ (q:ℝ)*ε := by
  let zc : (Raw D R K SS).QueryCache := ∅
  change (probOutput (close zc (hquery .G₁ (w.pk keys.1) >>= _)) true).toReal ≤ _
  erw [miss_step (H:=Raw D R K SS) zc .G₁ _ (by rfl)]
  apply STChance.bounded_continuation _ _ _ (mul_nonneg (Nat.cast_nonneg q) nn); intro d
  erw [miss_step (H:=Raw D R K SS) _ .G₂ (addr w m s d)
    (by simp [zc,QueryCache.cacheQuery,Function.update]; rfl)]
  apply STChance.bounded_continuation _ _ _ (mul_nonneg (Nat.cast_nonneg q) nn); rintro ⟨r,k⟩
  erw [Figure5PriorInputs.pass _ (uniform SS)]
  apply STChance.bounded_continuation _ _ _ (mul_nonneg (Nat.cast_nonneg q) nn); intro z
  exact conditioned P w binds decode keys.1 keys.2 d fb m s (r,k) _ q (budget _ z) ε nn risk

variable [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype Z] [Nonempty Z]

def game (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : Bits → Option M)
    (A : Observer PK D R K SS C S) : ProbComp Bool := do
  let (keys,fb,m,s) ← setup P S Z
  runROM (round P w decode A keys fb m s)

variable [Fintype PK] [Fintype SK]

theorem average (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (binds : bindsDerivation w)
    (decode : Bits → Option M) (A : Observer PK D R K SS C S) (q : ℕ)
    (budget : ∀ pk ct z, Within Figure5CrossReject.decapsCost (A pk ct z) q)
    (ε : PK → ℝ) (nn : ∀ pk, 0 ≤ ε pk)
    (risk : ∀ pk t c, Figure5CipherAtom.atom P pk t c ≤ ε pk) :
    (probOutput (game P w decode A) true).toReal ≤ (q:ℝ)*expect P.keygen (fun ks => ε ks.1) := by
  unfold game setup
  simp only [bind_assoc,pure_bind,bind_mass P.keygen]
  have fac : expect P.keygen (fun ks => (q:ℝ) * ε ks.1) = (q:ℝ)*expect P.keygen (fun ks => ε ks.1) := by
    unfold expect; simp only [Finset.mul_sum]; apply Finset.sum_congr rfl; intros; ring
  rw [←fac]
  apply UCandidateAverage.expect_le; intro ks
  apply STChance.bounded_continuation _ _ _ (mul_nonneg (Nat.cast_nonneg q) (nn _)); intro fb
  apply STChance.bounded_continuation _ _ _ (mul_nonneg (Nat.cast_nonneg q) (nn _)); intro m
  apply STChance.bounded_continuation _ _ _ (mul_nonneg (Nat.cast_nonneg q) (nn _)); intro s
  exact round_bound P w binds decode A ks fb m s q (budget _) (ε _) (nn _) (risk _)

end
end Frodo.Security.Figure5FreshAccept
