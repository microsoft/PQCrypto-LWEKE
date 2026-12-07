import SecurityProofs.Quantum.Tagged.AdaptiveProgramming
import SecurityProofs.Shared.Hybrid

/-! Outer game: independent executions of the actual base-key sampler and
independent uniform fallback messages. Only public keys enter the strategy.
Optional failure in a base key draw aborts; duplicate keys do not abort. -/
namespace Frodo.Security.Tagged.Adaptive

open OracleComp Figure5MixtureSecurity
open SHAKEMatrix (flat)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 6000

variable {PK SK C M Salt R K W : Type} {u lanes w : ℕ}
variable [Fintype PK] [Fintype SK] [Fintype M] [Nonempty M]

/-- The base law is not replaced by uniform public keys. This preserves all
correlation between the public key and its particular decryption key. -/
def keyMean (P : STU.Base PK SK C M R) (u : ℕ) (L : (Fin u → Key PK SK M) → ℝ) : ℝ :=
  mean (Hybrid.inds u (fun _ => (evalDist P.keygen).run)) fun raw =>
    if ok : ∀ i, (raw i).isSome then
      mean (flat (Fin u → M)) fun fallback => L fun i =>
        let pair := (raw i).get (ok i)
        ⟨pair.1,pair.2,fallback i⟩
    else 0

private theorem keyMean_diff (P : STU.Base PK SK C M R) (L J : (Fin u → Key PK SK M) → ℝ)
    (d : ℝ) (d₀ : 0 ≤ d) (bound : ∀ keys, |L keys - J keys| ≤ d) :
    |keyMean P u L - keyMean P u J| ≤ d := by
  unfold keyMean
  apply Figure5MeasuredCCA.average_gap
  intro raw
  split_ifs with ok
  · exact Figure5MeasuredCCA.average_gap _ _ _ _ (fun _ => bound _)
  · simpa only [sub_self,abs_zero] using d₀

variable [Fintype C] [Fintype Salt] [Fintype R] [Fintype K] [Fintype W]
  [DecidableEq C] [DecidableEq Salt] [Nonempty Salt] [Nonempty R] [Nonempty K]
local notation "AType" => Strategy PK M C Salt K W u lanes w

/-- Genuine adaptive acceptance score, in either single shared hidden branch. -/
def game (P : STU.Base PK SK C M R) (e : Encoding R K w) (A : AType)
    (cap : ℕ) (real : Bool) : ℝ := keyMean P u (fun keys => source P e keys A cap real)

def programmedGame (P : STU.Base PK SK C M R) (e : Encoding R K w) (A : AType)
    (cap : ℕ) (real : Bool) : ℝ := keyMean P u (fun keys => programmed P e keys A cap real)

def birthday (M Salt : Type) [Fintype M] [Fintype Salt] (u cap : ℕ) : ℝ :=
  ((u*cap).choose 2 : ℝ) / (Fintype.card M * (Fintype.card Salt : ℝ))

/-- One birthday term for either changed branch of the actual key-averaged
source. Key collisions are not assumed away by this programming step. -/
theorem game_programmed_bound (P : STU.Base PK SK C M R) (e : Encoding R K w) (A : AType)
    (cap : ℕ) (real : Bool) :
    |game P e A cap real - programmedGame P e A cap real| ≤ birthday M Salt u cap := by
  unfold game programmedGame
  apply keyMean_diff P _ _ _ (by unfold birthday; positivity)
  intro keys
  exact source_programmed_bound P e keys A cap real

/-- A two-branch comparison pays the same event once in each changed branch.
The programmed game still uses real decapsulation; no PKE reduction is stated. -/
theorem game_gap_le (P : STU.Base PK SK C M R) (e : Encoding R K w) (A : AType) (cap : ℕ) :
    |game P e A cap true - game P e A cap false| ≤
      |programmedGame P e A cap true - programmedGame P e A cap false| + 2 * birthday M Salt u cap := by
  let x := game P e A cap true
  let y := game P e A cap false
  let a := programmedGame P e A cap true
  let b := programmedGame P e A cap false
  have h₁ : |x - a| ≤ birthday M Salt u cap := game_programmed_bound P e A cap true
  have h₂ : |b - y| ≤ birthday M Salt u cap := by
    rw [abs_sub_comm]; exact game_programmed_bound P e A cap false
  change |x - y| ≤ |a - b| + 2 * birthday M Salt u cap
  rw [show x - y = (x - a + (a - b)) + (b - y) by ring]
  have h₃ := abs_add_le (x - a) (a - b)
  have h₄ := abs_add_le (x - a + (a - b)) (b - y)
  linarith

end
end Frodo.Security.Tagged.Adaptive
