import SecurityProofs.Figure5.Reveal
import SecurityProofs.Figure5.RevealIND
import SecurityProofs.AppendixC.UCandidateAverage

/-! Charge the Figure 5 digest/message/salt query to recovery of the base
PKE's randomly sampled plaintext from its ordinary random-coins ciphertext. -/
namespace Frodo.Security.Figure5Reveal
open OracleComp OracleSpec Games Figure5Public Figure5Split DeferredSampling USimulation UCCAAverage
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 800000
variable {D R K SS PK SK C M S Z X : Type}
  [Fintype D] [Nonempty D] [SelectableType D] [Fintype R] [Nonempty R] [SelectableType R]
  [Fintype K] [Nonempty K] [SelectableType K] [Fintype SS] [Nonempty SS] [SelectableType SS]
  [SelectableType (R×K)] [DecidableEq SS] [Fintype M] [Nonempty M] [DecidableEq M]
  [Fintype S] [Nonempty S]

private theorem mul_mean [Fintype X] (a : ℝ) (f : X → ℝ) :
    mean (fun x => a * f x) = a * mean f := by simp only [mean,←Finset.mul_sum,mul_div_assoc]

private def point {q : ℕ} [NeZero q] (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (decode : Bits → Option M) (dummy m : M) (A : Observe C S R K SS) (pk : PK)
    (s : S) (z : SS) (d : D) (r : R) : ℝ :=
  (probOutput (attempt (q:=q) w decode dummy d s (A (P.encrypt pk m r,s) z)) m).toReal

private theorem given_salt {q : ℕ} [NeZero q] (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (decode : Bits → Option M) (left : ∀ m, decode (w.msg m) = some m) (dummy m : M)
    (A : Observe C S R K SS) (pk : PK) (s : S) (budget : ∀ ct z, Within gCost (A ct z) q) :
    Pr (runROM (revealAt P w pk m s A)) ≤
      (q:ℝ) * mean (fun z => mean (fun d => mean (point (q:=q) P w decode dummy m A pk s z d))) := by
  simp only [revealAt,closed_coin,Pr,uniform_then]
  rw [←mul_mean]
  apply mean_le; intro z
  rw [lookup,uniform_then,←mul_mean]
  apply mean_le; intro d
  rw [fresh_pair_law (fun r k => JointROM.close (initial (w.pk pk) (addr w m s d) d (r,k))
    (embed (watch (addr w m s d) (A (P.encrypt pk m r,s) z)))) true,uniform_then,←mul_mean]
  apply mean_le; intro r
  rw [uniform_then]
  apply (mean_le _ (fun _ : K => (q:ℝ) * point P w decode dummy m A pk s z d r (q:=q)) _).trans_eq (mean_const _)
  intro k
  exact fixed_bound (q:=q) w decode left dummy pk d r k m s _ (budget _ _)

theorem swap_four {E F G J : Type} [Fintype E] [Fintype F] [Fintype G] [Fintype J]
    (b : E → F → G → J → ℝ) :
    mean (fun e => mean (fun f => mean (fun g => mean (b e f g)))) =
      mean (fun j => mean (fun e => mean (fun f => mean (fun g => b e f g j)))) := by
  calc
    _ = mean (fun e => mean (fun f => mean (fun j => mean (fun g => b e f g j)))) := by
      apply congrArg mean; funext e; apply congrArg mean; funext f; exact mean_comm _
    _ = mean (fun e => mean (fun j => mean (fun f => mean (fun g => b e f g j)))) := by
      apply congrArg mean; funext e; exact mean_comm _
    _ = _ := mean_comm _

private theorem scored (p : ProbComp M) (m : M) :
    probOutput (p >>= fun v => pure (decide (v=m))) true = probOutput p m := by
  rw [probOutput_bind_eq_tsum,tsum_eq_single m]
  · simp
  · intro x hx; simp [hx]

private theorem for_pk {q : ℕ} [NeZero q] (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (decode : Bits → Option M) (left : ∀ m, decode (w.msg m) = some m) (dummy : M)
    (A : PK → Observe C S R K SS) (pk : PK) (budget : ∀ ct z, Within gCost (A pk ct z) q) :
    Pr (revealBranch P w pk (A pk)) ≤ (q:ℝ) * Pr (do
      let m ← Games.uniform M
      let r ← $ᵗ R
      let v ← attack (q:=q) w decode dummy A pk (P.encrypt pk m r)
      return decide (v=m)) := by
  unfold revealBranch
  simp only [Pr,uniform_mass,uniform_then,scored]
  rw [←mul_mean]; apply mean_le; intro m
  rw [show (fun r => (probOutput (attack (q:=q) w decode dummy A pk (P.encrypt pk m r)) m).toReal) =
    (fun r => mean (fun s => mean (fun z => mean (fun d => point (q:=q) P w decode dummy m (A pk) pk s z d r)))) by
      funext r; simp only [attack,uniform_mass,uniform_then,point]]
  rw [←swap_four (point (q:=q) P w decode dummy m (A pk) pk),←mul_mean]
  exact mean_le _ _ fun s => given_salt P w decode left dummy m (A pk) pk s budget

/-- With at most q positive-budget G₂ queries, the raw Figure 5 reveal
probability is at most q times the success of the displayed ordinary
one-way participant. Neither game assumes key-generation totality here. -/
theorem to_recover {q : ℕ} [NeZero q] (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (decode : Bits → Option M) (left : ∀ m, decode (w.msg m) = some m) (dummy : M)
    (A : PK → Observe C S R K SS) (budget : ∀ pk ct z, Within gCost (A pk ct z) q) :
    Pr (P.keygen >>= fun ks => revealBranch P w ks.1 (A ks.1)) ≤
      (q:ℝ) * searchAdvantage (Figure5RevealIND.recover P (attack (q:=q) w decode dummy A)) := by
  let f := fun ks : PK × SK => revealBranch P w ks.1 (A ks.1)
  let g := fun ks : PK × SK => do
    let m ← Games.uniform M
    let r ← $ᵗ R
    let v ← attack (q:=q) w decode dummy A ks.1 (P.encrypt ks.1 m r)
    return decide (v=m)
  have b : ∀ ks, probOutput (f ks) true ≤ (q:ℝ≥0∞) * probOutput (g ks) true := by
    intro ks
    apply (ENNReal.toReal_le_toReal probOutput_ne_top (ENNReal.mul_ne_top (ENNReal.natCast_ne_top _) probOutput_ne_top)).mp
    simpa only [ENNReal.toReal_mul,ENNReal.toReal_natCast] using for_pk P w decode left dummy A ks.1 (budget ks.1)
  change (probOutput (P.keygen >>= f) true).toReal ≤ (q:ℝ) * (probOutput (P.keygen >>= g) true).toReal
  rw [← ENNReal.toReal_natCast q,← ENNReal.toReal_mul]
  apply ENNReal.toReal_mono (ENNReal.mul_ne_top (ENNReal.natCast_ne_top _) probOutput_ne_top)
  simp only [probOutput_bind_eq_tsum,←ENNReal.tsum_mul_left]; apply ENNReal.tsum_le_tsum; intro ks
  simpa only [mul_left_comm] using mul_le_mul_left' (b ks) (probOutput P.keygen ks)

end
end Frodo.Security.Figure5Reveal
