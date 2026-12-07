import SecurityProofs.Figure5.MixtureListGame
import SecurityProofs.Figure5.MixtureSecurity

/-! One ordinary base IND-CPA participant selects a user and a challenge slot
uniformly, independently of the shared table and the base challenge. -/
namespace Frodo.Security.Figure5RandomPair
open Frodo Ietf Games OracleComp Figure5Profile Figure5RevealIND Figure5MixtureSecurity
open Frodo.KEM (Profile)
open scoped Classical ENNReal BigOperators
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 800000
attribute [local instance] Figure5Profile.bytesSampler
open private Figure5RevealListIND.branch from SecurityProofs.Figure5.RevealListIND

private theorem repair_uniform {X E : Type} [Fintype E] [Nonempty E]
    (d : X) (f : E → ProbComp X) :
    repair d (uniform E >>= f) = (uniform E >>= fun x => repair d (f x)) := by
  classical
  simp only [uniform,uniformSelectFinset_def]
  cases h : (Finset.univ : Finset E).toList with
  | nil => have eq := congrArg List.length h; simp at eq
  | cons a l =>
    rw [uniformSelectList_cons]
    simp only [bind_map_left,Function.comp_def]
    rfl

private theorem bit_mix {E PK SK C M R : Type} [Fintype E] [Nonempty E] [Fintype M] [Nonempty M]
    [DecidableEq M] [SelectableType R] (P : ExplicitPKE PK SK C M R) (m₀ : M) (q : ℕ)
    (B : E → Figure5RevealListIND.Attack PK C M) (out : Bool) :
    probOutput (STChallenge.bitGame (Figure5RevealListIND.branch P m₀ q
      (Figure5PublicRandomized.mix (uniform E) B))) out =
      probOutput (uniform E >>= fun e => STChallenge.bitGame (Figure5RevealListIND.branch P m₀ q (B e))) out := by
  let setupCoins : ProbComp (Bool × PK × C × M) := do
    let b ← uniform Bool
    let ks ← P.keygen
    let m ← uniform M
    let r ← $ᵗ R
    pure (b,ks.1,P.encrypt ks.1 (if b then m else m₀) r,m)
  let finish := fun e (z : Bool × PK × C × M) => do
    let xs ← repair [] (B e z.2.1 z.2.2.1)
    pure (decide (z.2.2.2 ∈ xs.take q) == z.1)
  have eq := STChance.output_comm (uniform E) setupCoins finish out
  simpa only [STChallenge.bitGame,Figure5RevealListIND.branch,
    Figure5PublicRandomized.mix,repair_uniform,bind_assoc,pure_bind,setupCoins,finish] using eq.symm

private theorem select_law {E : Type} [Fintype E] [Nonempty E] (p : Profile) (pr : Primitives) (q : ℕ)
    (B : E → Figure5RevealListIND.Attack (Pub p) (Body p) (Field p)) (out : Bool) :
    probOutput (listGame p pr q (Figure5PublicRandomized.mix (uniform E) B)) out =
      probOutput (uniform E >>= fun e => listGame p pr q (B e)) out := by
  simp only [listGame,Figure5RevealListIND.closed]
  exact bit_mix _ _ _ _ _

/-- Probability program used inside the single ordinary list test. The
chosen pair index is an independent private coin. -/
def test (p : Profile) (pr : Primitives) (u c : ℕ) [NeZero u] [NeZero c] (A : Attacker p u) :
    Figure5RevealListIND.Attack (Pub p) (Body p) (Field p) :=
  Figure5PublicRandomized.mix (uniform (Fin u × Fin c)) (fun js => pairList p pr c A js.1 js.2)

theorem fixed_sum (p : Profile) (pr : Primitives) (u c : ℕ) [NeZero u] [NeZero c]
    (A : Attacker p u) (g : ℕ) :
    (∑ j : Fin u, ∑ s : Fin c, signedList p pr g (pairList p pr c A j s)) =
      (u*c : ℕ) * signedList p pr g (test p pr u c A) := by
  let x (j : Fin u) (s : Fin c) := (probOutput (listGame p pr g (pairList p pr c A j s)) true).toReal
  have mass := congrArg ENNReal.toReal (select_law p pr g (fun js : Fin u × Fin c => pairList p pr c A js.1 js.2) true)
  rw [UCCAAverage.uniform_mass] at mass
  change _ = (∑ js : Fin u × Fin c, x js.1 js.2) / Fintype.card (Fin u × Fin c) at mass
  rw [Fintype.sum_prod_type,Fintype.card_prod,Fintype.card_fin,Fintype.card_fin] at mass
  unfold signedList NoiseSigned.signed
  change (∑ j : Fin u, ∑ s : Fin c, 2*(x j s-1/2)) =
    (u*c : ℕ)*(2*((probOutput (listGame p pr g (test p pr u c A)) true).toReal-1/2))
  rw [show (probOutput (listGame p pr g (test p pr u c A)) true).toReal = _ from mass]
  simp only [mul_sub,Finset.sum_sub_distrib,← Finset.mul_sum,Finset.sum_const,Finset.card_univ,
    Fintype.card_fin,nsmul_eq_mul,Nat.cast_mul]
  have hu : (u:ℝ) ≠ 0 := Nat.cast_ne_zero.mpr (NeZero.ne u)
  have hc : (c:ℝ) ≠ 0 := Nat.cast_ne_zero.mpr (NeZero.ne c)
  field_simp

/-- All signed conditional gaps become the advantage of one tester in the
once-sampled shared setup. No choice of sign or index depends on the table. -/
theorem mixed_bound {T : Type} [Fintype T] (μ : PMF T) (p : Profile) (pr : T → Primitives)
    (u c : ℕ) [NeZero u] [NeZero c] (A : T → Attacker p u) (g : ℕ) :
    mean μ (fun t => ∑ j : Fin u, ∑ s : Fin c, signedList p (pr t) g (pairList p (pr t) c (A t) j s)) ≤
      (u*c : ℕ) * Figure5MixtureList.advantage μ p pr g (fun t => test p (pr t) u c (A t)) := by
  simp_rw [fixed_sum]
  rw [mean_scale]
  exact mul_le_mul_of_nonneg_left (Figure5MixtureList.signed_le μ p pr g _) (Nat.cast_nonneg _)

end
end Frodo.Security.Figure5RandomPair
