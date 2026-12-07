import SecurityProofs.Shared.DeferredSampling
import SecurityProofs.AppendixC.USimulation

/-! Single-challenge hop for the two-output Figure 5 oracle. The encryption
coins may be exposed by the ciphertext. The unrevealed prekey remains uniform
until the observer reads the challenge input of G₂. Both public query domains
may be infinite, in particular the type of arbitrary bitstrings. -/
namespace Frodo.Security.Figure5Split
open OracleComp OracleSpec DeferredSampling Games USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {D I R K O α : Type} [DecidableEq D] [DecidableEq I]

abbrev Spec (D I R K O : Type) := (D →ₒ R × K) ++ₒ (I →ₒ O)

def cost : Unit ⊕ Unit → ℕ
  | .inl _ => 0
  | .inr _ => 1

/-- Fix the public G₂ replies and forward every F request to the live table. -/
def run (g : D → R × K) (p : OracleComp (Spec D I R K O) α) : OracleComp (I →ₒ O) α :=
  p.construct' pure (fun i x _ next => match i,x,next with
    | .inl (),a,k => k (g a)
    | .inr (),a,k => OracleComp.lift (query () a) >>= k) failure

/-- Stop just before revealing the distinguished G₂ reply. Earlier F requests
remain visible to the hash monitor, even when this program then aborts. -/
def stop (a : D) (g : D → R × K) (p : OracleComp (Spec D I R K O) α) : OracleComp (I →ₒ O) α :=
  p.construct' pure (fun i x _ next => match i,x,next with
    | .inl (),b,k => if b = a then failure else k (g b)
    | .inr (),b,k => OracleComp.lift (query () b) >>= k) failure

def reveal (a : D) (g : D → R × K) (p : OracleComp (Spec D I R K O) α) : OracleComp (I →ₒ O) Bool :=
  p.construct' (fun _ => pure false) (fun i x _ next => match i,x,next with
    | .inl (),b,k => if b = a then pure true else k (g b)
    | .inr (),b,k => OracleComp.lift (query () b) >>= k) (pure false)

private theorem stop_budget (a : D) (g : D → R × K) (p : OracleComp (Spec D I R K O) α)
    (q : ℕ) (hq : Within cost p q) (T : I → O) : (contacts T (stop a g p)).card ≤ q := by
  induction p using OracleComp.inductionOn generalizing q with
  | pure | failure => exact Nat.zero_le _
  | query_bind i x k ih =>
    obtain ⟨h,nxt⟩ := hq; rcases i with ⟨⟩ | ⟨⟩
    · by_cases e : x = a
      · change (contacts T (if x = a then failure else _)).card ≤ _; rw [if_pos e]; exact Nat.zero_le _
      · change (contacts T (if x = a then failure else _)).card ≤ _; rw [if_neg e]; exact ih _ q (nxt _)
    · change (insert x (contacts T (stop a g (k (T x))))).card ≤ q
      have b := ih (T x) (q-1) (nxt _)
      have c := Finset.card_insert_le x (contacts T (stop a g (k (T x))))
      change 1 ≤ q at h; omega

variable [Fintype O] [Nonempty O] [SelectableType O] [DecidableEq O]

private abbrev read (i : I) (f : O → OracleComp (I →ₒ O) α) :=
  OracleComp.lift (query (spec:=I →ₒ O) () i) >>= f

private theorem asked_read (t i : I) (k : O → OracleComp (I →ₒ O) α) :
    asked t (read i k) = if i = t then pure true else read i (fun y => asked t (k y)) := rfl

private abbrev mass (p : ProbComp Bool) := (probOutput p true).toReal

private theorem f_contact (a : D) (g : D → R × K) (r : R) (k : K) (t : I)
    (p : OracleComp (Spec D I R K O) α) (c : Cache I O) :
    mass (lazyGame c (asked t (run (Function.update g a (r,k)) p))) ≤
      mass (lazyGame c (reveal a g p)) + mass (lazyGame c (asked t (stop a g p))) := by
  induction p using OracleComp.inductionOn generalizing c with
  | pure | failure => simp [mass,reveal,run,stop,asked,OracleComp.construct',lazyGame]
  | query_bind j x f ih =>
    rcases j with ⟨⟩ | ⟨⟩
    · change mass (lazyGame c (asked t (run _ (f (Function.update g a (r,k) x))))) ≤
        mass (lazyGame c (if x = a then pure true else _)) +
        mass (lazyGame c (asked t (if x = a then failure else _)))
      by_cases e : x = a
      · rw [if_pos e]
        have one : mass (lazyGame c (pure true : OracleComp (I →ₒ O) _)) = 1 := by simp [mass,lazyGame]
        rw [one]; exact (ENNReal.toReal_mono ENNReal.one_ne_top probOutput_le_one).trans (by simp)
      · rw [if_neg e,if_neg e,Function.update_of_ne e]; exact ih _ c
    · change mass (lazyGame c (asked t (read x (fun y => run _ (f y))))) ≤
        mass (lazyGame c (read x (fun y => reveal a g (f y)))) +
        mass (lazyGame c (asked t (read x (fun y => stop a g (f y)))))
      simp only [asked_read]
      by_cases e : x = t
      · simp only [if_pos e]; exact le_add_of_nonneg_left ENNReal.toReal_nonneg
      · simp only [if_neg e]
        cases hc : c () x with
        | some v =>
          have ev (f : O → OracleComp (I →ₒ O) Bool) : lazyGame c (read x f) = lazyGame c (f v) := lazy_hit c x v hc f
          simp only [ev]; exact ih v c
        | none =>
          have ev (f : O → OracleComp (I →ₒ O) Bool) : mass (lazyGame c (read x f)) =
              mean (fun y => mass (lazyGame (c.cacheQuery () x y) (f y))) := by
            rw [mass,show lazyGame c (read x f) = _ from lazy_miss c x hc f, uniform_then]
          simp only [ev]
          calc
            _ ≤ mean (fun v => mass (lazyGame (c.cacheQuery () x v) (reveal a g (f v))) +
              mass (lazyGame (c.cacheQuery () x v) (asked t (stop a g (f v))))) :=
              mean_le _ _ fun v => ih v _
            _ = _ := by simp [mass,mean,Finset.sum_add_distrib,add_div]

variable [Fintype K] [Nonempty K] [SelectableType K]

def real (a : D) (g : D → R × K) (r : R) (enc : K ↪ I)
    (A : O → OracleComp (Spec D I R K O) Bool) : ProbComp Bool := do
  let k ← $ᵗ K
  lazyGame ∅ (read (enc k) (fun z => run (Function.update g a (r,k)) (A z)))

def ideal (a : D) (g : D → R × K) (r : R) (A : O → OracleComp (Spec D I R K O) Bool) : ProbComp Bool := do
  let k ← $ᵗ K
  let z ← $ᵗ O
  lazyGame ∅ (run (Function.update g a (r,k)) (A z))

def revealed (a : D) (g : D → R × K) (A : O → OracleComp (Spec D I R K O) Bool) : ProbComp Bool := do
  let z ← $ᵗ O
  lazyGame ∅ (reveal a g (A z))

/-- Condition on the encryption coins r and any independent table away
from the distinguished G₂ input. Reading that input reveals (r,k).
The second error term counts guesses for the unrevealed prekey in F. -/
theorem gap (a : D) (g : D → R × K) (r : R) (enc : K ↪ I)
    (A : O → OracleComp (Spec D I R K O) Bool) (qF : ℕ) (budget : ∀ z, Within cost (A z) qF) :
    |(probOutput (real a g r enc A) true).toReal - (probOutput (ideal a g r A) true).toReal| ≤
      (probOutput (revealed a g A) true).toReal + qF / (Fintype.card K : ℝ) := by
  let F := fun k z => run (Function.update g a (r,k)) (A z)
  let hit := fun k => mass (($ᵗ O) >>= fun z => lazyGame ∅ (asked (enc k) (F k z)))
  let stopped := fun k => mass (($ᵗ O) >>= fun z => lazyGame ∅ (asked (enc k) (stop a g (A z))))
  have h (k : K) : hit k ≤ mass (revealed a g A) + stopped k := by
    simp only [hit,stopped,mass,revealed,uniform_then]
    calc _ ≤ mean (fun z => mass (lazyGame ∅ (reveal a g (A z))) +
           mass (lazyGame ∅ (asked (enc k) (stop a g (A z))))) :=
             mean_le _ _ fun z => f_contact a g r k (enc k) (A z) ∅
         _ = _ := by simp [mean,mass,Finset.sum_add_distrib,add_div]
  have sk := hidden_query_bound enc (fun z => stop a g (A z)) (Classical.choice ‹Nonempty O›) qF
    (fun T z => stop_budget a g _ qF (budget z) T)
  rw [uniform_then] at sk
  unfold real ideal
  rw [uniform_then, uniform_then, mean_sub]
  calc
    _ ≤ _ := abs_mean_le _
    _ ≤ mean hit := mean_le _ _ fun k => lazy_real_ideal_gap (enc k) (F k) (Classical.choice ‹Nonempty O›)
    _ ≤ mean (fun k => mass (revealed a g A) + stopped k) := mean_le _ _ h
    _ = mass (revealed a g A) + mean stopped := by
      conv_rhs => arg 1; rw [← mean_const (X:=K) (mass (revealed a g A))]
      simp [mean,Finset.sum_add_distrib,add_div]
    _ ≤ _ := add_le_add le_rfl sk

/-- A fresh random-oracle reply in the product range has exactly the same
output probabilities as independent draws of the two components. -/
theorem fresh_pair_law {U V Y : Type} [Fintype U] [Nonempty U] [SelectableType U]
    [Fintype V] [Nonempty V] [SelectableType V] [SelectableType (U × V)]
    (f : U → V → ProbComp Y) (y : Y) :
    (probOutput (($ᵗ (U × V)) >>= fun v => f v.1 v.2) y).toReal =
      (probOutput (($ᵗ U) >>= fun u => ($ᵗ V) >>= f u) y).toReal := by
  rw [uniform_then,uniform_then,mean_prod]
  apply congrArg mean; funext u; exact (uniform_then _ _).symm

/-- Sample any additional conditioning data before the two games. No finite
type or totality assumption on its law is needed: an aborted sample gives
no acceptance or reveal in either experiment. -/
theorem mixture_gap (d : ProbComp X) (realGame idealGame revealGame : X → ProbComp Bool)
    (b : ℝ) (hb : 0 ≤ b)
    (per : ∀ x, |(probOutput (realGame x) true).toReal - (probOutput (idealGame x) true).toReal| ≤
      (probOutput (revealGame x) true).toReal + b) :
    |(probOutput (d >>= realGame) true).toReal - (probOutput (d >>= idealGame) true).toReal| ≤
      (probOutput (d >>= revealGame) true).toReal + b := by
  induction d using OracleComp.inductionOn with
  | pure x => simpa using per x
  | failure => simpa using hb
  | query_bind n t k ih =>
    cases t
    have coin (f : Fin (n+1) → ProbComp Bool) :
        (probOutput (((liftM (query (spec:=unifSpec) n PUnit.unit)) : ProbComp _) >>= f) true).toReal =
          mean (fun v => (probOutput (f v) true).toReal) := uniform_then _ _
    simp only [bind_assoc,coin]
    rw [mean_sub]
    apply (abs_mean_le _).trans
    apply (mean_le _ _ ih).trans_eq
    conv_rhs => arg 2; rw [←mean_const (X:=unifSpec.range n) b]
    unfold mean
    rw [Finset.sum_add_distrib,add_div]

/-- The comparison only needs to hold for sampled fixtures. This is useful
for private tapes whose pathwise query bound is guaranteed on their support. -/
theorem mixture_gap_support (d : ProbComp X) (realGame idealGame revealGame : X → ProbComp Bool)
    (b : ℝ) (hb : 0 ≤ b)
    (per : ∀ x ∈ d.support, |(probOutput (realGame x) true).toReal - (probOutput (idealGame x) true).toReal| ≤
      (probOutput (revealGame x) true).toReal + b) :
    |(probOutput (d >>= realGame) true).toReal - (probOutput (d >>= idealGame) true).toReal| ≤
      (probOutput (d >>= revealGame) true).toReal + b := by
  let restrict := fun (g : X → ProbComp Bool) x => if x ∈ d.support then g x else pure false
  have same (g : X → ProbComp Bool) : probOutput (d >>= restrict g) true = probOutput (d >>= g) true := by
    simp only [probOutput_bind_eq_tsum]
    apply tsum_congr; intro x; by_cases h : x ∈ d.support
    · simp [restrict,h]
    · simp [(not_mem_support_iff_probOutput_eq_zero ..).mp h]
  rw [←same realGame,←same idealGame,←same revealGame]
  apply mixture_gap d _ _ _ b hb
  intro x; by_cases h : x ∈ d.support
  · simpa [restrict,h] using per x h
  · simpa [restrict,h] using hb

end
end Frodo.Security.Figure5Split
