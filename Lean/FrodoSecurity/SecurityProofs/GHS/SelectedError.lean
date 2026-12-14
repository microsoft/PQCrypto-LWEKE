import SecurityProofs.GHS.Simultaneous
import SecurityProofs.GHS.Correctness

/-! A false positive in the plaintext-checking step of published GHS
Theorem 8. After two challenges the first zero ciphertext is identifiable
from the transcript. Its checked decryption is always zero, even when
neither original plaintext was zero. We count only distinct-salt cases
with a nonzero fallback, so simultaneous collisions play no role. -/
namespace Frodo.Security.GHS.Theorem8.SelectedError
open OracleComp DeferredSampling
open scoped Classical ENNReal
noncomputable section

abbrev Symbol := Fin 64
abbrev Coin := Fin 4
abbrev GTable := (Unit × Symbol) × Symbol → Coin

def base : STU.Base Unit Unit Symbol Symbol Coin where
  keygen := pure ((), ())
  encrypt _ m r := if r = 0 then 0 else m
  decrypt _ c := some c

theorem total : probFailure base.keygen = 0 := by simp [base]

private theorem loss (k : Unit × Unit) (m : Symbol) :
    AdaptivePCO.loss base (PMF.uniformOfFintype Coin) k m =
      if m = 0 then 0 else 1/4 := by
  by_cases h : m = 0
  · simp [AdaptivePCO.loss, base, STU.Base.enc, STU.Base.dec, h]
  · simp only [AdaptivePCO.loss, tsum_fintype, base, STU.Base.enc, STU.Base.dec, Option.some.injEq, ite_eq_right h]
    have e (r : Coin) : ((if r = 0 then 0 else m) = m) ↔ r ≠ 0 := by
      split <;> simp_all [Ne.symm h]
    simp [e, PMF.uniformOfFintype_apply, Coin, one_div]

theorem delta_eq : delta base total 1 = 1/4 := by
  let law := CorrectnessBudget.sampleKeys (STSecret.keyLaw base total) 1
  have worst (k : Unit × Unit) :
      CorrectnessBudget.worstMessage (AdaptivePCO.loss base (PMF.uniformOfFintype Coin)) k = 1/4 := by
    apply le_antisymm
    · apply Finset.sup_le
      intro m _
      rw [loss]
      split <;> simp
    · refine le_trans ?_ (Finset.le_sup (Finset.mem_univ (1 : Symbol)))
      rw [loss,ite_eq_right (by decide)]
  unfold delta CorrectnessBudget.multiUserFailure CorrectnessBudget.mean
  simp only [worst, Finset.sup_const Finset.univ_nonempty, ← Finset.sum_mul]
  have one : ∑ ks, law ks = 1 := by simpa only [tsum_fintype] using law.tsum_coe
  rw [one, one_mul]
  norm_num [one_div]

private theorem split_at {X : Type} [DecidableEq X] [Fintype X] (x : X)
    (f : Coin → ({y // y ≠ x} → Coin) → ℝ) :
    mean (fun g : X → Coin => f (g x) (fun y => g y)) =
      mean (fun r => mean (f r)) := by
  let e := Equiv.funSplitAt x Coin
  let h := fun p : Coin × ({y // y ≠ x} → Coin) => f p.1 p.2
  change mean (fun g => h (e g)) = _
  have eq : mean (fun g => h (e g)) = mean h := by
    unfold mean
    rw [e.sum_comp, Fintype.card_congr e]
  exact eq.trans (mean_prod h)

/-- Distinct salts make the G entries independent even for equal messages. -/
private theorem fresh {X : Type} [DecidableEq X] [Fintype X] (x y : X) (ne : y ≠ x)
    (f : Coin → Coin → ℝ) :
    mean (fun g : X → Coin => f (g x) (g y)) =
      mean (fun a => mean (f a)) := by
  let j : {z // z ≠ x} := ⟨y,ne⟩
  refine (split_at x (fun r h => f r (h j))).trans ?_
  apply congrArg mean
  funext r
  exact (split_at j (fun s _ => f r s)).trans (by simp)

def ciphertext (g : GTable) (m s : Symbol) := (base.enc () m (g (((),m),s)),s)

/-- The candidate is zero. Choose the first zero component when available
and otherwise inspect the second challenge. -/
def selected (g : GTable) (m n s t : Symbol) : Symbol × Symbol :=
  let a := ciphertext g m s
  if a.1 = 0 then a else ciphertext g n t

def accepted (g : GTable) (m n s t : Symbol) : Prop :=
  STU.checked base (fun a b => g (((),a),b)) () () (selected g m n s t) = some 0

/-- The public zero test exactly predicts whether zero is accepted by
the ST decryption algorithm in Figure 6. -/
theorem accepted_zero (g : GTable) (m n s t : Symbol) :
    accepted g m n s t ↔ (selected g m n s t).1 = 0 := by
  unfold accepted
  rw [AdaptivePCO.checked_iff]
  simp [base, STU.Base.enc, STU.Base.dec]

theorem dec_zero (g : GTable) (m n s t : Symbol) (pass : accepted g m n s t) :
    UChallenge.fixed g ((Theorem7.st base).dec ((),()) (selected g m n s t)) =
      pure (some 0) := by
  rw [Theorem7.dec_eval, pass]

private theorem accept_iff (g : GTable) (m n s t : Symbol) (hm : m ≠ 0) (hn : n ≠ 0) :
    accepted g m n s t ↔ g (((),m),s) = 0 ∨ g (((),n),t) = 0 := by
  rw [accepted_zero]
  by_cases a : g (((),m),s) = 0 <;> by_cases b : g (((),n),t) = 0 <;>
    simp [selected, ciphertext, base, STU.Base.enc, a, b, hm, hn]

private theorem accept_mass (m n s t : Symbol) (hm : m ≠ 0) (hn : n ≠ 0) (hs : t ≠ s) :
    mean (fun g => if accepted g m n s t then (1:ℝ) else 0) = 7/16 := by
  simp_rw [accept_iff _ _ _ _ _ hm hn]
  rw [fresh (((),m),s) (((),n),t) (fun e => hs (congrArg Prod.snd e))
    (fun a b => if a = 0 ∨ b = 0 then 1 else 0)]
  simp only [mean, Coin, Fintype.card_fin, Fin.sum_univ_succ, Fin.sum_univ_zero]
  norm_num [show (2 : Fin 4) ≠ 0 by decide]

private theorem without (x : Symbol) (f : Symbol → ℝ) (v : ℝ)
    (hv : ∀ y, y ≠ x → f y = v) :
    mean (fun y => if y = x then 0 else f y) = 63/64*v := by
  have eq (y : Symbol) : (if y = x then 0 else f y) = v - if y = x then v else 0 := by
    by_cases h : y = x <;> simp [h, hv]
  simp only [eq, mean, Finset.sum_sub_distrib]
  simp [Symbol, nsmul_eq_mul]
  ring

/-- A subevent of an accepted candidate missing both hidden messages.
The independent draws are two plaintexts, the fallback, two salts and
one shared table G. The final hash output is irrelevant to selection. -/
def falseSelection : ℝ :=
  mean fun m : Symbol => if m = 0 then 0 else
    mean fun n : Symbol => if n = 0 then 0 else
      mean fun z : Symbol => if z = 0 then 0 else
        mean fun s : Symbol =>
          mean fun t : Symbol => if t = s then 0 else
            mean fun g => if accepted g m n s t then (1:ℝ) else 0

theorem falseSelection_eq : falseSelection = (63/64)^4 * (7/16) := by
  unfold falseSelection
  rw [without 0 _ ((63/64)^3 * (7/16))]
  · ring
  intro m hm
  rw [without 0 _ ((63/64)^2 * (7/16))]
  · ring
  intro n hn
  rw [without 0 _ (63/64 * (7/16))]
  · ring
  intro z _
  have each (s : Symbol) :
      mean (fun t => if t = s then 0 else
        mean fun g => if accepted g m n s t then (1:ℝ) else 0) = 63/64 * (7/16) :=
    without s _ _ (fun t ne => accept_mass m n s t hm hn ne)
  simp_rw [each, mean_const]

/-- The selected-error probability alone exceeds the single-key error
used in the proposed extraction step. -/
theorem selection_gap : delta base total 1 < falseSelection := by
  rw [delta_eq, falseSelection_eq]
  norm_num

end
end Frodo.Security.GHS.Theorem8.SelectedError
