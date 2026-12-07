import SecurityProofs.AppendixC.STDummyStopped
import SecurityProofs.AppendixC.UChallengeGame

/-! At fixed challenge tapes and a fixed public hash table, the stopped
experiment evaluates to the finite averages used to count plaintext guesses
and repeated challenge addresses. -/
namespace Frodo.Security.STDummyTrace
open Games OracleComp OracleSpec STChallenge STCoinReplace STEventIND DeferredSampling UChallenge
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {M S R C PK SK α : Type} [DecidableEq M] [DecidableEq S] [DecidableEq C]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType R] [Fintype R] [Nonempty R]

private def scored (F : M × S → R) (p : PublicComp (H M S R) Bool) : ℝ :=
  (probOutput (fixed F p) true).toReal

private theorem scored_pure (F : M × S → R) (b : Bool) :
    scored F (pure b) = if b then 1 else 0 := by cases b <;> simp [scored,fixed]

private theorem scored_coin {Y : Type} [Fintype Y] [Nonempty Y] [SelectableType Y]
    (F : M × S → R) (k : Y → PublicComp (H M S R) Bool) :
    scored F ((liftM ($ᵗ Y) : PublicComp (H M S R) Y) >>= k) = mean (fun y => scored F (k y)) := by
  unfold scored fixed
  rw [simulateQ_bind,UChallengeGame.unif_forward,uniform_then]
  rfl

private theorem scored_read (F : M × S → R) (a : M × S) (k : R → PublicComp (H M S R) Bool) :
    scored F (read a >>= k) = scored F (k (F a)) := by
  unfold scored fixed UChallenge.read
  rw [simulateQ_query_bind]
  change (probOutput (pure (F a) >>= _) true).toReal = _
  rw [pure_bind]
  rfl

/-- Exact acceptance of the executable stopped monitor with fixed salts,
messages and a fixed public hash table. Independent encryption coins and
private attacker coins are the remaining sources of randomness. -/
theorem fixed_monitor (P : STU.Base PK SK C M R) (pk : Fin u → PK) (dummy : M) (F : M × S → R)
    (s : Index u cap → S) (m : Index u cap → M) (A : Body u M S R C α)
    (ctr : Counter u cap) (pub hid : Finset (M × S)) :
    (probOutput (fixed F (monitor idOracle
      (fun j i => pure (m (j,i),s (j,i))) (fun j _ => (basePKE (S:=S) P).enc (pk j) dummy)
      A ctr pub hid)) true).toReal = stopped F (fun j r => P.enc (pk j) dummy r) s m A ctr pub hid := by
  induction A using OracleComp.inductionOn generalizing ctr pub hid with
  | pure x => exact scored_pure F false
  | failure => exact scored_pure F false
  | query_bind i x k ih =>
    rcases i with (n | ⟨⟩) | ⟨⟩
    · cases x
      change scored F ((liftM ($ᵗ Fin (n+1)) : PublicComp (H M S R) _) >>= _) = mean _
      rw [scored_coin]
      exact congrArg mean (funext (fun y => ih y ctr pub hid))
    · change scored F (if x ∈ hid then _ else _) = (if x ∈ hid then _ else _)
      by_cases hit : x ∈ hid
      · rw [if_pos hit,if_pos hit]; exact scored_pure F true
      · rw [if_neg hit,if_neg hit]
        change scored F (read x >>= _) = _
        rw [scored_read]
        exact ih (F x) ctr (insert x pub) hid
    · change scored F (if room : (ctr.entries x).length < cap then _ else _) =
        (if room : (ctr.entries x).length < cap then _ else _)
      by_cases room : (ctr.entries x).length < cap
      · rw [dif_pos room,dif_pos room,pure_bind]
        let a := address s m (x,⟨_,room⟩)
        change scored F (if a ∈ pub ∨ a ∈ hid then _ else _) = (if a ∈ pub ∨ a ∈ hid then _ else _)
        by_cases hit : a ∈ pub ∨ a ∈ hid
        · rw [if_pos hit,if_pos hit]; exact scored_pure F true
        · rw [if_neg hit,if_neg hit]
          change scored F (((liftM ($ᵗ R) : PublicComp (H M S R) R) >>= fun r => pure (P.enc (pk x) dummy r)) >>= _) = mean _
          rw [bind_assoc]
          simp_rw [pure_bind]
          rw [scored_coin]
          exact congrArg mean (funext fun r => ih (P.enc (pk x) dummy r,a.2) _ _ _)
      · rw [dif_neg room,dif_neg room]; exact scored_pure F false

end
end Frodo.Security.STDummyTrace
