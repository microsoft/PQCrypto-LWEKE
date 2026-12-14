import SecurityProofs.AppendixC.UJointGame
import SecurityProofs.GHS.Tagged

/-! Reindex the two independent random functions of GHS Figure 7.
The key selects a coordinate of a coin row and a component of the
internal ciphertext in the final hash. Both changes are bijections
on whole tables, so they preserve adaptive queries and aborts. -/
namespace Frodo.Security.GHS.Theorem8
open Games OracleComp DeferredSampling UChallengeGame
open scoped Classical
noncomputable section

private def finalTables (PK M C S K : Type) :
    (Address (PK × M) C S → K) ≃ (Address M (PK × C) S → K) where
  toFun f a := f ((a.2.1.1, a.1), a.2.1.2, a.2.2)
  invFun f a := f (a.1.2, (a.1.1, a.2.1), a.2.2)
  left_inv _ := rfl
  right_inv _ := rfl

private theorem reindex {X Y : Type} [Fintype X] [Fintype Y] (e : X ≃ Y)
    (f : X → ℝ) (g : Y → ℝ) (h : ∀ x, f x = g (e x)) : mean f = mean g := by
  unfold mean
  rw [funext h, e.sum_comp, Fintype.card_congr e]

variable {PK M S C R K : Type}
  [Fintype PK] [Fintype M] [Fintype S] [Fintype C] [Fintype R] [Fintype K]
  [DecidableEq PK] [DecidableEq M] [DecidableEq S] [DecidableEq C] [DecidableEq R]
  [Nonempty PK] [Nonempty M] [Nonempty S] [Nonempty R] [Nonempty K] [SelectableType K]
  [∀ j, SelectableType ((STU.Oracles (PK × M) S C R K).range j)]
  [∀ j, SelectableType ((STU.Oracles M S (PK × C) (PK → R) K).range j)]

/-- Equal programs under the corresponding fixed tables have identical
distributions in the lazy ROM, including the probability of failure. -/
theorem rom_equiv (p : PublicComp (STU.Oracles (PK × M) S C R K) Bool)
    (q : PublicComp (STU.Oracles M S (PK × C) (PK → R) K) Bool)
    (h : ∀ (g : PK × M → S → R) (f : PK × M → C × S → K),
      STU.evaluate g f p =
        STU.evaluate (fun m s pk => g (pk,m) s) (fun m ct => f (ct.1.1,m) (ct.1.2,ct.2)) q) :
    evalDist (runROM p) = evalDist (runROM q) := by
  apply OptionT.ext
  apply evalDist_ext_probEvent
  intro x
  apply (ENNReal.toReal_eq_toReal_iff' probOutput_ne_top probOutput_ne_top).mp
  rw [UJointGame.averageG p x, UJointGame.averageG q x]
  apply reindex (rows PK M S R)
  intro g
  rw [MixedROM.runROM_as_mean, MixedROM.runROM_as_mean]
  apply reindex (finalTables PK M C S K)
  intro f
  rw [fixed_fixG, fixed_fixG]
  exact congrArg (fun a => (probOutput a x).toReal)
    (h (fun pm s => g (pm,s)) (fun pm ct => f (pm,ct)))

end
end Frodo.Security.GHS.Theorem8
