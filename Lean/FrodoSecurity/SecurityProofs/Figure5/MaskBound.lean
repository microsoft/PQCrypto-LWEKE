import SecurityProofs.Figure5.MaskAfter
import SecurityProofs.Figure5.MaskCCA

/-! The single-user Figure 4 reduction with arbitrary adaptive queries to
all three public oracles and decapsulation before and after its challenge. -/
namespace Frodo.Security.Figure5Mask
open Games OracleComp OracleSpec Figure5Game Figure5DecapGuess Figure5DecapGuessROMGame Figure5DecapGuessCCA
open Figure5DecapPatch USimulation
open scoped Classical ENNReal
noncomputable section
set_option maxHeartbeats 1200000
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K Z SS X : Type}
variable [DecidableEq C] [DecidableEq S] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
  [Fintype Z] [Nonempty Z] [Fintype SS] [Nonempty SS]
  [Fintype D] [Nonempty D] [Fintype R] [Nonempty R] [Fintype K] [Nonempty K]
  [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

open private mono_add from SecurityProofs.Figure5.DecapGuessCore
open private silent exposed_split from SecurityProofs.Figure5.MaskAfter

private theorem bind_bound (p : ProbComp X) (a b c : X → ProbComp Bool)
    (le : ∀ x, Pr (a x) ≤ Pr (b x)+Pr (c x)) :
    Pr (p >>= a) ≤ Pr (p >>= b) + Pr (p >>= c) := by
  have ext (x) : probOutput (a x) true ≤ probOutput (b x) true + probOutput (c x) true := by
    apply (ENNReal.toReal_le_toReal probOutput_ne_top (ENNReal.add_ne_top.mpr ⟨probOutput_ne_top,probOutput_ne_top⟩)).mp
    rw [ENNReal.toReal_add probOutput_ne_top probOutput_ne_top]
    exact le x
  have h := ENNReal.toReal_mono (ENNReal.add_ne_top.mpr ⟨probOutput_ne_top,probOutput_ne_top⟩) (mono_add p a b c ext)
  rwa [ENNReal.toReal_add probOutput_ne_top probOutput_ne_top] at h

/-- A single direct G₂-address event remains. The prefix is performed before
exposing the ciphertext and its independent session key. The prechallenge
budgets count one derivation and one final query per real decapsulation. -/
theorem indCCA_later_g2 (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (bd : bindsDerivation w) (bf : Figure5DecapExclusion.bindsCiphertext w) (inj : Function.Injective w.key)
    (pre : Pre PK D R K SS C S X) (post : Post PK D R K SS C S X) (qG qPre qPost : ℕ)
    (deriv : ∀ pk, Within gPre (pre pk) qG) (prefixBudget : ∀ pk, Within fPre (pre pk) qPre)
    (suffixBudget : ∀ x pk ct z, Within fCost (post x pk ct z) qPost)
    (ok : probFailure (runROM (indCCA (saltedFO P w) 1 1 (participant pre post))) = 0) :
    indAdvantage (runROM (indCCA (saltedFO P w) 1 1 (participant pre post))) ok ≤
      Pr (setup P S Z >>= fun v => runROM (afterEvent P w v.1.1 v.1.2 v.2.1 v.2.2.1 v.2.2.2 pre post)) +
        (qG:ℝ)/((Fintype.card M:ℝ)*Fintype.card S) + ((qPre+qPost:ℕ):ℝ)/Fintype.card K := by
  apply (indCCA_exposed P w bd bf inj pre post qPre qPost prefixBudget suffixBudget ok).trans
  apply add_le_add_left
  have hop := bind_bound (setup P S Z) _ _ _ (fun v =>
    exposed_split P w v.1.1 v.1.2 v.2.1 v.2.2.1 v.2.2.2 pre post)
  rw [add_comm] at hop
  apply hop.trans
  apply add_le_add_right
  unfold setup
  simp only [bind_assoc,pure_bind]
  apply STChance.bounded_continuation _ _ _ (by positivity); rintro ⟨pk,sk⟩
  apply STChance.bounded_continuation _ _ _ (by positivity); intro fb
  exact exposed_prefix_bound P w bd pk sk fb pre silent qG (deriv pk) (fun _ _ _ => trivial)

end
end Frodo.Security.Figure5Mask
