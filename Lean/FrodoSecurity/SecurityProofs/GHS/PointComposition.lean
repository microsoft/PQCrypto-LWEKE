import SecurityProofs.GHS.Extraction
import SecurityProofs.GHS.PointBound

/-! Composition of the point-addressed Theorem 7 with the Theorem 8 extractor.
On a duplicate list the extractor makes at most one challenge and uses no
plaintext checks or public queries. Theorem 8 pays for duplicate keys once. -/
namespace Frodo.Security.GHS.Theorem8
open Games OracleComp USimulation
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1000000

variable {PK SK C M S R K : Type} {u : ℕ} [NeZero u]
  [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R] [Fintype K]
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty PK] [Nonempty M] [Nonempty S] [Nonempty R] [Nonempty K]
  [SelectableType K] [SelectableType R]
  [∀ j, SelectableType ((STU.Oracles (PK × M) S C R K).range j)]

/-- On every path the joint bound q on G and H transfers to G and
plaintext checks. The plaintext-check error term vanishes for qH = 0. -/
theorem point_to_indCPA (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap q qH qD t width : ℕ) (hc : 0 < cap) (dummy : M) (A : Attack u PK M S C R K)
    (queries : ∀ p, Within (UQueryExtraction.gCost + UQueryExtraction.fCost) (A p) q)
    (hf : ∀ p, Within UQueryExtraction.fCost (A p) qH)
    (hd : ∀ p, Within UQueryExtraction.dCost (A p) qD)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0) :
    ∃ (D : Lemma2.BaseTest u PK M C) (legal : probFailure (Lemma2.experiment P cap D) = 0),
      2 * advantage (runROM (indCCA (kem P) u cap A)) ok ≤
        4 * advantage (Lemma2.experiment P cap D) legal + (cap:ℝ)/Fintype.card M +
        Theorem7.saltCost u cap q width (Fintype.card M) (Fintype.card S) +
        (if qH = 0 then 0 else (q:ℝ) * delta P total u) +
        (qH:ℝ)/Fintype.card M + Survival.batch P total u cap +
        replay u cap qD (Fintype.card M) (Fintype.card S) + residual P u t := by
  have budget := extractor_budget P cap t dummy A
  have single : Theorem7.SingleOnDuplicates (extractor P cap t dummy A) := by
    intro pk bad
    let B := Extract.solver cap dummy (skip A)
    exact ⟨Duplicate.improve_no_reads P dummy t B pk bad,
      Duplicate.improve_no_checks P dummy t B pk bad, Duplicate.improve_few P dummy t B pk bad⟩
  obtain ⟨D, legal, h⟩ := Theorem7.point_bound P total cap q qH width dummy
    (extractor P cap t dummy A) (fun pk => budget.joint pk q (queries pk))
    (fun pk => budget.checks pk qH (hf pk)) single
  have bound := h.trans (add_le_add le_rfl (Theorem7.distinctCost_le P total u q qH))
  refine ⟨D, legal, (extraction P total cap qH qD t hc dummy A hf hd ok).trans ?_⟩
  exact add_le_add_left (add_le_add_left (add_le_add_left (add_le_add_left bound _) _) _) _

end
end Frodo.Security.GHS.Theorem8
