import SecurityProofs.GHS.Theorem7
import SecurityProofs.GHS.Theorem8Point

/-! Composition in the classical ROM. Both endpoints have the original
ciphertext space. Re-indexing the tables internally avoids charging a
full row of public queries to the search solver in this composition.
The result concerns advantage and query counts, without a runtime model. -/
namespace Frodo.Security.GHS
open Games OracleComp USimulation Lemma4MultiUser UKeySeparation
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false

variable {PK SK M S C R K : Type} {u : ℕ} [SelectableType R]

/-- A complete one-user ordinary IND-CPA test with a given challenge cap. -/
structure Test (P : STU.Base PK SK C M R) (cap : ℕ) where
  adversary : Lemma2.BaseTest 1 PK M C
  legal : probFailure (Lemma2.experiment P cap adversary) = 0

def Test.adv {P : STU.Base PK SK C M R} {cap : ℕ} (B : Test P cap) :=
  advantage (Lemma2.experiment P cap B.adversary) B.legal

variable [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R]
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty PK] [Nonempty M] [Nonempty S] [Nonempty R]

private theorem tests [SelectableType (PK → R)] (P : STU.Base PK SK C M R)
    (total : probFailure P.keygen = 0) (c g p t : ℕ) (dummy : M)
    (A : Lemma2.Attacker 1 PK M S (PK × C) (PK → R)) :
    ∃ W H : Test P c, Lemma4Reduction.base (tagged P) total c g p t dummy A =
      Lemma2.correctedBound 1 c g p t (Fintype.card M) (Fintype.card S)
        (STSecret.oneKeyFailure P total).toReal (2 * W.adv) (2 * H.adv) := by
  let w := Lemma2.winTest (tagged P) c A dummy
  let h := Lemma2.hitTest (tagged P) c A dummy
  have okW := Lemma2.winTest_total (tagged P) total c A dummy
  have okH := Lemma2.hitTest_total (tagged P) total c A dummy
  refine ⟨⟨restore w, restore_total P c w okW⟩, ⟨restore h, restore_total P c h okH⟩, ?_⟩
  unfold Lemma4Reduction.base
  rw [failure_tagged P total, restore_advantage P c w okW, restore_advantage P c h okH]
  simp only [Test.adv, twice_advantage]

variable [Fintype K] [Nonempty K] [SelectableType K] [NeZero u]
  [∀ j, SelectableType ((STU.Oracles (PK × M) S C R K).range j)]

attribute [local instance] Theorem8.rowSampler Theorem8.rowOracles

/-- The published Figure 7 KEM, with adaptive G, H and decapsulation calls,
reduces to four complete tests against the original base PKE. W and H
test recovery and a hidden-address hit for a selected user. X and Y test
the corresponding events for a challenge submitted to another user. -/
theorem indCCA_to_indCPA (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap qH qD qG t : ℕ) (dummy : M) (A : Theorem8.Attack u PK M S C R K)
    (hf : ∀ pub, Within UQueryExtraction.fCost (A pub) qH)
    (hd : ∀ pub, Within UQueryExtraction.dCost (A pub) qD)
    (hg : ∀ pub, Within UQueryExtraction.gCost (A pub) qG)
    (ok : probFailure (runROM (indCCA (Theorem8.kem P) u cap A)) = 0) :
    let p := UCandidateMachine.knownLimit u qH qD
    let g := qG + (if u = 1 then 0 else qD) + (u-1)*cap
    let δ := (STSecret.oneKeyFailure P total).toReal
    let m := Fintype.card M
    let s := Fintype.card S
    ∃ (W H : Test P cap) (X Y : Test P 1),
      2 * advantage (runROM (indCCA (Theorem8.kem P) u cap A)) ok ≤
        (u:ℝ) * Lemma2.correctedBound 1 cap g p t m s δ (2 * W.adv) (2 * H.adv) +
        ((cap*u*(u-1):ℕ):ℝ) * Lemma2.correctedBound 1 1 1 0 1 m s δ (2 * X.adv) (2 * Y.adv) +
        ((u*p:ℕ):ℝ)/m + ((u*cap:ℕ):ℝ)*δ + guessingTerm u cap qD m s := by
  let p := UCandidateMachine.knownLimit u qH qD
  let g := qG + (if u = 1 then 0 else qD) + (u-1)*cap
  obtain ⟨W,H,hw⟩ := tests P total cap g p t dummy
    (USelectLazy.solver (tagged P) cap dummy (Theorem8.encode A))
  obtain ⟨X,Y,hx⟩ := tests P total 1 1 0 1 dummy (pairSolver (S:=S) (tagged P))
  refine ⟨W,H,X,Y,?_⟩
  have bound := Theorem8.multiuser_to_base_IND P total cap qH qD qG t dummy A hf hd hg ok
  dsimp only at bound
  rw [hw, hx, failure_tagged P total] at bound
  rw [twice_advantage]
  exact bound

end
end Frodo.Security.GHS
