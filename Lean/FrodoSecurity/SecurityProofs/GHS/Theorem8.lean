import SecurityProofs.GHS.Theorem8Game
import SecurityProofs.GHS.Theorem8ROM
import SecurityProofs.AppendixC.Lemma4PaperBound
import SecurityProofs.GHSCompat.Lemma4PaperBound

/-! Classical GHS Theorem 8 with a conservative multi-user loss. The source
is the point-query game of published Figure 7. The OW witness below has an
internal tagged ciphertext and a full public-key row of G per oracle read.
The point-query solver in Theorem8Point supplies off-list coordinates
privately. The ordinary-IND reduction internalizes these tables. Running
time and the tight constants in the paper remain open. -/
namespace Frodo.Security.GHS.Theorem8
open Games OracleComp OracleSpec USimulation Lemma4MultiUser UKeySeparation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1600000
variable {PK SK C M S R K α : Type} {u : ℕ}

/-- Every step of the compiler has exactly one corresponding oracle call.
This preserves pathwise bounds, including branches that later abort. -/
theorem encode_budget (pub : Fin u → PK) (a : OracleComp (Source u PK M S C R K) α)
    (cost : ((ℕ ⊕ (Unit ⊕ Unit)) ⊕ (Unit ⊕ Unit)) → ℕ)
    (n : ℕ) (ok : Within cost a n) : Within cost (compile pub a) n := by
  induction a using OracleComp.inductionOn generalizing n with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨hq,hk⟩ := ok
    rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
    · exact ⟨hq, fun y => ih y _ (hk y)⟩
    · rcases x with ⟨⟨pk,m⟩,s⟩
      exact ⟨hq, fun row => ih (row pk) _ (hk _)⟩
    · rcases x with ⟨⟨pk,m⟩,c,s⟩
      exact ⟨hq, fun y => ih y _ (hk y)⟩
    · exact ⟨hq, fun v => ih ((v.1.1.2,v.1.2),v.2) _ (hk _)⟩
    · rcases x with ⟨j,c,s⟩
      exact ⟨hq, fun y => ih y _ (hk y)⟩

variable [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype S] [Fintype R] [Fintype K]
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S] [DecidableEq R]
  [Nonempty PK] [Nonempty M] [Nonempty S] [Nonempty R] [Nonempty K] [SelectableType K]
  [∀ j, SelectableType ((STU.Oracles (PK × M) S C R K).range j)]
  [∀ j, SelectableType ((STU.Oracles M S (PK × C) (PK → R) K).range j)]

/-- Equality of the full lazy-ROM outcome distributions for every adaptive
attacker. The two games also have identical abort mass. -/
theorem game_law (P : STU.Base PK SK C M R) (A : Attack u PK M S C R K) (cap : ℕ) :
    evalDist (runROM (indCCA (kem P) u cap A)) =
    evalDist (runROM (indCCA (STU.u (STU.st (tagged P))) u cap (encode A))) :=
  rom_equiv _ _ (fixed_game P A cap)

theorem transfer (P : STU.Base PK SK C M R) (A : Attack u PK M S C R K) (cap : ℕ)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0) :
    ∃ legal : probFailure (runROM (indCCA (STU.u (STU.st (tagged P))) u cap (encode A))) = 0,
      indAdvantage (runROM (indCCA (kem P) u cap A)) ok =
        indAdvantage (runROM (indCCA (STU.u (STU.st (tagged P))) u cap (encode A))) legal := by
  have law := game_law P A cap
  have mass := congrArg (fun t : OptionT PMF Bool => t.run none) law
  have legal : probFailure
      (runROM (indCCA (STU.u (STU.st (tagged P))) u cap (encode A))) = 0 :=
    mass.symm.trans ok
  refine ⟨legal, ?_⟩
  have win := congrArg (fun t : OptionT PMF Bool => t.run (some true)) law
  refine (indAdvantage_eq _ ok).trans (Eq.trans ?_ (indAdvantage_eq _ legal).symm)
  exact congrArg (fun p : ℝ≥0∞ => 2 * |p.toReal - 1/2|) win

variable [SelectableType (PK → R)] [NeZero u]

/-- One randomized u-user OW-PCA solver for the row representation of GHS
salted encryption. Both public query budgets are explicit. -/
theorem exists_multiuser_owPCA (P : STU.Base PK SK C M R)
    (total : probFailure P.keygen = 0) (cap qH qD qG : ℕ) (hc : 0 < cap)
    (dummy : M) (A : Attack u PK M S C R K)
    (hf : ∀ pub, Within UQueryExtraction.fCost (A pub) qH)
    (hd : ∀ pub, Within UQueryExtraction.dCost (A pub) qD)
    (hg : ∀ pub, Within UQueryExtraction.gCost (A pub) qG)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0) :
    let p := UCandidateMachine.knownLimit u qH qD
    let g := qG + (if u = 1 then 0 else qD) + (u-1)*cap
    let N := u * cap
    ∃ B : Lemma2.Attacker u PK M S (PK × C) (PK → R),
      (∀ pub, Within pcoCost (B pub) p) ∧
      (∀ pub, Within STEventTrace.hashCost (B pub) (max g 1)) ∧
      indAdvantage (runROM (indCCA (kem P) u cap A)) ok ≤
        ((u + cap*u*(u-1) : ℕ) : ℝ) *
          searchAdvantage (runROM (owPCA (STU.st (K:=K) (tagged P)) u cap
            (fun pk => STSecret.withG (B pk)))) +
        ((u*p : ℕ) : ℝ) / Fintype.card M + (N : ℝ) * (STSecret.oneKeyFailure (tagged P) total).toReal +
        guessingTerm u cap qD (Fintype.card M) (Fintype.card S) := by
  obtain ⟨legal,eq⟩ := transfer P A cap ok
  dsimp only
  rw [eq]
  exact Lemma4.exists_multiuser_owPCA_budgets (tagged P) total cap qH qD qG hc dummy (encode A)
    (fun pk => encode_budget pk _ _ _ (hf pk)) (fun pk => encode_budget pk _ _ _ (hd pk))
    (fun pk => encode_budget pk _ _ _ (hg pk)) legal

/-- Explicit ordinary IND tests for the tagged PKE. The first two tests
use cap challenges, and the other two use one challenge each. -/
theorem multiuser_to_base_IND (P : STU.Base PK SK C M R) (total : probFailure P.keygen = 0)
    (cap qH qD qG t : ℕ) (dummy : M) (A : Attack u PK M S C R K)
    (hf : ∀ pub, Within UQueryExtraction.fCost (A pub) qH)
    (hd : ∀ pub, Within UQueryExtraction.dCost (A pub) qD)
    (hg : ∀ pub, Within UQueryExtraction.gCost (A pub) qG)
    (ok : probFailure (runROM (indCCA (kem P) u cap A)) = 0) :
    let p := UCandidateMachine.knownLimit u qH qD
    let g := qG + (if u = 1 then 0 else qD) + (u-1)*cap
    let N := u*cap
    indAdvantage (runROM (indCCA (kem P) u cap A)) ok ≤
      (u:ℝ)*Lemma4Reduction.base (tagged P) total cap g p t dummy
        (USelectLazy.solver (tagged P) cap dummy (encode A)) +
      ((cap*u*(u-1):ℕ):ℝ)*Lemma4Reduction.base (tagged P) total 1 1 0 1 dummy
        (pairSolver (S:=S) (tagged P)) +
      ((u*p:ℕ):ℝ)/Fintype.card M + (N:ℝ)*(STSecret.oneKeyFailure (tagged P) total).toReal +
      guessingTerm u cap qD (Fintype.card M) (Fintype.card S) := by
  obtain ⟨legal,eq⟩ := transfer P A cap ok
  dsimp only
  rw [eq]
  exact Lemma4.multiuser_to_base_IND (tagged P) total cap qH qD qG t dummy (encode A)
    (fun pk => encode_budget pk _ _ _ (hf pk)) (fun pk => encode_budget pk _ _ _ (hd pk))
    (fun pk => encode_budget pk _ _ _ (hg pk)) legal

end
end Frodo.Security.GHS.Theorem8
