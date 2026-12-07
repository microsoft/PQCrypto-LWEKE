import SecurityProofs.Figure5.G1Observer

/-! One-user Figure 4 with arbitrary adaptive G₁, G₂ and F queries
before and after its one challenge. G₁ is shared with the honest party.
The base test uses a fixed digest and a fixed off-key G₁ fixture selected
independently of the actual base experiment. -/
namespace Frodo.Security.Figure5AllPublic
open Games OracleSpec OracleComp Figure5Public Figure5Prefix Figure5Split USimulation
open Figure5Digest Figure5G1Observer
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C S M Z D R K SS X : Type}
abbrev Pre (PK D R K SS X : Type) := PK → RawObserver D R K SS X
abbrev Post (PK C S D R K SS X : Type) := X → PK → C×S → SS → RawObserver D R K SS Bool

def participant (pre : Pre PK D R K SS X) (post : Post PK C S D R K SS X) :=
  staged (fun pk => embedRaw (pre pk)) (fun x pk ct z => embedRaw (post x pk ct z))

def joined (pre : Pre PK D R K SS X) (post : Post PK C S D R K SS X) (pk : PK) (ct : C×S) (z : SS) :=
  pre pk >>= fun x => post x pk ct z

variable [DecidableEq C] [DecidableEq S] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
  [Fintype Z] [Nonempty Z] [Fintype SS] [Nonempty SS]
  [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

private def coins (P : ExplicitPKE PK SK C M R) (Z : Type) [Fintype Z] [Nonempty Z] :
    ProbComp (Bool×PK) := do
  let b ← uniform Bool
  let k ← P.keygen
  let _ ← uniform Z
  pure (b,k.1)

def intermediate (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pre : Pre PK D R K SS X) (post : Post PK C S D R K SS X) (d : D) :
    PublicComp (Figure5Digest.Raw D R K SS) Bool := do
  let e ← liftM (coins P Z)
  force (w.pk e.2) d (transcript P w (fun j => embedRaw (pre j)) (fun x j ct z => embedRaw (post x j ct z)) e.2 e.1)

/-- The digest is sampled independently before the base setup even though
the program explicitly chooses the special cell by the generated public key. -/
theorem choose_digest (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pre : Pre PK D R K SS X) (post : Post PK C S D R K SS X) :
    (evalDist (runROM (indCCA (saltedFO P w) 1 1 (participant pre post)))).run =
    (evalDist (($ᵗ D) >>= fun d => runROM (intermediate P w pre post d))).run := by
  apply evalDist_ext_probEvent; intro y
  rw [participant,closed_staged]
  simp only [intermediate,closed_coin]
  let rest := fun (e : Bool × PK) (d : D) => runROM
    (force (w.pk e.2) d (transcript P w (fun j => embedRaw (pre j)) (fun x j ct z => embedRaw (post x j ct z)) e.2 e.1))
  have c := STChance.output_comm (coins P Z) ($ᵗ D) rest y
  simpa only [coins,bind_assoc,pure_bind,rest] using c

/-- Once the independent digest and the off-key table have been fixed,
the entire game is an ordinary saltedFO game for the compiled observer. -/
theorem frozen_game (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pre : Pre PK D R K SS X) (post : Post PK C S D R K SS X) (H : Bits → D) (d : D) :
    (evalDist (runROM (Figure5G1Marginal.fixG1 H (intermediate P w pre post d)))).run =
    (evalDist (runROM (indCCA (saltedFO P (frozen w d)) 1 1
      (original (prepared w H d pre) (continued w H d post))))).run := by
  apply evalDist_ext_probEvent; intro y
  let p := fun pk => embed (D:=D) (prepared w H d pre pk)
  let k := fun x pk ct z => embed (D:=D) (continued w H d post x pk ct z)
  change _ = probOutput (runROM (indCCA (saltedFO P (frozen w d)) 1 1 (staged p k))) y
  rw [closed_staged]
  simp only [intermediate,Figure5G1Marginal.fixG1_bind,fix_coin,closed_coin,coins,bind_assoc,pure_bind]
  simp only [probOutput_bind_eq_tsum]
  congr 1; funext b; congr 1
  congr 1; funext ks; congr 1
  congr 1; funext zz; congr 1
  let game := runROM (Figure5G1Marginal.fixG1 H (force (w.pk ks.1) d
    (transcript P w (fun j => embedRaw (pre j)) (fun x j ct z => embedRaw (post x j ct z)) ks.1 b)))
  have each (e : D) : runROM (force ((frozen w d).pk ks.1) e (transcript P (frozen w d) p k ks.1 b)) = game := by
    exact congrArg runROM (transcript_law P w pre post H ks.1 b d e).symm
  simp_rw [each]
  change _ = ∑' e : D, probOutput ($ᵗ D) e * probOutput game y
  rw [ENNReal.tsum_mul_right,tsum_probOutput_eq_one ($ᵗ D) (probFailure_uniformOfFintype D),one_mul]

variable [Fintype D] [Nonempty D] [Fintype R] [Nonempty R] [SelectableType R]
  [Fintype K] [Nonempty K] [SelectableType K] [DecidableEq SS] [DecidableEq M]

/-- A G₁-aware observer may query arbitrary bitstrings before and after
its one challenge. The display counts G₂ and F queries over both phases.
Every G₁ query remains available without an extra loss term. -/
theorem to_indCPA (P : ExplicitPKE PK SK C M R) (total : probFailure P.keygen = 0)
    (w : Wire PK C M S D K Z) (inj : Function.Injective w.key)
    (decode : Bits → Option M) (left : ∀ m, decode (w.msg m) = some m) (dummy : M)
    (pre : Pre PK D R K SS X) (post : Post PK C S D R K SS X) (qG qF : ℕ)
    (hg : ∀ pk ct z, Within (rawCost Figure5Reveal.gCost) (joined pre post pk ct z) qG)
    (hf : ∀ pk ct z, Within (rawCost cost) (joined pre post pk ct z) qF)
    (ok : probFailure (runROM (indCCA (saltedFO P w) 1 1 (participant pre post))) = 0) :
    ∃ (d : D) (H : Bits → D),
      let B := Figure5RevealList.attack (frozen w d) decode
        (delayed (prepared w H d pre) (continued w H d post))
      indAdvantage (runROM (indCCA (saltedFO P w) 1 1 (participant pre post))) ok ≤
        indAdvantage (runROM (indCPA (STBaseIND.plain (STU.ofFrodo P)) 1 1
          (Figure5RevealListIND.adversary dummy qG B))) (Figure5RevealListIND.complete P total dummy qG B) +
          (qG:ℝ) / Fintype.card M + (qF:ℝ) / Fintype.card K := by
  obtain ⟨d,okd,hd⟩ := choose_case ($ᵗ D) SelectableType.probFailure_selectElem
    (fun d => SelectableType.mem_support_selectElem d) _ _ (choose_digest P w pre post) ok
  let program := intermediate P w pre post d
  let s := Figure5G1Marginal.cover program
  have dist := Figure5G1Marginal.law program s (Finset.Subset.refl s)
  obtain ⟨T,okT,hT⟩ := choose_case (uniform (s→D)) (by simp [uniform])
    (fun _ => by simp [uniform]) _ _ dist okd
  let H := Figure5G1Marginal.extend s T
  have same := frozen_game P w pre post H d
  have legal : probFailure (runROM (indCCA (saltedFO P (frozen w d)) 1 1
      (original (prepared w H d pre) (continued w H d post)))) = 0 :=
    (congrArg (fun pm => pm none) same).symm.trans okT
  refine ⟨d,H,hd.trans (hT.trans ?_)⟩
  apply le_trans _ (Figure5Prefix.to_indCPA P total (frozen w d) inj decode left dummy _ _ qG qF
    (delayed_budget w H d pre post _ qG hg) (delayed_budget w H d pre post _ qF hf) legal)
  simp only [Games.indAdvantage_eq]; unfold probOutput
  change 2 * |((evalDist (runROM (Figure5G1Marginal.fixG1 H program))).run (some true)).toReal-1/2| ≤ _
  rw [same]

end
end Frodo.Security.Figure5AllPublic
