import SecurityProofs.Figure5.PublicLazy

/-! Equate eager and lazy list outputs, then discharge the Figure 4 bound
with an actual base participant whose simulation never enumerates a cover. -/
namespace Frodo.Security.Figure5PublicLazy
open Games OracleComp OracleSpec Figure5Public Figure5G1Observer Figure5AllPublic
open Figure5Digest Figure5Reveal USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C S M Z D R K SS X Y : Type}
  [Fintype D] [Nonempty D] [SelectableType D] [Fintype R] [Nonempty R] [SelectableType R]
  [Fintype K] [Nonempty K] [SelectableType K] [Fintype SS] [Nonempty SS] [SelectableType SS]
  [SelectableType (R×K)] [DecidableEq SS]
  [Fintype M] [Nonempty M] [DecidableEq M] [Fintype S] [Nonempty S]

private theorem close_lift (p : ProbComp X) : runROM (liftM p : PublicComp (Raw D R K SS) X) = p := by
  have h := Figure5Public.closed_coin (O:=Raw D R K SS) p (fun x => pure x)
  have pure_out (x : X) : runROM (pure x : PublicComp (Raw D R K SS) X) = pure x := by
    simp [runROM,StateT.run'_eq]
  simpa only [pure_out,bind_pure] using h

/-- For arbitrary finite or infinite source types, and every given base
public key and ciphertext, the complete output-list law agrees with eager
sampling on any cover of the reachable G₁ addresses for this input. -/
theorem list_law (w : Wire PK C M S D K Z) (decode : Bits → Option M) (d : D)
    (pre : Pre PK D R K SS X) (post : Figure5AllPublic.Post PK C S D R K SS X) (pk : PK) (c : C)
    (s : Finset Bits) (hs : Figure5G1Marginal.cover (listProgram w decode d pre post pk c) ⊆ s) :
    (evalDist (runROM (listProgram w decode d pre post pk c))).run =
    (evalDist (uniform (s→D) >>= fun T => Figure5PublicRandomized.fixedList w decode pre post d
      (Figure5G1Marginal.extend s T) pk c)).run := by
  simpa only [list_fixed,close_lift] using (Figure5G1Marginal.law _ s hs)

private def scoreProgram (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (decode : Bits → Option M) (d : D) (pre : Pre PK D R K SS X)
    (post : Figure5AllPublic.Post PK C S D R K SS X) (q : ℕ) : PublicComp (Raw D R K SS) Bool := do
  let k ← liftM P.keygen
  let m ← liftM (uniform M)
  let r ← liftM ($ᵗ R)
  let xs ← listProgram w decode d pre post k.1 (P.encrypt k.1 m r)
  pure (decide (m ∈ xs.take q))

private theorem close_post (p : PublicComp (Raw D R K SS) X) (f : X → Y) :
    runROM (p >>= fun x => pure (f x)) = (runROM p >>= fun x => pure (f x)) :=
  Games.runROM_post p (fun x => some (f x))

private theorem score_closed (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (decode : Bits → Option M) (d : D) (pre : Pre PK D R K SS X) (post : Figure5AllPublic.Post PK C S D R K SS X) (q : ℕ) :
    runROM (scoreProgram P w decode d pre post q) =
      Figure5RevealListIND.recover q P (fun pk c => runROM (listProgram w decode d pre post pk c)) := by
  simp only [scoreProgram,Figure5RevealListIND.recover,closed_coin,close_post]

private theorem score_fixed (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (decode : Bits → Option M) (d : D) (H : Bits → D) (pre : Pre PK D R K SS X)
    (post : Figure5AllPublic.Post PK C S D R K SS X) (q : ℕ) :
    runROM (Figure5G1Marginal.fixG1 H (scoreProgram P w decode d pre post q)) =
      Figure5RevealListIND.recover q P (Figure5PublicRandomized.fixedList w decode pre post d H) := by
  simp only [scoreProgram,Figure5G1Marginal.fixG1_bind,fix_coin,list_fixed,closed_coin,
    Figure5RevealListIND.recover]
  rfl

variable [DecidableEq C] [DecidableEq S] [Fintype Z] [Nonempty Z]

/-- Compare at a fixed honest digest. A common finite cover is chosen in
the proof for the KEM game and list-recovery game together. -/
private theorem at_digest (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (inj : Function.Injective w.key)
    (decode : Bits → Option M) (left : ∀ m, decode (w.msg m) = some m)
    (pre : Pre PK D R K SS X) (post : Figure5AllPublic.Post PK C S D R K SS X) (qG qF : ℕ)
    (hg : ∀ pk ct z, Within (rawCost Figure5Reveal.gCost) (joined pre post pk ct z) qG)
    (hf : ∀ pk ct z, Within (rawCost Figure5Split.cost) (joined pre post pk ct z) qF)
    (d : D) (ok : probFailure (runROM (intermediate P w pre post d)) = 0) :
    indAdvantage (runROM (intermediate P w pre post d)) ok ≤ searchAdvantage
      (Figure5RevealListIND.recover qG P (fun pk c => runROM (listProgram w decode d pre post pk c))) +
        (qF:ℝ)/Fintype.card K := by
  let pen := intermediate P w pre post d
  let recg := scoreProgram P w decode d pre post qG
  let s := Figure5G1Marginal.cover pen ∪ Figure5G1Marginal.cover recg
  let f := fun T : s → D => Figure5PublicRandomized.fixedList w decode pre post d (Figure5G1Marginal.extend s T)
  have h := Figure5PublicRandomized.average_recover P qG (uniform (s→D)) (by simp [uniform])
    f _ ok _ (Figure5G1Marginal.law pen s Finset.subset_union_left) ((qF:ℝ)/Fintype.card K)
    (fun t leg => Figure5PublicRandomized.fixed_recover P w inj decode left pre post qG qF hg hf d _ leg)
  apply h.trans_eq
  congr 1
  unfold searchAdvantage; apply congrArg ENNReal.toReal
  rw [← Figure5PublicRandomized.commute,← score_closed]
  have law := Figure5G1Marginal.law recg s Finset.subset_union_right
  have eq := congrArg (fun f => f (some true)) law
  change probOutput (runROM recg) true = probOutput _ true at eq
  simpa only [recg,f,score_fixed] using eq.symm

theorem to_recover (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (inj : Function.Injective w.key)
    (decode : Bits → Option M) (left : ∀ m, decode (w.msg m) = some m)
    (pre : Pre PK D R K SS X) (post : Figure5AllPublic.Post PK C S D R K SS X) (qG qF : ℕ)
    (hg : ∀ pk ct z, Within (rawCost Figure5Reveal.gCost) (joined pre post pk ct z) qG)
    (hf : ∀ pk ct z, Within (rawCost Figure5Split.cost) (joined pre post pk ct z) qF)
    (ok : probFailure (runROM (indCCA (saltedFO P w) 1 1 (Figure5AllPublic.participant pre post))) = 0) :
    indAdvantage (runROM (indCCA (saltedFO P w) 1 1 (Figure5AllPublic.participant pre post))) ok ≤
      searchAdvantage (Figure5RevealListIND.recover qG P (recovery w decode pre post)) + (qF:ℝ)/Fintype.card K := by
  apply Figure5PublicRandomized.average_recover P qG ($ᵗ D) SelectableType.probFailure_selectElem
    _ _ ok _ (choose_digest P w pre post) _
  exact fun d => at_digest P w inj decode left pre post qG qF hg hf d

/-- One lazy ordinary one-challenge base IND tester for a two-stage
adversary with all three shared public random oracles. -/
theorem to_indCPA (P : ExplicitPKE PK SK C M R) (total : probFailure P.keygen = 0)
    (w : Wire PK C M S D K Z) (inj : Function.Injective w.key)
    (decode : Bits → Option M) (left : ∀ m, decode (w.msg m) = some m) (dummy : M)
    (pre : Pre PK D R K SS X) (post : Figure5AllPublic.Post PK C S D R K SS X) (qG qF : ℕ)
    (hg : ∀ pk ct z, Within (rawCost Figure5Reveal.gCost) (joined pre post pk ct z) qG)
    (hf : ∀ pk ct z, Within (rawCost Figure5Split.cost) (joined pre post pk ct z) qF)
    (ok : probFailure (runROM (indCCA (saltedFO P w) 1 1 (Figure5AllPublic.participant pre post))) = 0) :
    let B := recovery w decode pre post
    indAdvantage (runROM (indCCA (saltedFO P w) 1 1 (Figure5AllPublic.participant pre post))) ok ≤
      indAdvantage (runROM (indCPA (STBaseIND.plain (STU.ofFrodo P)) 1 1 (Figure5RevealListIND.adversary dummy qG B)))
        (Figure5RevealListIND.complete P total dummy qG B) + (qG:ℝ)/Fintype.card M + (qF:ℝ)/Fintype.card K :=
  (to_recover P w inj decode left pre post qG qF hg hf ok).trans
    (add_le_add_left (Figure5RevealListIND.to_indCPA P total dummy qG _) _)

end
end Frodo.Security.Figure5PublicLazy
