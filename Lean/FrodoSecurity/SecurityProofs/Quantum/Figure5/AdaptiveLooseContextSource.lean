import SecurityProofs.Quantum.Figure5.AdaptiveLooseEarly

/-! A mixed source can select its complete strategy after the independent
expansion table is fixed. The ordinary public-key experiment uses that same
table both in the honest implementation and in the reduction. -/
namespace Frodo.Security.Figure5MeasuredCCA.Loose.Context
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence
open QuantumDecapInstrument.FirstFailure Figure5Expansion Figure5MixtureSecurity SHAKEMatrix
open Figure5ExpansionAtom ExtractableFrodoFailure
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option linter.unusedSectionVars false
set_option maxHeartbeats 500000
set_option maxRecDepth 6500
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]
open private Figure5MeasuredCCA.frozen_public Figure5MeasuredCCA.move_last from SecurityProofs.Quantum.Figure5.MeasuredPublic

def frozenSource (base : Ietf.Primitives) (T : Table p) (A : Strategy p Z) (b : Bool) : ℝ :=
  let pr := primitives p base T
  mean (flat (Coins p)) fun c => mean (flat (Raw p)) fun raw =>
    let v := restrictions p raw
    let u := setup pr c v.1 v.2.2
    direct pr u b v.2.1 (A.play u.pk) none (A.initial u.pk)

private theorem ordinary_source (base : Ietf.Primitives) (T : Table p) (A : Strategy p Z) (b : Bool) :
    frozenSource base T A b = mean (flat (Coins p)) (fun c =>
      mean (flat (G₁ p)) (fun g => mean (flat (F p)) (fun f =>
        let pr := primitives p base T
        ordinary pr (setup pr c g f) A b))) := by
  apply congrArg (mean (flat (Coins p)));funext c
  let pr := primitives p base T
  exact mean_xof (fun g h f => let u := setup pr c g f
                               direct pr u b h (A.play u.pk) none (A.initial u.pk))

private theorem fixed_sharp (base : Ietf.Primitives) (A : Table p → Strategy p Z) (b : QROM.Budget) (cap : ∀T,boundedStrategy (A T) b)
    (branch : Bool) (w : Z) (spread : b.gamma ≤ 8*p.seedSEBytes)
    (c : Coins p) (g : G₁ p) (f : F p) :
    let pr := primitives p base
    let u := fun T => setup (pr T) c g f
    |mean (tableLaw p) (fun T => ordinary (pr T) (u T) (A T) branch) -
      mean (tableLaw p) (fun T => simulator (pr T) (u T) (A T) branch w)| ≤
      QROM.simulationLoss b / 2 + 8*((b.q:ℝ)+1+b.qD)^2*(tableFailureMass p).toReal + exceptionalBound p := by
  intro pr u
  let tree := fun T => treeFor (pr T) (u T) (A T) branch w
  let ψ := fun T => fresh (p:=p) ((A T).initial (u T).pk)
  let a := (AlgebraicIetf.ops p base).matrixSeed c.2.1
  have hon (T) : honestTree p base T a c.1 (tree T) :=
    lower_honest base T a c.1 _ _ (setup_honest base T c g f) branch w ((A T).play (u T).pk) none 
  have bounds (T) : within (tree T) (b.q+1) b.qD :=
    lower_within _ _ branch w _ none b.q b.qF b.qD (cap T (u T).pk)
  have unit (T) : ‖ψ T‖=1 := (fresh_norm _).trans ((A T).unit _)
  have e := MeasuredComparison.sharp_branch_raw b p base a c.1 tree (b.q+1)
    (by unfold QROM.Budget.totalQueries; omega) hon bounds spread ψ unit
    (fun T => lower_visible (pr T) (u T) branch w _ none)
  let R := fun T => MeasNoRecord.run (pr T) true (tree T) (uniformTable (ψ T))
  have re (T) : R T = ordinary (pr T) (u T) (A T) branch :=
    uniform_lower (pr T) (u T) branch w ((A T).play (u T).pk) none ((A T).initial (u T).pk)
  change |mean (tableLaw p) R - _| ≤ _ at e
  simpa only [funext re,Nat.cast_add,Nat.cast_one] using! e


theorem table_late (base : Ietf.Primitives) (A : Table p → Strategy p Z) (B : QROM.Budget)
    (cap : ∀T,boundedStrategy (A T) B) (w : Z) (spread : B.gamma≤8*p.seedSEBytes) (delta : table4 p≤B.delta) (b : Bool) :
    |mean (tableLaw p) (fun T => frozenSource base T (A T) b) -
      mean (tableLaw p) (fun T => let pr := primitives p base T; coupled pr (seededKeys p pr) (A T) b false)| ≤
      QROM.simulationLoss B/2+QROM.correctnessLoss B+plantCost p B.q B.qD+((B.qF:ℝ)+B.qD)*PreHash.price p := by
  let pr := primitives p base
  let keys := fun T => seededKeys p (pr T)
  let S := fun T => frozenSource base T (A T) b
  let P := fun T => publicExperiment (pr T) (keys T) (A T) b w
  let L := fun T => coupled (pr T) (keys T) (A T) b false
  let μ := tableLaw p
  have raw : |mean μ S-mean μ P| ≤ QROM.simulationLoss B/2+
      8*((B.q:ℝ)+1+B.qD)^2*(tableFailureMass p).toReal+exceptionalBound p := by
    let ord := fun c g f T => ordinary (pr T) (setup (pr T) c g f) (A T) b
    let sim := fun c g f T => simulator (pr T) (setup (pr T) c g f) (A T) b w
    let C := flat (Coins p)
    let G := flat (G₁ p)
    let F₀ := flat (F p)
    have so : mean μ S=mean C (fun c => mean G (fun g => mean F₀ (fun f => mean μ (ord c g f)))) :=
      (congrArg (mean μ) (funext fun T => ordinary_source base T (A T) b)).trans
        (Figure5MeasuredCCA.move_last C G F₀ μ ord).symm
    have sp : mean μ P=mean C (fun c => mean G (fun g => mean F₀ (fun f => mean μ (sim c g f)))) :=
      (congrArg (mean μ) (funext fun T => (Figure5MeasuredCCA.frozen_public (pr T) (A T) b w).symm)).trans
        (Figure5MeasuredCCA.move_last C G F₀ μ sim).symm
    rw [so,sp]
    apply avg_gap;intro c
    apply avg_gap;intro g
    apply avg_gap;intro f
    exact fixed_sharp base A B cap b w spread c g f
  have after : |mean μ P-mean μ L| ≤ plantCost p B.q B.qD+((B.qF:ℝ)+B.qD)*PreHash.price p := by
    apply avg_gap;intro T
    let planted := draws (keys T) (fun u => plant (pr T) u (A T) b)
    have prep : |P T-planted|≤plantCost p B.q B.qD := by
      unfold P planted
      rw [group_public];unfold draws
      apply avg_gap;intro pk
      apply avg_gap;intro fb
      apply avg_gap;intro g
      apply avg_gap;intro f
      apply avg_gap;intro d
      exact local_gap _ _ (A T) b w B.q B.qF B.qD (cap T pk)
    have hash : |planted-L T|≤((B.qF:ℝ)+B.qD)*PreHash.price p := by
      unfold planted L
      rw [coupled_law]
      cases b with
      | true => exact early_cost _ _ _ B (cap T)
      | false => rw [false_early,sub_self,abs_zero]; unfold PreHash.price; positivity
    exact (abs_sub_le _ _ _).trans (add_le_add prep hash)
  have cost := MeasuredComparison.table4_cost B p (B.q+1) (by unfold QROM.Budget.totalQueries; omega) delta
  simp only [Nat.cast_add,Nat.cast_one] at cost
  change |mean μ S-mean μ L| ≤ _
  linarith [abs_sub_le (mean μ S) (mean μ P) (mean μ L)]

end
end Frodo.Security.Figure5MeasuredCCA.Loose.Context
