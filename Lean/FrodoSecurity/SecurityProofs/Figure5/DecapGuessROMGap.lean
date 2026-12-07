import SecurityProofs.Figure5.DecapGuessROM

/-! Patch a chosen G₂ prekey and the F cell indexed by that new value.
A conditional inequality for every off-target table lifts to an open ROM
inequality on the original raw bitstring domain. -/
namespace Frodo.Security.Figure5DecapGuessROM
open Games OracleSpec OracleComp DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 600000
variable {D R K SS : Type} [Fintype D] [Fintype R] [Fintype K] [Fintype SS]
  [Nonempty D] [Nonempty R] [Nonempty K] [Nonempty SS]
  [SelectableType D] [SelectableType (R × K)] [SelectableType SS]

private theorem average_gap {I : Type} [Fintype I] [Nonempty I] (a b g : I → ℝ) (e : ℝ)
    (p : ∀ i, |a i-b i| ≤ g i+e) : |mean a - mean b| ≤ mean g + e := by
  rw [mean_sub]
  apply (abs_mean_le _).trans
  apply (mean_le _ _ p).trans_eq
  unfold mean; rw [Finset.sum_add_distrib,add_div]; congr 1; exact mean_const _

private theorem conditional (s : Finset Bits) (j : s) (fn : K → s) (d : s → D) (r : s → R)
    (Q : Tables D R K SS → SS → ℝ) (bad : Tables D R K SS → ℝ) (e : ℝ)
    (point : ∀ k : s → K, ∀ f : s → SS,
      |mean (fun v : K => mean (fun z : SS => Q (assemble s d r (Function.update k j v)
        (Function.update f (fn v) z)) z)) -
       mean (fun v : K => mean (fun z : SS => Q (assemble s d r (Function.update k j v) f) z))| ≤
        bad (assemble s d r k f) + e) :
    |mean (fun k : s → K => mean (fun f : s → SS => Q (assemble s d r k f) (f (fn (k j))))) -
      mean (fun k : s → K => mean (fun f : s → SS => mean (fun z : SS => Q (assemble s d r k f) z)))| ≤
        mean (fun k : s → K => mean (fun f : s → SS => bad (assemble s d r k f))) + e := by
  let score := fun (t : Tables D R K SS) => Q t (t.F (fn (t.G₂ j).2))
  have real := randomize s j fn d r score
  simp only [score,entry₂,entryF,Function.update_self] at real
  rw [real]
  let ide := fun k : s → K => mean (fun f : s → SS => mean (fun z : SS => Q (assemble s d r k f) z))
  rw [show mean ide = mean (fun k : s → K => mean (fun f : s → SS => mean (fun v : K => mean
        (fun z : SS => Q (assemble s d r (Function.update k j v) f) z)))) by
    rw [refresh j ide]; apply congrArg mean; funext k; exact mean_comm _]
  apply average_gap
  intro k
  exact average_gap _ _ _ _ (point k)

private abbrev H (D R K SS : Type) := hashSpec D R K SS
private abbrev Pr (p : ProbComp Bool) := (probOutput p true).toReal

/-- The target address is a function of the sampled G₁ digest. The final
address may depend on both components of the honest G₂ reply. -/
theorem conditional_gap (tag : Bits) (addr : D → Bits) (finish : R → K → Bits)
    (real ideal bad : PublicComp (H D R K SS) Bool) (Q : Tables D R K SS → SS → ℝ) (e : ℝ)
    (real_law : ∀ T, Pr (fixedTable T real) =
      let v := T.G₂ (addr (T.G₁ tag)); Q T (T.F (finish v.1 v.2)))
    (ideal_law : ∀ T, Pr (fixedTable T ideal) = mean (fun z => Q T z))
    (point : ∀ T : Tables D R K SS,
      let a := addr (T.G₁ tag)
      let r := (T.G₂ a).1
      let G := fun k : K => { T with G₂ := Function.update T.G₂ a (r,k) }
      |mean (fun k : K => mean (fun z : SS => Q { G k with F := Function.update T.F (finish r k) z } z)) -
        mean (fun k : K => mean (fun z : SS => Q (G k) z))| ≤ Pr (fixedTable T bad) + e) :
    |Pr (runROM real) - Pr (runROM ideal)| ≤ Pr (runROM bad) + e := by
  let as := Finset.univ.image addr
  let fs := Finset.univ.image (fun t : R×K => finish t.1 t.2)
  let s := support real ∪ support ideal ∪ support bad ∪ as ∪ fs ∪ {tag}
  have rsub : support real ⊆ s := by intro x hx; simp [s,hx]
  have isub : support ideal ⊆ s := by intro x hx; simp [s,hx]
  have bsub : support bad ⊆ s := by intro x hx; simp [s,hx]
  let ti : s := ⟨tag,by simp [s]⟩
  let ai : D → s := fun d => ⟨addr d,by have m : addr d ∈ as := Finset.mem_image_of_mem addr (Finset.mem_univ d); simp [s,m]⟩
  let fi : R → K → s := fun r k => ⟨finish r k,by
    have m : finish r k ∈ fs := Finset.mem_image_of_mem _ (Finset.mem_univ (r,k)); simp [s,m]⟩
  rw [show Pr (runROM real) = _ from average real s rsub true,
      show Pr (runROM ideal) = _ from average ideal s isub true,
      show Pr (runROM bad) = _ from average bad s bsub true]
  apply average_gap
  intro d
  apply average_gap
  intro r
  let j := ai (d ti)
  let f := fi (r j)
  have real_at (k : s → K) (fs : s → SS) : Pr (fixedTable (assemble s d r k fs) real) =
      Q (assemble s d r k fs) (fs (f (k j))) := by
    rw [real_law]
    change Q _ ((assemble s d r k fs).F _) = _
    rw [show (assemble s d r k fs).G₁ tag = d ti from entry₁ s d r k fs ti,
      show (assemble s d r k fs).G₂ (addr (d ti)) = (r j,k j) from entry₂ s d r k fs j]
    exact congrArg (Q _) (entryF s d r k fs (f (k j)))
  simp_rw [real_at,ideal_law]
  apply conditional s j f d r Q (fun T => Pr (fixedTable T bad)) e
  intro k fs
  let T := assemble s d r k fs
  have h := point T
  dsimp only at h
  rw [show T.G₁ tag = d ti from entry₁ s d r k fs ti,show T.G₂ (addr (d ti)) = (r j,k j) from entry₂ s d r k fs j] at h
  simp only [updateF,update₂]
  exact h

end
end Frodo.Security.Figure5DecapGuessROM
