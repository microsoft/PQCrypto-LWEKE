import SecurityProofs.Quantum.Tagged.CPAMonitor
import SecurityProofs.Quantum.Tagged.Blind

/-! End-to-end front-loaded, depth-sensitive QROM CPA part of Theorem 2
for GHS25's actual key-tagged U∘ST, not Figure 5. -/
namespace Frodo.Security.QuantumTagged.CPA
open QROM QuantumPuncture Figure5MixtureSecurity
open SHAKEMatrix (flat)
open QuantumParallel.Controlled (Fits hit)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 7000
set_option maxHeartbeats 900000
open private Figure5MeasuredCCA.avg_pair from SecurityProofs.Quantum.Figure5.MeasuredPublic

variable {PK M S C R K W : Type} {u cap lanes w : ℕ}
variable [Fintype PK] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype C]
    [Fintype R] [Nonempty R] [Fintype K] [Nonempty K] [Fintype W]

def blindLoss (M S : Type) [Fintype M] [Fintype S] (u cap Q η : ℕ) : ℝ :=
  4*((Q*η:ℕ):ℝ)/(Fintype.card M:ℝ) + ((u*cap).choose (η+1):ℝ)/(Fintype.card S:ℝ)^η

private theorem marks_eq (s : Slot u cap → S) (m : Slot u cap → M) :
    (marks (PK:=PK) (C:=C) (fun i => (m i,s i))) = QuantumTagged.marks s m := by
  ext a
  have e : messageSalt a = QuantumTagged.addrPair a := by cases a <;> rfl
  rw [QuantumTagged.mem_marks]
  simp only [marks,Finset.mem_filter,Finset.mem_univ,true_and,e]
  apply exists_congr; intro i
  exact ⟨fun h => ⟨congrArg Prod.snd h, congrArg Prod.fst h⟩, fun h => Prod.ext h.2 h.1⟩

private theorem hit_salt_bound (eg : R → Word w) (ef : K → Word w)
    (A : Attack PK M S C K W u cap lanes w) (D Q η : ℕ)
    (fit : ∀ pk ct s z, Fits (A.tree pk ct s z) D Q)
    (pk : Fin u → PK) (ct : Slot u cap → C) (g : M×S→R) (f : Final PK M S C→K) (z : Slot u cap → K) :
    mean (flat (Slot u cap → S)) (fun s => mean (flat (Slot u cap → M)) (fun m =>
      hitAt eg ef A pk (fun i => (m i,s i)) ct g f z)) ≤ blindLoss M S u cap Q η := by
  simp only [hitAt,marks_eq]
  exact QuantumTagged.blind_uniform_salt (fun s => A.tree pk ct s z) (fun s => A.input pk ct s z)
    (fun _ => rom eg ef g f) (fun s => A.unit pk ct s z) D Q η (fun s => fit pk ct s z)

theorem monitor_blind (eg : R → Word w) (ef : K → Word w) (A : Attack PK M S C K W u cap lanes w)
    (D Q η : ℕ) (fit : ∀ pk ct s z, Fits (A.tree pk ct s z) D Q)
    (pk : Fin u → PK) (ct : Slot u cap → C) :
    mean (flat (Tape M S u cap)) (fun ms => monitor eg ef A pk ms ct) ≤ blindLoss M S u cap Q η := by
  let setup := (M×S→R) × (Final PK M S C→K) × (Slot u cap→K)
  let μ := flat setup
  let v := fun (x : setup) ms => hitAt eg ef A pk ms ct x.1 x.2.1 x.2.2
  have e (ms : Tape M S u cap) : monitor eg ef A pk ms ct = mean μ (fun x => v x ms) := by
    simp only [monitor,μ,setup,v,Figure5MeasuredCCA.avg_pair]
  simp only [e]
  rw [Figure5MeasuredCCA.mean_switch (flat (Tape M S u cap)) μ (fun ms x => v x ms)]
  apply (mean_mono μ (fun x _ => ?_)).trans_eq (const_mean μ _)
  rw [tape_split]
  exact hit_salt_bound eg ef A D Q η fit pk ct x.1 x.2.1 x.2.2

/-- The depth multiplies the monitored advantage, not the raw number of
public lanes. There is one PKE event tester for all users and targets. -/
theorem theoremtwo_cpa (keys : PMF (Fin u → PK)) (enc : PK → M → R → C)
    (eg : R → Word w) (ef : K → Word w) (A : Attack PK M S C K W u cap lanes w)
    (dummy : M) (D Q η : ℕ) (fit : ∀ pk ct s z, Fits (A.tree pk ct s z) D Q) :
    |game keys enc eg ef A true-game keys enc eg ef A false| ≤
      2*Real.sqrt ((D:ℝ)*(|Hybrid.win (pkeTest keys enc eg ef A dummy true)-
                            Hybrid.win (pkeTest keys enc eg ef A dummy false)|+blindLoss M S u cap Q η)) +
        ((u*cap).choose 2:ℝ)/((Fintype.card M:ℝ)*(Fintype.card S:ℝ)) :=
  game_gap_by_pke keys enc eg ef A dummy D Q fit _
    (pkeTest_ideal_bound keys enc eg ef A dummy _ (hit_salt_bound eg ef A D Q η fit))

end
end Frodo.Security.QuantumTagged.CPA
