import SecurityProofs.Figure5.MultiToIND

/-! Single-list-test form of the Figure 5 multi-user reduction. A worst
user and slot exist for each fixed attacker in every nonempty experiment. -/
namespace Frodo.Security.Figure5Profile
open Frodo Games OracleComp USimulation Figure5Game
open Figure5DecapGuess (gCost fCost)
open Figure5CrossReject (decapsCost)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] bytesSampler

private theorem max_pair (f : Fin u → Fin cap → ℝ) (hu : 0 < u) (hc : 0 < cap) :
    ∃ j s, (∀ i t, f i t ≤ f j s) ∧
      (∑ i : Fin u, ∑ t : Fin cap, f i t) ≤ (u*cap : ℕ) * f j s := by
  let witness : Fin u × Fin cap := (⟨0,hu⟩,⟨0,hc⟩)
  obtain ⟨⟨j,s⟩,_,upper⟩ := Finset.exists_max_image Finset.univ
    (fun x : Fin u × Fin cap => f x.1 x.2) ⟨witness,Finset.mem_univ _⟩
  have hmax (i : Fin u) (t : Fin cap) : f i t ≤ f j s := upper (i,t) (Finset.mem_univ _)
  refine ⟨j,s,hmax,?_⟩
  calc
    _ ≤ ∑ _i : Fin u, ∑ _t : Fin cap, f j s :=
      Finset.sum_le_sum fun i _ => Finset.sum_le_sum fun t _ => hmax i t
    _ = (u*cap : ℕ) * f j s := by simp [mul_assoc]

/-- One concrete list distinguisher bounds normalized CCA advantage with
a factor of the number of user-slot pairs. The pair maximizes ordinary base
IND-CPA advantage among the explicit list tests produced by the reduction. -/
theorem multi_to_base_single (p : Profile) (pr : Ietf.Primitives) (u cap : ℕ) (A : Attacker p u)
    (qG qF qD : ℕ) (hg : ∀ pub, Within gCost (A pub) qG) (hf : ∀ pub, Within fCost (A pub) qF)
    (hd : ∀ pub, Within decapsCost (A pub) qD)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p pr) (wire p)) u cap A)) = 0)
    (hu : 0 < u) (hc : 0 < cap) :
    let g := qG+(u*cap-1)+qD
    let f := qF+(u*cap-1)+2*qD
    let listAdv := fun j s => listTestAdv p pr g (pairList p pr cap A j s)
    ∃ j : Fin u, ∃ s : Fin cap, (∀ i t, listAdv i t ≤ listAdv j s) ∧
      indAdvantage (runROM (indCCA (saltedFO (pke p pr) (wire p)) u cap A)) ok ≤
        (u*cap : ℕ) * (listAdv j s + pairCorrection p pr g f qD) := by
  obtain ⟨j,s,hmax,hsum⟩ := max_pair (pairBound p pr cap A qG qF qD) hu hc
  refine ⟨j,s,fun i t => ?_,?_⟩
  · simpa only [pairBound_eq,add_le_add_iff_right] using hmax i t
  · simpa only [pairBound_eq] using (multi_to_base_indCPA p pr u cap A qG qF qD hg hf hd ok).trans hsum

/-- With no receiver or no available challenge, the raw distinguishing gap
vanishes, regardless of query counts or aborts. -/
theorem multi_empty_gap (p : Profile) (pr : Ietf.Primitives) (u cap : ℕ) (A : Attacker p u)
    (empty : u = 0 ∨ cap = 0) :
    |Figure5Public.Pr (runROM (restore false (marked (pke p pr) (wire p) u cap A))) -
     Figure5Public.Pr (runROM (restore true (marked (pke p pr) (wire p) u cap A)))| = 0 := by
  apply le_antisymm _ (abs_nonneg _)
  let scheme := saltedFO (SS:=Field p) (pke p pr) (wire p)
  rw [← Figure5UserHybrid.game_restore,← Figure5UserHybrid.game_restore]
  apply (Figure5UserHybrid.raw_bound scheme u cap A).trans
  rcases empty with h|h
  · subst u; simp
  · subst cap
    apply Finset.sum_nonpos
    intro j _
    let B := Figure5UserHybrid.reduction scheme 0 j A
    have b := Figure5SlotHybrid.raw_bound scheme 0 B
    simpa only [Figure5SlotHybrid.gap,ProbComp.advantage₂',Figure5SlotHybrid.branch,Figure5SlotHybrid.eval,
      Figure5UserHybrid.game,Figure5UserHybrid.run_play,Finset.univ_eq_empty,Finset.sum_empty] using b

/-- The same boundary cases for the paper's normalized CCA advantage. -/
theorem multi_empty (p : Profile) (pr : Ietf.Primitives) (u cap : ℕ) (A : Attacker p u)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p pr) (wire p)) u cap A)) = 0)
    (empty : u = 0 ∨ cap = 0) :
    indAdvantage (runROM (indCCA (saltedFO (pke p pr) (wire p)) u cap A)) ok = 0 := by
  rw [Figure5Game.normalized]
  exact multi_empty_gap p pr u cap A empty

end
end Frodo.Security.Figure5Profile
