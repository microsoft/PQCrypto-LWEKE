import SecurityProofs.AppendixC.STEventTape
import SecurityProofs.AppendixC.STEventTrace
import SecurityProofs.AppendixC.STDummyTrace
import SecurityProofs.AppendixC.STDummyMonitor

/-! The repeated-pair and plaintext-guess bounds for the actual adaptive
dummy branch of the Figure 7 hash-event distinguisher. -/
namespace Frodo.Security.STDummyTrace
open Games OracleComp OracleSpec STChallenge STCoinReplace STEventIND STEventTrace DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {M S R C PK SK α : Type} [DecidableEq M] [DecidableEq S] [DecidableEq C]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType R] [Fintype R] [Nonempty R]

private theorem mean_rotate {I J K : Type} [Fintype I] [Fintype J] [Fintype K] (f : I → J → K → ℝ) :
    mean (fun i => mean (fun j => mean (f i j))) =
      mean (fun k => mean (fun i => mean (fun j => f i j k))) := by
  simp_rw [mean_comm (fun j k => f _ j k)]
  rw [mean_comm]

theorem online_bound (P : STU.Base PK SK C M R) (pk : Fin u → PK) (dummy : M)
    (A : Body u M S R C α) (cap qG qP width : Nat) (within : USimulation.Within ordinaryCost A (qG+qP)) :
    searchAdvantage (runROM (online P pk dummy false A (Hist.empty : Counter u cap) ∅ ∅)) ≤
      ((qG+qP:Nat):ℝ)*width/Fintype.card M +
      ((u*cap).choose (width+1):ℝ)/(Fintype.card S:ℝ)^width +
      ((u*cap).choose 2:ℝ)/((Fintype.card M:ℝ)*Fintype.card S) := by
  rw [STEventTape.online_as_tapes]
  simp only [searchAdvantage,MixedROM.runROM_as_mean,STEventTape.frozen,fixed_monitor]
  rw [mean_rotate]
  exact (mean_le _ _ (fun F => stopped_bound F (fun j r => P.enc (pk j) dummy r) A qG qP width within)).trans
    (le_of_eq (mean_const _))

/-- Each original plaintext check contributes one public (message,salt) address.
Pair repeats and salt overload count all users of the untagged coin hash. -/
theorem branch_bound (P : STU.Base PK SK C M R) (u cap : Nat) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Full u M S C R) (Fin u × M)) (qG qP width : Nat)
    (hg : ∀ pk, USimulation.Within hashCost (A pk) qG)
    (hp : ∀ pk, USimulation.Within USimulation.pcoCost (A pk) qP) :
    searchAdvantage (runROM (STEventIND.branch P u cap dummy false A)) ≤
      ((qG+qP:Nat):ℝ)*width/Fintype.card M +
      ((u*cap).choose (width+1):ℝ)/(Fintype.card S:ℝ)^width +
      ((u*cap).choose 2:ℝ)/((Fintype.card M:ℝ)*Fintype.card S) := by
  change (probOutput (UChallenge.close ∅ (drawKeys (H:=H M S R) (liftM P.keygen) u >>= _)) true).toReal ≤ _
  rw [lift_keys,UChallenge.close_draw]
  apply STChance.bounded_continuation _ _ _ (by positivity)
  intro keys
  let pk := fun j => (keys j).1
  exact online_bound P pk dummy (compile P pk (A pk)) cap qG qP width
    (compile_budget P pk (A pk) (hg pk) (hp pk))


end
end Frodo.Security.STDummyTrace
