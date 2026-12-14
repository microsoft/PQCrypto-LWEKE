import SecurityProofs.GHS.PairScan
import SecurityProofs.AppendixC.USimulation

/-! Query each real or private comparison once, then read the table to
obtain the first-collision flag and the matching secret. -/
namespace Frodo.Security.GHS.Theorem7.Pair
open OracleComp OracleSpec USimulation UChallenge
open scoped Classical
noncomputable section

variable {u : ℕ} {PK SK : Type}

private def collectCells :
    List (Comparison u) → OracleComp (Comparison u →ₒ Bool) (Comparison u → Bool)
  | [] => pure (fun _ => false)
  | c :: cs => do
    let b ← liftM (query (spec:=Comparison u →ₒ Bool) () c)
    let t ← collectCells cs
    return Function.update t c b

private theorem collect_budget (cs : List (Comparison u)) :
    Within (fun _ => 1) (collectCells cs) cs.length := by
  induction cs with
  | nil => trivial
  | cons c cs ih =>
    rw [collectCells, List.length_cons]
    exact ⟨Nat.succ_le_succ (Nat.zero_le _), fun _ =>
      Within.bind ih (m:=0) (fun _ => trivial)⟩

private theorem collect_correct (bits : Comparison u → Bool) (cs : List (Comparison u)) :
    simulateQ (fixedHandler bits) (collectCells cs) =
      pure (fun i => if i ∈ cs then bits i else false) := by
  induction cs with
  | nil => simp [collectCells]
  | cons c cs ih =>
    simp only [collectCells, simulateQ_bind, Function.comp_def, simulateQ_pure,
      simulateQ_query, ih, pure_bind]
    simp only [fixedHandler, pure_bind]
    congr 1
    funext i
    by_cases eq : i = c
    · subst i
      simp
    · simp [eq]

def table (u : ℕ) : OracleComp (Comparison u →ₒ Bool) (Comparison u → Bool) :=
  collectCells Finset.univ.toList

theorem table_budget (u : ℕ) :
    Within (fun _ => 1) (table u) (u * (u-1)) := by
  simpa only [table, Finset.length_toList, Finset.card_univ, comparison_count] using
    collect_budget (Finset.univ : Finset (Comparison u)).toList

theorem table_correct (bits : Comparison u → Bool) :
    simulateQ (fixedHandler bits) (table u) = pure bits := by
  simp [table, collect_correct]

def countedScan (sk : Fin (u-1) → SK) (b : Bool) :
    OracleComp (Comparison u →ₒ Bool) (Bool × Option (Fin u × SK)) :=
  (fun t => scan t sk b) <$> table u

theorem scan_budget (u : ℕ) (sk : Fin (u-1) → SK) (b : Bool) :
    Within (fun _ => 1) (countedScan (u:=u) sk b) (u * (u-1)) :=
  Within.map (table_budget u) _

theorem countedScan_correct [DecidableEq PK] (pk : Fin u → PK)
    (ys : Fin (u-1) → PK × SK) (b : Bool) :
    simulateQ (fixedHandler (answers pk ys)) (countedScan (u:=u) (fun j => (ys j).2) b) =
      pure (decide (clear pk ys), pick pk ys b) := by
  simp only [countedScan, map_eq_bind_pure_comp, simulateQ_bind, Function.comp_def,
    table_correct, pure_bind, simulateQ_pure, scan_correct]

end
end Frodo.Security.GHS.Theorem7.Pair
