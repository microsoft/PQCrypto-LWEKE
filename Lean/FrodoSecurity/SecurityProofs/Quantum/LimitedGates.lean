import SecurityProofs.Quantum.LimitedQuery
import SecurityProofs.Quantum.MeasuredFreshPrefix
import SecurityProofs.Quantum.Figure5.MeasuredCompileLocal
import SecurityProofs.Quantum.Figure5.EarlyFMeasuredStep

/-! Matrix entries of a coherent public lookup, a compressed database basis
change and a measured response all admit bounded table dependence. -/
namespace Frodo.Security.QuantumLimitedTables
open Frodo QuantumPuncture QuantumExtract QuantumDecapInstrument Sequence Figure5MeasuredCCA
open Figure5Profile Figure5QuantumCPA
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 6000
set_option maxHeartbeats 160000
variable {A Y I X R Z : Type} [DecidableEq A] [Fintype Y] [Fintype I] [Fintype X] [LinearOrder X] [Fintype R] [Nonempty R] [Fintype Z]
abbrev Degrees (n : ℕ) (v : (A→Y)→EuclideanSpace ℂ I) := ∀i, Local A Y n (fun H => v H i)

theorem scale (n : ℕ) (c : ℂ) (f : (A→Y)→ℂ) (h : Local A Y n f) :
    Local A Y n (fun H => c*f H) := by
  simpa only [Nat.zero_add] using prod (constant (X:=A) (Y:=Y) 0 c) h

theorem choose_cell (n : ℕ) (a : A) (f : Y→(A→Y)→ℂ) (h : ∀y,Local A Y n (f y)) :
    Local A Y (n+1) (fun H => f (H a) H) := by
  classical
  let cond := fun (y : Y) (H : A→Y) => if y=H a then (1:ℂ) else 0
  have v (y : Y) : Local A Y 1 (cond y) :=
    Local.entry {a} (by simp) (fun w => if y=w ⟨a,by simp⟩ then 1 else 0)
  have total := sum Finset.univ (n+1) (fun y H => f y H*cond y H) (fun y _ => prod (h y) (v y))
  simpa [cond,mul_ite] using total

theorem gate_degree (n : ℕ) (U : Unitary I) (v : (A→Y)→State I) (deg : Degrees n v) :
    Degrees n (fun H => U (v H)) := by
  intro i
  simp_rw [matrix_action U]
  exact sum _ _ _ (fun j _ => scale _ _ _ (deg j))

theorem basis_degree (n : ℕ) (xs : List X) (v : (A→Y)→Amplitudes X R Z)
    (deg : ∀db z, Local A Y n (fun H => v H db z)) (db : QuantumDecapInstrument.DB X R) (z : Z) :
    Local A Y n (fun H => basisChange xs (v H) db z) := by
  induction xs generalizing db with
  | nil => exact deg db z
  | cons x l ih =>
    exact sum _ _ _ fun o _ => scale _ _ _ (ih _)

theorem change_degree (n : ℕ) (v : (A→Y)→Ket X R Z) (deg : Degrees n v) :
    Degrees n (fun H => Figure5MeasuredCompiler.changeDB (X:=X) (Y:=R) (Z:=Z) (v H)) := by
  rintro ⟨z,db⟩
  exact basis_degree n _ (fun H => amplitude (v H)) (fun db z => deg (z,db)) db z

open private Sequence.atTable from SecurityProofs.Quantum.DecapCircuit
theorem compute_degree (n : ℕ) (U : Unitary Z) (v : (A→Y)→Ket X R Z) (deg : Degrees n v) :
    Degrees n (fun H => compute (X:=X) (Y:=R) (Z:=Z) U (v H)) := by
  rintro ⟨z,db⟩
  exact gate_degree n U (fun H => Sequence.atTable (v H) db) (fun j => deg (j,db)) z

theorem port_degree {D : Type} (n : ℕ) (P : Port D Y Z) (address : D→A) (v : (A→Y)→Ket X R Z) (deg : Degrees n v) :
    Degrees (n+1) (fun H => compute (X:=X) (Y:=R) (Z:=Z) (fixedQuery P (H ∘ address)) (v H)) := by
  rintro ⟨z,db⟩
  exact choose_cell n (address (P.address z)) (fun y H => v H ((P.write y).symm z,db)) (fun y=>deg _)

theorem keep_degree (n : ℕ) (E : Finset I) (v : (A→Y)→State I) (deg : Degrees n v) :
    Degrees n (fun H => keep E (v H)) := by
  intro i
  by_cases mem : i∈E <;> simp only [keep,WithLp.equiv_symm_apply,PiLp.toLp_apply,mem,if_true,if_false]
  · exact constant _ _
  · exact deg _

theorem mass_degree (n : ℕ) (E : Finset I) (v : (A→Y)→State I) (deg : Degrees n v) :
    Local A Y (2*n) (fun H => (QROM.acceptMass E (v H):ℂ)) := by
  simp only [QROM.acceptMass,Complex.ofReal_sum]
  apply sum;intro i _
  have h := prod (deg i) (conj (deg i))
  change Local A Y (n+n) (fun H => v H i * (starRingEnd ℂ) (v H i)) at h
  simpa only [Complex.mul_conj,Complex.normSq_eq_norm_sq,two_mul] using h

end
end Frodo.Security.QuantumLimitedTables
