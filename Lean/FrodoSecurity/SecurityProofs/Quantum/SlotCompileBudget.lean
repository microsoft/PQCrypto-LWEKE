import SecurityProofs.Quantum.SlotCompile
import SecurityProofs.Quantum.MultiBudget

/-! Compiling uniform coins, public measurements, and register preparation
uses no public queries. Each classical or coherent oracle instruction is
charged once. -/
namespace Frodo.Security.QuantumSlotCompile
open Frodo Games Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA QuantumMultiSource OracleComp OracleSpec
open QuantumPuncture QuantumDecapInstrument Sequence USimulation QuantumMultiBudget
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {p : Profile} {Z A : Type} [Fintype Z] [Fintype A]

private theorem measure_fits (w : Z) (t : A → Program p (Register A Z) b) (g f d : ℕ)
    (ok : ∀ i, fits (t i) g f d) : fits (measure w t) g f d := by
  rintro ⟨i,z⟩
  cases i with
  | none => trivial
  | some a => exact ok a

private theorem compile_fits_aux (N : ℕ) (w : Z) (P : Code p Z) (b : Bool) (L g f d : ℕ)
    (cost : Within slotWeight P L) (cg : L≤g) (cf : L≤f) (cd : L≤d) :
    fits (compile N w P b) g f d := by
  induction P using OracleComp.inductionOn generalizing b L g f d with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨enough,next⟩ := cost
    rcases i with (n | op) | (ch | dec)
    · by_cases good : n≤N
      · change fits (if h : n≤N then _ else _) g f d
        rw [dif_pos good]
        apply measure_fits;intro a
        exact ih _ b L g f d (next _) cg cf cd
      · change fits (if h : n≤N then _ else _) g f d
        rw [dif_neg good];trivial
    · cases op with
      | rd1 | rd2 =>
        refine ⟨by change 1≤L at enough;omega,?_⟩
        apply measure_fits;intro a
        apply ih _ b (L-1) (g-1) f d (next _) <;> omega
      | rdF =>
        refine ⟨by change 1≤L at enough;omega,?_⟩
        apply measure_fits;intro a
        apply ih _ b (L-1) g (f-1) d (next _) <;> omega
      | g1 | g2 =>
        refine ⟨by change 1≤L at enough;omega,?_⟩
        apply ih () b (L-1) (g-1) f d (next ()) <;> omega
      | finalHash =>
        refine ⟨by change 1≤L at enough;omega,?_⟩
        apply ih () b (L-1) g (f-1) d (next ()) <;> omega
      | gate => exact ih () b L g f d (next ()) cg cf cd
      | observe => exact fun j => ih j.2 b L g f d (next _) cg cf cd
    · cases ch;cases b with
      | false => trivial
      | true => exact fun ct z => ih (ct,z) false L g f d (next _) cg cf cd
    · cases dec
      refine ⟨by change 1≤L at enough;omega,fun z => ?_⟩
      apply ih z b (L-1) g f (d-1) (next z) <;> omega

theorem compile_fits (N : ℕ) (w : Z) (P : Code p Z) (b : Bool) (L : ℕ)
    (cost : Within slotWeight P L) : fits (compile N w P b) L L L :=
  compile_fits_aux N w P b L L L L cost le_rfl le_rfl le_rfl
private theorem weight_one (i : Index) : slotWeight i≤1 := by
  rcases i with (n | op) | (u | u)
  · exact Nat.zero_le _
  · cases op <;> decide
  · cases u;decide
  · cases u;decide

theorem within_height (P : Code p Z) : Within slotWeight P (height P) := by
  induction P using OracleComp.inductionOn with
  | pure | failure => trivial
  | query_bind i x k ih =>
    change Within slotWeight _ (maxNext i (fun j => height (k j))+1)
    have weight := weight_one i
    refine ⟨by omega,fun j => ?_⟩
    apply (ih j).mono
    have bound := maxNext_ge i (fun j => height (k j)) j
    omega

theorem compile_native_fits (N : ℕ) (w : Z) (P : Code p Z) (b : Bool) :
    fits (compile N w P b) (height P) (height P) (height P) :=
  compile_fits N w P b (height P) (within_height P)

end
end Frodo.Security.QuantumSlotCompile
