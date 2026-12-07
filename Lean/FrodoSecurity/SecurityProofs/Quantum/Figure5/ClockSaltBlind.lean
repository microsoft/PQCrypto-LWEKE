import SecurityProofs.Quantum.Figure5.ClockBlind
import SecurityProofs.Quantum.Figure5.ExpansionTransfer.SeededBlind

/-! The final ideal-game blinding calculation for a resolved physical clock.
The clock itself may depend on public keys, bodies, and salts. In the ideal
seeded-design label law the body masking does not make those inputs depend
on the hidden message tape. -/
namespace Frodo.Security.Figure5ClockBlind
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture Figure5MultiParallelCPA Figure5MixtureSecurity
open QuantumParallel.Shared.AddressClock
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5Profile.finitePub Figure5QuantumCPA.bodyFinite
set_option linter.unusedSectionVars false
set_option maxRecDepth 7000
set_option maxHeartbeats 400000
variable {p : Profile} {I : Type} [Fintype I] {u c : ℕ}

/-- A normalized ordinary reference with a fixed clock cap. The marks are
supplied only to its terminal score, after the address is emitted. -/
structure Clock (I A : Type) [Fintype I] (Q : ℕ) where
  tree : Tree I A
  input : State I
  unit : ‖input‖ = 1
  fit : Fits tree Q

def Clock.success {A : Type} [Fintype A] {Q : ℕ} (C : Clock I A Q) (marks : Finset A) : ℝ :=
  ∑ a ∈ marks, (recover C.tree C.input C.unit Q C.fit (some a)).toReal

private theorem success_cap {A : Type} [Fintype A] {Q : ℕ} (C : Clock I A Q) (pos : 0<Q)
    (S : Finset A) : C.success S ≤ 1 := by
  unfold Clock.success
  rw [recover_event C.tree C.input C.unit Q C.fit pos]
  have b := (Finset.sum_le_sum_of_subset_of_nonneg (Finset.subset_univ S)
    (fun a _ _ => ENNReal.toReal_nonneg) :
    (∑ a ∈ S, (recover C.tree C.input C.unit Q C.fit (some a)).toReal) ≤
      ∑ a, (recover C.tree C.input C.unit Q C.fit (some a)).toReal)
  rw [recover_event C.tree C.input C.unit Q C.fit pos S, recover_event C.tree C.input C.unit Q C.fit pos Finset.univ] at b
  apply b.trans
  have hQ : (0:ℝ)<Q := by exact_mod_cast pos
  apply (div_le_iff₀ hQ).mpr
  simpa only [C.unit,one_pow,mul_one,one_mul] using addressMass_total_le C.tree C.input Q C.fit

/-- The excluded salt configurations are charged once, not once per query
or per physical clock choice. The adversary and the clock may depend on the
whole salt tape, and the hidden message and prekey tapes are jointly uniform. -/
theorem uniform_salt_recovery {Q : ℕ} (pos : 0<Q) (η : ℕ)
    (C : (Slot u c → Salt p) → Clock I (Addr p) Q) :
    mean (SHAKEMatrix.flat (Slot u c → Salt p)) (fun salts =>
      mean (SHAKEMatrix.flat (MultiSecrets p u c)) (fun hidden =>
        (C salts).success (multiMarked p salts hidden))) ≤
      (η : ℝ)/Fintype.card (Field p) +
        (((u*c).choose (η+1):ℕ):ℝ)/(Fintype.card (Salt p):ℝ)^η := by
  let μ := SHAKEMatrix.flat (Slot u c → Salt p)
  let ν := SHAKEMatrix.flat (MultiSecrets p u c)
  let E := fun salts : Slot u c → Salt p => if saltBounded (p:=p) η salts then (0:ℝ) else 1
  let K : ℝ := (η : ℝ)/Fintype.card (Field p)
  have point (salts : Slot u c → Salt p) :
      mean ν (fun hidden => (C salts).success (multiMarked p salts hidden)) ≤ K + E salts := by
    by_cases good : saltBounded η salts
    · have h := recovery_le η salts good (C salts).tree (C salts).input (C salts).unit Q (C salts).fit pos
      simpa only [ν,mean,SHAKEMatrix.flat,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,ENNReal.toReal_natCast,
        ←Finset.mul_sum,mul_comm (a:=(Fintype.card (MultiSecrets p u c):ℝ)⁻¹),←div_eq_mul_inv,←Finset.sum_div,
        Clock.success,E,ite_eq_left good,add_zero,K] using h
    · have h : mean ν (fun hidden => (C salts).success (multiMarked p salts hidden)) ≤ 1 :=
        (mean_mono ν (fun hidden _ => success_cap (C salts) pos _)).trans_eq (const_mean ν 1)
      exact h.trans (by dsimp only [E]; rw [ite_eq_right good]; exact le_add_of_nonneg_left (by unfold K; positivity))
  have avg := mean_mono μ (fun s _ => point s)
  rw [mean_add,const_mean] at avg
  exact avg.trans (add_le_add_right (overloaded_salt_prob (p:=p) (u:=u) (c:=c) η) K)

end
end Frodo.Security.Figure5ClockBlind
