import SecurityProofs.Quantum.DecapInstrument
import SecurityProofs.Quantum.ExtractSelectedMarked

/-! Correctness cost of the reread at the address selected during one
Figure 5 decapsulation. One shared ideal expansion table generates the
honest keys and every encryption throughout the oracle execution. -/
namespace Frodo.Security.QuantumDecapInstrument
open Frodo Figure5Profile Figure5Expansion Figure5MixtureSecurity
open QuantumExtract QuantumExtract.SelectedMarked QuantumPuncture ExtractableFrodoFailure
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
variable {X Z : Type} [LinearOrder X] [Fintype X] [Fintype Z]
set_option linter.unusedSectionVars false
set_option maxHeartbeats 700000

def honestKey (p : Profile) (base : Ietf.Primitives) (T : Table p) (a : Ietf.Bytes 16) (sk : Seed p)
    (r : Request p X) : Prop :=
  (r.pk,r.sk) = Algebraic.pkeKeygen (AlgebraicIetf.ops p (primitives p base T)) a sk

def wrongMass (pr : Ietf.Primitives) (r : Z → Request p X) (v : Amplitudes X (G2Answer p) Z) :=
  spectralMass (decompressed (fun z => targetFiber pr (r z)) v) (fun z => wrong pr (r z))

/-- A failure for any decoded message marks the same encryption seed as
a failure for the zero message, even when the request chose its ciphertext
and message address from the visible transcript. -/
private theorem wrong_mark (p : Profile) (base : Ietf.Primitives) (T : Table p) (a : Ietf.Bytes 16)
    (sk : Seed p) (r : Request p X) (key : honestKey p base T a sk r)
    (x : X) (h : DB X (G2Answer p)) (bad : wrong (primitives p base T) r (some x) h) :
    inFiber (markedAnswers p base T a sk (fun _ : X => Vector.replicate p.secBytes 0) x) (h x) := by
  obtain ⟨x',m,y,sel,_,read,_,fail⟩ := bad
  cases sel
  rw [read]
  simp only [inFiber,Option.elim_some,markedAnswers,Finset.mem_filter,Finset.mem_univ,true_and,decide_eq_true_eq]
  have pk := congrArg Prod.fst key
  have sec := congrArg Prod.snd key
  change r.pk = _ at pk
  change r.sk = _ at sec
  rw [pk,sec] at fail
  exact (table_failure_iff p base T a sk y.1 _).mpr ((table_failure_iff p base T a sk y.1 m).mp fail)

theorem wrong_le_selected (p : Profile) (base : Ietf.Primitives) (T : Table p)
    (a : Ietf.Bytes 16) (sk : Seed p) (r : Z → Request p X)
    (key : ∀ z, honestKey p base T a sk (r z)) (v : Amplitudes X (G2Answer p) Z) :
    let pr := primitives p base T
    wrongMass pr r v ≤ selectedMass (Finset.univ : Finset X).toList (fun z => targetFiber pr (r z))
      (markedAnswers p base T a sk (fun _ : X => Vector.replicate p.secBytes 0)) v := by
  intro pr
  unfold wrongMass spectralMass selectedMass
  apply Finset.sum_le_sum
  intro z _
  rw [Fintype.sum_option]
  have miss (h : DB X (G2Answer p)) : ¬wrong pr (r z) none h := by
    rintro ⟨x,m,y,eq,rest⟩
    cases eq
  simp only [miss,if_false,Finset.sum_const_zero,zero_add]
  apply Finset.sum_le_sum
  intro x _
  apply Finset.sum_le_sum
  intro h _
  by_cases bad : wrong pr (r z) (some x) h
  · have yes := wrong_mark p base T a sk (r z) (key z) x h bad
    simp only [bad,yes,if_true]
    rfl
  · simp only [bad,if_false]
    split <;> positivity

theorem wrong_run (p : Profile) (base : Ietf.Primitives) (T : Table p)
    (a : Ietf.Bytes 16) (sk : Seed p) (r : X × Z → Request p X)
    (key : ∀ z, honestKey p base T a sk (r z)) (ops : List (MarkedDB.Op X (G2Answer p) Z))
    (ψ : State (X × Z)) (unit : ‖ψ‖ = 1) :
    wrongMass (primitives p base T) r (amplitudes (MarkedDB.run ops (MarkedDB.initial ψ))) ≤
      2*(2*(MarkedDB.queryCount ops : ℝ)+1)^2*rate p T sk := by
  apply (wrong_le_selected p base T a sk r key _).trans
  apply selected_run_failure (Finset.univ : Finset X).toList (Finset.nodup_toList _) (fun x => Finset.mem_toList.mpr (Finset.mem_univ x)) _ _ _ (rate_nonneg p T sk) _ ops ψ unit
  intro x
  exact (address_rate p base T a sk _ x).le

/-- Averaging includes histories and request choices correlated with the
same expansion table. Only ordinary reads grow the marked compressed mass. -/
theorem mean_wrong_run (p : Profile) (base : Ietf.Primitives) (a : Ietf.Bytes 16) (sk : Seed p)
    (q : ℕ) (r : Table p → X × Z → Request p X) (key : ∀ T z, honestKey p base T a sk (r T z))
    (ops : Table p → List (MarkedDB.Op X (G2Answer p) Z)) (budget : ∀ T, MarkedDB.queryCount (ops T) ≤ q)
    (ψ : Table p → State (X × Z)) (unit : ∀ T, ‖ψ T‖=1) :
    mean (tableLaw p) (fun T => wrongMass (primitives p base T) (r T)
      (amplitudes (MarkedDB.run (ops T) (MarkedDB.initial (ψ T))))) ≤
      2*(2*(q:ℝ)+1)^2*(tableFailureMass p).toReal := by
  have each (T : Table p) := wrong_run p base T a sk (r T) (key T) (ops T) (ψ T) (unit T)
  have factor (T : Table p) : 2*(2*(MarkedDB.queryCount (ops T):ℝ)+1)^2 ≤ 2*(2*(q:ℝ)+1)^2 := by
    have n : (MarkedDB.queryCount (ops T) : ℝ) ≤ q := by exact_mod_cast budget T
    gcongr
  have avg := mean_mono (tableLaw p) (fun T _ => (each T).trans
    (mul_le_mul_of_nonneg_right (factor T) (rate_nonneg p T sk)))
  rw [mean_scale,mean_rate] at avg
  exact avg

/-- Numerical failure threshold from Table 4, for the profile's seeded
PKE and the fully decompressed verification event. -/
theorem table4_wrong_run (p : Profile) (base : Ietf.Primitives) (a : Ietf.Bytes 16) (sk : Seed p)
    (q : ℕ) (r : Table p → X × Z → Request p X) (key : ∀ T z, honestKey p base T a sk (r T z))
    (ops : Table p → List (MarkedDB.Op X (G2Answer p) Z)) (budget : ∀ T, MarkedDB.queryCount (ops T) ≤ q)
    (ψ : Table p → State (X × Z)) (unit : ∀ T, ‖ψ T‖=1) :
    mean (tableLaw p) (fun T => wrongMass (primitives p base T) (r T)
      (amplitudes (MarkedDB.run (ops T) (MarkedDB.initial (ψ T))))) <
      2*(2*(q:ℝ)+1)^2*table4 p :=
  (mean_wrong_run p base a sk q r key ops budget ψ unit).trans_lt
    (mul_lt_mul_of_pos_left (tableFailureMass_lt p) (by positivity))

end
end Frodo.Security.QuantumDecapInstrument
