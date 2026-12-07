import SecurityProofs.Quantum.DecapSequenceGrowthStep
import SecurityProofs.Quantum.DecapPublicSchedule

/-! Sum the actual failure amplitudes at history-dependent requests along
the single simulated execution with a uniformly bounded number of G₂ calls. -/
namespace Frodo.Security.QuantumDecapInstrument.Sequence.Growth
open Frodo Figure5Profile QuantumExtract QuantumPuncture SelectedMarked
open Figure5Expansion ExtractableFrodoFailure
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 2000
set_option maxHeartbeats 1000000
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]
variable {p : Profile} {I J : Wires}

theorem mark_compute (U : Unitary Z) (B : X → Finset Y) (v : Ket X Y Z) :
    mark B (compress (X:=X) (Y:=Y) (Z:=Z) (compute U v)) = mark B (compress v) := by
  have eq : amplitude (X:=X) (Y:=Y) (Z:=Z) (compute U v) = visibleGate U (amplitude v) := rfl
  unfold compress
  rw [eq,basisChange_gate]
  unfold mark magnitude
  congr 1
  unfold bornWeight
  rw [Finset.sum_comm,Finset.sum_comm (f:=fun z db => ‖markedAmplitudes B _ db z‖^2)]
  apply Finset.sum_congr rfl; intro db _
  by_cases h : MarkedDB.marked B db
  · simp only [markedAmplitudes,h,if_true,visibleGate]
    rw [←PiLp.norm_sq_eq_of_L2 (fun _ : Z => ℂ), LinearIsometryEquiv.norm_map]
    exact PiLp.norm_sq_eq_of_L2 _ _
  · simp [markedAmplitudes,h]

def marks (p : Profile) (base : Ietf.Primitives) (T : Table p) (a : Ietf.Bytes 16) (sk : Seed p) :
    X → Finset (G2Answer p) := markedAnswers p base T a sk (fun _ => Vector.replicate p.secBytes 0)

def honest (p : Profile) (base : Ietf.Primitives) (T : Table p) (a : Ietf.Bytes 16) (sk : Seed p) :
    {I J : Wires} → Circuit p X I J → Prop
  | _,_,.done _ => True
  | _,_,.applyGate _ t | _,_,.read _ t => honest p base T a sk t
  | _,_,.decap r t => (∀ z, honestKey p base T a sk (r z)) ∧ honest p base T a sk t

def requestCount : {I J : Wires} → Circuit p X I J → ℕ
  | _,_,.done _ => 0
  | _,_,.applyGate _ t | _,_,.read _ t => requestCount t
  | _,_,.decap _ t => requestCount t + 1

private theorem local_failure (p : Profile) (base : Ietf.Primitives) (T : Table p)
    (a : Ietf.Bytes 16) (sk : Seed p) (r : Z → Request p X) (key : ∀ z, honestKey p base T a sk (r z))
    (v : Ket X (G2Answer p) Z) (unit : ‖v‖=1) (q : ℕ)
    (early : mark (marks p base T a sk) (compress v) ≤ (q:ℝ)*(2*Real.sqrt 2*Real.sqrt (rate p T sk))) :
    failingMass (primitives p base T) r v ≤ 2*(2*(q:ℝ)+1)^2*rate p T sk := by
  let B := marks (X:=X) p base T a sk
  have cap (x : X) : (B x).card/(Fintype.card (G2Answer p):ℝ) ≤ rate p T sk := (address_rate p base T a sk _ x).le
  apply (wrong_le_selected p base T a sk r key (compress v)).trans
  apply (selected_growth _ (Finset.nodup_toList _) (by simp) _ B _ cap _).trans
  rw [compress_weight,unit,one_pow,Real.sqrt_one,mul_one]
  have bound : mark B (compress v)+Real.sqrt 2*Real.sqrt (rate p T sk) ≤
      (2*(q:ℝ)+1)*Real.sqrt 2*Real.sqrt (rate p T sk) := by linarith only [early]
  apply (pow_le_pow_left₀ (by unfold mark magnitude; positivity) bound 2).trans_eq
  rw [mul_pow,mul_pow, Real.sq_sqrt (by norm_num : (0:ℝ)≤2),Real.sq_sqrt (rate_nonneg ..)]
  ring

private theorem exposure_prefix (p : Profile) (base : Ietf.Primitives) (T : Table p)
    (a : Ietf.Bytes 16) (sk : Seed p) (t : Circuit p X I J) (key : honest p base T a sk t)
    (q n : ℕ) (slots : n+responseSlots t ≤ q) (v : Ket X (G2Answer p) I) (unit : ‖v‖=1)
    (early : mark (marks p base T a sk) (compress v) ≤ (n:ℝ)*(2*Real.sqrt 2*Real.sqrt (rate p T sk))) :
    exposure (primitives p base T) (seedMass p) t v ≤ requestCount t *
      Real.sqrt (2*(2*seedMass p + 2*(2*(q:ℝ)+1)^2*rate p T sk)) := by
  let B := marks (X:=X) p base T a sk
  let ε := rate p T sk
  let pr := primitives p base T
  let c := 2*Real.sqrt 2*Real.sqrt ε
  have cap (x : X) : (B x).card/(Fintype.card (G2Answer p):ℝ) ≤ ε := (address_rate p base T a sk _ x).le
  induction t generalizing n with
  | done => simp [exposure,requestCount]
  | applyGate U t ih =>
    apply ih key n slots (compute U v) ((compute_norm U v).trans unit)
    rw [mark_compute]; exact early
  | read port t ih =>
    apply ih key (n+1) (by simp only [responseSlots] at slots; omega) (Sequence.query port v) (((Sequence.query port).norm_map _).trans unit)
    rw [compress_transform port v _ (by funext db z; rfl)]
    have delta := read_growth port B ε cap (compress v)
    rw [magnitude,compress_weight,Real.sqrt_sq (norm_nonneg _),unit,mul_one] at delta
    simp only [Nat.cast_add,Nat.cast_one,add_mul,one_mul]
    exact delta.trans (add_le_add_left early _)
  | decap r t ih =>
    obtain ⟨hk,ht⟩ := key
    have growth := step_growth pr r B ε cap v
    rw [unit,mul_one] at growth
    have after : mark B (compress (step true pr r v)) ≤ ((n+1:ℕ):ℝ)*c := by
      simp only [Nat.cast_add,Nat.cast_one,add_mul,one_mul]
      exact growth.trans (add_le_add_left early _)
    have tail := ih ht (n+1) (by simp only [responseSlots] at slots; omega)
      (step true pr r v) ((step_norm true pr r v).trans unit) after
    have nq : n ≤ q := by omega
    have bef : mark B (compress v) ≤ (q:ℝ)*c := early.trans (mul_le_mul_of_nonneg_right (by exact_mod_cast nq) (by positivity))
    have cost := local_failure p base T a sk r hk v unit q bef
    have one := Real.sqrt_le_sqrt (mul_le_mul_of_nonneg_left (add_le_add_right cost (2*seedMass p)) (by norm_num : (0:ℝ) ≤ 2))
    simp only [requestCount,exposure,Nat.cast_add,Nat.cast_one,add_mul,one_mul]
    exact (add_le_add one tail).trans_eq (add_comm _ _)

/-- All earlier public reads and simulated decapsulations grow the same failure
mark. Zero initial mark holds in particular for the empty compressed table. -/
theorem exposure_bound (p : Profile) (base : Ietf.Primitives) (T : Table p) (a : Ietf.Bytes 16) (sk : Seed p)
    (t : Circuit p X I J) (key : honest p base T a sk t) (q d : ℕ) (slots : responseSlots t ≤ q)
    (reqs : requestCount t ≤ d) (v : Ket X (G2Answer p) I) (unit : ‖v‖=1)
    (clean : mark (marks p base T a sk) (compress v) = 0) :
    exposure (primitives p base T) (seedMass p) t v ≤ d *
      Real.sqrt (2*(2*seedMass p + 2*(2*(q:ℝ)+1)^2*rate p T sk)) := by
  apply (exposure_prefix p base T a sk t key q 0 (by simpa using slots) v unit (by simp [clean])).trans
  exact mul_le_mul_of_nonneg_right (by exact_mod_cast reqs) (Real.sqrt_nonneg _)

end
end Frodo.Security.QuantumDecapInstrument.Sequence.Growth
