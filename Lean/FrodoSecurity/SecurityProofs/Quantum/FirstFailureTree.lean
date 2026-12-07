import SecurityProofs.Quantum.FirstFailureStep
import SecurityProofs.Quantum.ClassicalDecapTree

/-! A single first failing extracted plaintext along a measurement-adaptive
Frodo decapsulation strategy. The bound charges all G₂ lookups and one
ordinary reread for each simulated decapsulation. -/
namespace Frodo.Security.QuantumDecapInstrument.FirstFailure
open Frodo Figure5Profile QuantumExtract QuantumPuncture SelectedMarked
open Sequence Sequence.Growth Figure5Expansion ExtractableFrodoFailure Measured Figure5MixtureSecurity
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 2000
set_option maxHeartbeats 900000
variable {X Z Y : Type} [LinearOrder X] [Fintype X] [Fintype Z] [Fintype Y] [Nonempty Y] {p : Profile}

def honestTree (p : Profile) (base : Ietf.Primitives) (T : Table p) (a : Ietf.Bytes 16) (sk : Seed p) :
    Tree p X Z → Prop
  | .done _ => True
  | .gate _ t | .read _ t => honestTree p base T a sk t
  | .observe _ t => ∀ k, honestTree p base T a sk (t k)
  | .decap r t => honestKey p base T a sk r ∧ ∀ k, honestTree p base T a sk (t k)

def within : Tree p X Z → ℕ → ℕ → Prop
  | .done _,_,_ => True
  | .gate _ t,g,d => within t g d
  | .read _ t,g,d => 0 < g ∧ within t (g-1) d
  | .observe _ t,g,d => ∀ o, within (t o) g d
  | .decap _ t,g,d => 0 < d ∧ ∀ k, within (t k) g (d-1)

private theorem visible_restrict (xs : List X) (label : Z → Z) (o : Z) (v : Amplitudes X Y Z) :
    basisChange xs (restrict (fun _ => label) o v) = restrict (fun _ => label) o (basisChange xs v) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    funext db z
    by_cases e : label z=o <;> simp [basisChange,ih,switch,restrict,e]

theorem mark_visible (B : X → Finset Y) (label : Z → Z) (v : Ket X Y Z) :
    ltwo (fun o => stateMark B (visible label v o)) = stateMark B v := by
  have eq (o : Z) : compress (visible label v o) = restrict (fun _ => label) o (compress v) :=
    visible_restrict _ label o (amplitude v)
  simp only [stateMark,eq,restrict_mark]

theorem fail_nonneg (pr : Ietf.Primitives) (t : Tree p X Z) (v : Ket X (G2Answer p) Z) :
    0 ≤ fail pr t v := by
  induction t generalizing v with
  | done => exact le_rfl
  | gate _ _ ih | read _ _ ih => exact ih _
  | observe _ _ ih => exact Finset.sum_nonneg fun i _ => ih i _
  | decap r tail ih =>
    apply Finset.sum_nonneg; intro o _
    exact ite_nonneg (sq_nonneg _) (ih o.2 _)

theorem frozen (p : Profile) (base : Ietf.Primitives) (T : Table p) (a : Ietf.Bytes 16) (sk : Seed p)
    (tree : Tree p X Z) (ok : honestTree p base T a sk tree)
    (g d : ℕ) (cap : within tree g d) (v : Ket X (G2Answer p) Z) :
    let pr := primitives p base T
    let B := marks p base T a sk
    let c := 2*Real.sqrt 2*Real.sqrt (rate p T sk)
    Real.sqrt (fail pr tree v) ≤ stateMark B v + ((g:ℝ)+d)*c*‖v‖ := by
  intro pr B c
  have cn : 0 ≤ c := by dsimp only [c]; positivity
  induction tree generalizing g d v with
  | done =>
    change Real.sqrt 0 ≤ _
    rw [Real.sqrt_zero]
    exact add_nonneg (Real.sqrt_nonneg _) (mul_nonneg (mul_nonneg (by positivity) cn) (norm_nonneg _))
  | gate U t ih =>
    have h := ih ok g d cap (compute U v)
    simpa only [fail,stateMark,mark_compute,compute_norm] using h
  | read P t ih =>
    obtain ⟨pos,hcap⟩ := cap
    have h := ih ok (g-1) d hcap (Sequence.query P v)
    change Real.sqrt (fail pr t (Sequence.query P v)) ≤ _
    apply h.trans
    rw [LinearIsometryEquiv.norm_map]
    unfold stateMark
    rw [compress_transform P v _ (by funext db z; rfl)]
    have s := read_growth P B (rate p T sk)
      (fun x => (address_rate p base T a sk (fun _ : X => Vector.replicate p.secBytes 0) x).le) (compress v)
    rw [magnitude,compress_weight,Real.sqrt_sq (norm_nonneg _)] at s
    rw [Nat.cast_sub (Nat.succ_le_of_lt pos),Nat.cast_one]
    change _ ≤ _+c*‖v‖ at s
    linarith only [s]
  | observe l t ih =>
    have bound := sqrt_sum_bound (fun o => fail pr (t o) (visible l v o)) (fun o => stateMark B (visible l v o))
      (fun o => ‖visible l v o‖) (((g:ℝ)+d)*c) (mul_nonneg (by positivity) cn)
      (fun o => fail_nonneg ..) (fun o => ih o (ok o) g d (cap o) (visible l v o))
    rw [mark_visible] at bound
    have n : ltwo (fun o => ‖visible l v o‖) = ‖v‖ := by rw [ltwo,visible_total,Real.sqrt_sq (norm_nonneg _)]
    exact bound.trans_eq (by rw [n])
  | decap r t ih =>
    obtain ⟨pos,hcap⟩ := cap
    obtain ⟨key,keys⟩ := ok
    let n : ℝ := (g:ℝ)+(d-1:ℕ)
    have b := decap p base T a sk r key v (n*c) (mul_nonneg (by dsimp [n]; positivity) cn)
      (fun t' k => fail pr (t k) (branch .sim pr r v t' k)) (fun _ _ => fail_nonneg ..)
      (fun t' k _ => ih k (keys k) g (d-1) (hcap k) (branch .sim pr r v t' k))
    apply b.trans_eq
    change _ + (n*c+c)*‖v‖ = _ + _*c*‖v‖
    simp only [n,Nat.cast_sub (Nat.succ_le_of_lt pos),Nat.cast_one]
    ring

/-- Start with one uniform ordinary oracle and retain it throughout the
interaction. The first-failure mass is at most 8(g+d)² times the same
honest encryption-failure probability for the selected Frodo profile. -/
theorem average (p : Profile) (base : Ietf.Primitives) (a : Ietf.Bytes 16) (sk : Seed p)
    (tree : Table p → Tree p X Z) (g d : ℕ)
    (hon : ∀ T, honestTree p base T a sk (tree T)) (caps : ∀ T, within (tree T) g d)
    (ψ : Table p → State Z) (unit : ∀ T, ‖ψ T‖=1) :
    mean (tableLaw p) (fun T => fail (primitives p base T) (tree T) (uniformTable (ψ T))) ≤
      8*((g:ℝ)+d)^2*(tableFailureMass p).toReal := by
  have each (T) := frozen p base T a sk (tree T) (hon T) g d (caps T) (uniformTable (ψ T))
  have pt (T) : fail (primitives p base T) (tree T) (uniformTable (ψ T)) ≤ 8*((g:ℝ)+d)^2 * rate p T sk := by
    have v := each T
    dsimp only at v
    rw [stateMark,uniform_clean,uniform_norm,unit T,zero_add,mul_one] at v
    have sq := pow_le_pow_left₀ (Real.sqrt_nonneg _) v 2
    rw [Real.sq_sqrt (fail_nonneg ..)] at sq
    apply sq.trans_eq
    rw [mul_pow,mul_pow,mul_pow,Real.sq_sqrt (rate_nonneg ..),Real.sq_sqrt (by norm_num : (0:ℝ)≤2)]
    ring
  exact (mean_mono (tableLaw p) (fun T _ => pt T)).trans_eq (by rw [mean_scale,mean_rate])

theorem amended (b : QROM.Budget) (p : Profile) (base : Ietf.Primitives) (a : Ietf.Bytes 16) (sk : Seed p)
    (tree : Table p → Tree p X Z) (hon : ∀ T, honestTree p base T a sk (tree T))
    (caps : ∀ T, within (tree T) b.totalQueries b.qD)
    (ψ : Table p → State Z) (unit : ∀ T, ‖ψ T‖=1) (delta : (tableFailureMass p).toReal ≤ b.delta) :
    mean (tableLaw p) (fun T => fail (primitives p base T) (tree T) (uniformTable (ψ T))) ≤ QROM.correctnessLoss b := by
  apply (average p base a sk tree b.totalQueries b.qD hon caps ψ unit).trans
  unfold QROM.correctnessLoss
  apply mul_le_mul _ delta ENNReal.toReal_nonneg (by positivity)
  nlinarith [sq_nonneg ((b.totalQueries:ℝ)+b.qD),Nat.cast_nonneg (α:=ℝ) b.totalQueries,Nat.cast_nonneg (α:=ℝ) b.qD]

end
end Frodo.Security.QuantumDecapInstrument.FirstFailure
