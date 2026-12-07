import SecurityProofs.Quantum.HybridAverage
import SecurityProofs.Figure5.MixtureSecurity

/-! Average-case quantum search with a random set of exceptional oracle inputs.
The marking distribution can have arbitrary correlations between its inputs.
Its marginal at each fixed input is the only parameter in the bound. -/
namespace Frodo.Security.QuantumMarkedSearch
open QROM
open Figure5MixtureSecurity (mean)
open scoped Classical
noncomputable section
variable {I T X W : Type} [Fintype I] [Fintype T] [Fintype X] [Fintype W] {w : ℕ}

private def project (pred : I → Bool) (v : EuclideanSpace ℂ I) : EuclideanSpace ℂ I :=
  (WithLp.equiv 2 _).symm (fun i => if pred i then v i else 0)

private theorem project_sq (p : I → Bool) (v : EuclideanSpace ℂ I) :
    ‖project p v‖^2 = ∑ i, if p i then ‖v i‖^2 else 0 := by
  rw [PiLp.norm_sq_eq_of_L2]
  apply Finset.sum_congr rfl
  intro i _
  cases h : p i <;> simp [project,h]

private theorem project_sub (p : I → Bool) (u v : EuclideanSpace ℂ I) :
    project p (u-v) = project p u - project p v := by
  ext i
  change (if p i then u i - v i else 0) = (if p i then u i else 0) - (if p i then v i else 0)
  split <;> simp_all

private theorem project_le (p : I → Bool) (v : EuclideanSpace ℂ I) : ‖project p v‖ ≤ ‖v‖ := by
  have h : ‖project p v‖^2 ≤ ‖v‖^2 := by
    rw [project_sq,PiLp.norm_sq_eq_of_L2]
    exact Finset.sum_le_sum fun i _ => by split <;> first | exact le_rfl | positivity
  nlinarith only [h,norm_nonneg v,norm_nonneg (project p v)]

private def weighted (μ : PMF T) (f : T → ℝ) : EuclideanSpace ℝ T :=
  (WithLp.equiv 2 _).symm (fun i => Real.sqrt (μ i).toReal * f i)

private def rms (μ : PMF T) (f : T → ℝ) := ‖weighted μ f‖

private theorem rms_sq (μ : PMF T) (f : T → ℝ) :
    rms μ f ^ 2 = mean μ (fun i => f i ^ 2) := by
  unfold rms mean
  rw [PiLp.norm_sq_eq_of_L2]
  apply Finset.sum_congr rfl
  intro i _
  change ‖Real.sqrt (μ i).toReal * f i‖^2 = _
  rw [Real.norm_eq_abs,sq_abs,mul_pow,Real.sq_sqrt ENNReal.toReal_nonneg]

private theorem rms_add (μ : PMF T) (f g : T → ℝ) :
    rms μ (fun i => f i + g i) ≤ rms μ f + rms μ g := by
  have e : weighted μ (fun i => f i + g i) = weighted μ f + weighted μ g := by
    ext i
    exact mul_add _ _ _
  simpa only [rms,e] using (norm_add_le (weighted μ f) (weighted μ g))

private theorem rms_mono (μ : PMF T) (f g : T → ℝ) (nf : ∀ i, 0 ≤ f i) (le : ∀ i, f i ≤ g i) :
    rms μ f ≤ rms μ g := by
  have bound : rms μ f ^ 2 ≤ rms μ g ^ 2 := by
    rw [rms_sq,rms_sq]
    exact Figure5MixtureSecurity.mean_mono μ fun i _ => by nlinarith only [le i,nf i]
  exact (sq_le_sq₀ (norm_nonneg _) (norm_nonneg _)).mp bound

private theorem projection_average (μ : PMF T) (mark : T → I → Bool) (δ : ℝ)
    (rare : ∀ i, mean μ (fun t => if mark t i then 1 else 0) ≤ δ)
    (v : EuclideanSpace ℂ I) (unit : ‖v‖ = 1) :
    rms μ (fun t => ‖project (mark t) v‖) ≤ Real.sqrt δ := by
  apply Real.le_sqrt_of_sq_le
  rw [rms_sq]
  simp only [project_sq,mean,Finset.mul_sum]
  rw [Finset.sum_comm]
  calc
    _ ≤ ∑ i, δ * ‖v i‖^2 := by
      apply Finset.sum_le_sum
      intro i _
      have h := mul_le_mul_of_nonneg_right (rare i) (sq_nonneg ‖v i‖)
      simpa only [mean,Finset.sum_mul,mul_assoc,ite_mul,one_mul,zero_mul] using h
    _ = δ := by rw [←Finset.mul_sum, ←PiLp.norm_sq_eq_of_L2,unit,one_pow,mul_one]

private theorem query_difference (ref alt : X → Word w) (marks : X → Bool)
    (agree : ∀ x, marks x = false → ref x = alt x) (v : Ket X W w) :
    ‖query ref v - query alt v‖ ≤
      ‖project (fun i : Basis X W w => marks i.1) v‖ + ‖project (fun i : Basis X W w => marks i.1) v‖ := by
  let z := project (fun i : Basis X W w => marks i.1) v
  have e : query ref v - query alt v = query ref z - query alt z := by
    ext ⟨x,y,b⟩
    change v (x,wordXor y (ref x),b) - v (x,wordXor y (alt x),b) =
      (if marks x then v (x,wordXor y (ref x),b) else 0) - (if marks x then v (x,wordXor y (alt x),b) else 0)
    cases h : marks x with
    | false => rw [agree x h]; simp [h]
    | true => simp [h]
  rw [e]
  simpa only [LinearIsometryEquiv.norm_map] using norm_sub_le (query ref z) (query alt z)

private theorem run_dist (h : X → Word w) (gates : List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w)) (u v : Ket X W w) :
    dist (run h gates u) (run h gates v) = dist u v := by
  induction gates generalizing u v with
  | nil => rfl
  | cons U gs ih => simpa only [run,List.foldl_cons] using
      (ih (query h (U u)) (query h (U v))).trans ((query h).dist_map _ _ |>.trans (U.dist_map _ _))

private theorem run_rms (μ : PMF T) (marks : T → X → Bool) (δ : ℝ)
    (rare : ∀ x, mean μ (fun t => if marks t x then 1 else 0) ≤ δ)
    (ref : X → Word w) (alt : T → X → Word w)
    (agree : ∀ t x, marks t x = false → ref x = alt t x)
    (gates : List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w)) (v : Ket X W w) (unit : ‖v‖ = 1) :
    rms μ (fun t => dist (run ref gates v) (run (alt t) gates v)) ≤ 2 * gates.length * Real.sqrt δ := by
  induction gates generalizing v with
  | nil => simp [run,rms,weighted]; rfl
  | cons U gs ih =>
    let z := query ref (U v)
    let d := fun t => dist (run ref gs z) (run (alt t) gs z)
    let m := fun t => ‖project (fun i : Basis X W w => marks t i.1) (U v)‖
    have uu : ‖U v‖ = 1 := (U.norm_map v).trans unit
    have hdist := ih z (((query ref).norm_map _).trans uu)
    have hm := projection_average μ (fun t (i : Basis X W w) => marks t i.1) δ (fun i => rare i.1) (U v) uu
    have step (t : T) : dist (run ref (U::gs) v) (run (alt t) (U::gs) v) ≤ d t + (m t + m t) := by
      change dist (run ref gs z) (run (alt t) gs (query (alt t) (U v))) ≤ _
      apply (dist_triangle _ (run (alt t) gs z) _).trans
      apply add_le_add_right
      rw [run_dist,dist_eq_norm]
      exact query_difference ref (alt t) (marks t) (agree t) (U v)
    calc
      _ ≤ rms μ (fun t => d t + (m t + m t)) := rms_mono μ _ _ (fun _ => dist_nonneg) step
      _ ≤ rms μ d + (rms μ m + rms μ m) := (rms_add _ _ _).trans (add_le_add_right (rms_add _ _ _) _)
      _ ≤ _ := by
        change rms μ d ≤ _ at hdist
        change rms μ m ≤ _ at hm
        simp only [List.length_cons,Nat.cast_add,Nat.cast_one]
        linarith

/-- Output a candidate address by measuring an arbitrary final basis after a
unitary. A q-query algorithm finds a marked output with probability at most
(2q+1)^2 δ, even if changed oracle values contain extra information. -/
def success (marks : X → Bool) (readout : Basis X W w → X) (state : Ket X W w) : ℝ :=
  ‖project (fun i => marks (readout i)) state‖^2

theorem success_le (marks : X → Bool) (out : Basis X W w → X)
    (state : Ket X W w) (unit : ‖state‖ = 1) : success marks out state ≤ 1 := by
  have h := project_le (fun i => marks (out i)) state
  rw [unit] at h
  simpa only [success,one_pow] using (sq_le_sq₀ (norm_nonneg _) zero_le_one).mpr h

theorem search (μ : PMF T) (marks : T → X → Bool) (δ : ℝ)
    (rare : ∀ x, mean μ (fun t => if marks t x then 1 else 0) ≤ δ)
    (ref : X → Word w) (alt : T → X → Word w)
    (agree : ∀ t x, marks t x = false → ref x = alt t x)
    (gates : List (Ket X W w ≃ₗᵢ[ℂ] Ket X W w)) (U : Ket X W w ≃ₗᵢ[ℂ] Ket X W w)
    (out : Basis X W w → X) (v : Ket X W w) (unit : ‖v‖ = 1) :
    mean μ (fun t => success (marks t) out (U (run (alt t) gates v))) ≤
      (2*(gates.length:ℝ)+1)^2*δ := by
  let r := U (run ref gates v)
  let a := fun t => U (run (alt t) gates v)
  let P := fun t => project (fun i => marks t (out i))
  let D := fun t => dist (run ref gates v) (run (alt t) gates v)
  have step (t : T) : ‖P t (a t)‖ ≤ ‖P t r‖ + D t := by
    have h := norm_le_insert' (P t (a t)) (P t r)
    have hd : ‖P t (a t) - P t r‖ ≤ D t := by
      change ‖project _ _ - project _ _‖ ≤ _
      rw [← project_sub]
      apply (project_le _ _).trans
      dsimp only [a, r, D]
      rw [← dist_eq_norm, U.dist_map, dist_comm]
    linarith [norm_sub_le (P t r) (P t r - P t (a t)), norm_sub_rev (P t r) (P t (a t))]
  have hu : ‖r‖ = 1 := by simp [r,run_norm,unit]
  have hr := projection_average μ (fun t i => marks t (out i)) δ (fun i => rare (out i)) r hu
  have hd := run_rms μ marks δ rare ref alt agree gates v unit
  have tot : rms μ (fun t => ‖P t (a t)‖) ≤ (2*(gates.length:ℝ)+1)*Real.sqrt δ := by
    calc
      _ ≤ _ := rms_mono μ _ _ (fun _ => norm_nonneg _) step
      _ ≤ _ := rms_add μ _ _
      _ ≤ _ := by change rms μ _ ≤ _ at hr; change rms μ D ≤ _ at hd; linarith
  have nd : 0 ≤ δ := by
    classical
    by_cases h : Nonempty X
    · obtain ⟨x⟩ := h
      exact (Finset.sum_nonneg fun t _ => mul_nonneg ENNReal.toReal_nonneg (by split <;> norm_num)).trans (rare x)
    · letI := not_nonempty_iff.mp h
      have hv : v = 0 := by ext i; exact isEmptyElim i.1
      simp [hv] at unit
  have sq := (sq_le_sq₀ (show 0 ≤ rms μ (fun t => ‖P t (a t)‖) from norm_nonneg _) (by positivity)).mpr tot
  rw [rms_sq,mul_pow,Real.sq_sqrt nd] at sq
  exact sq

end
end Frodo.Security.QuantumMarkedSearch
