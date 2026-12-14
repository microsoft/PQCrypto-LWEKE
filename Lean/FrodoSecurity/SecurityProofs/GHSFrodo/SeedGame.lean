import SecurityProofs.GHSFrodo.Plant
import SecurityProofs.GHSFrodo.SeedBounds
import SecurityProofs.GHSFrodo.Mixed

/-! # From shared seeded expansion to independent noise rows

The test gets the honest rows, or any public view computed from them,
and coherent access to the remaining expansion oracle. It never gets
the hidden seed indices. The bound is on the *unconditional* difference
of event probabilities. No conditioning on distinct seeds is needed in
the quantum query bound. -/
namespace Frodo.Security.GHSFrodo.SeedGame
open DeferredSampling (mean mean_const mean_le mean_sub mean_comm abs_mean_le)
open scoped Classical
set_option maxHeartbeats 350000
noncomputable section

section
variable {S X J V : Type} [Fintype S] [Fintype X] [Fintype J] [Fintype V] [Nonempty V]

private theorem move {A : Type} [Fintype A] (w : S → ℝ) (f : S → A → ℝ) :
    mean (fun t => ∑ s, w s * f s t) = ∑ s, w s * mean (f s) := by
  unfold mean
  rw [Finset.sum_comm, Finset.sum_div]
  apply Finset.sum_congr rfl
  intro s _
  rw [← Finset.mul_sum, mul_div_assoc]

private theorem range_mean {A : Type} [Fintype A] [Nonempty A] (f : A → ℝ)
    (h : ∀ a, 0 ≤ f a ∧ f a ≤ 1) : 0 ≤ mean f ∧ mean f ≤ 1 := by
  constructor
  · exact (mean_const (X:=A) 0).symm.le.trans (mean_le _ f fun a => (h a).1)
  · exact (mean_le f (fun _ => 1) fun a => (h a).2).trans_eq (mean_const _)

private theorem mean_gap {A : Type} [Fintype A] [Nonempty A] (f g : A → ℝ)
    {d : ℝ} (h : ∀ t, |f t - g t| ≤ d) : |mean f - mean g| ≤ d := by
  rw [mean_sub]
  exact (abs_mean_le _).trans ((mean_le _ (fun _ => d) h).trans_eq (mean_const _))

/-- The collision step uses exact simultaneous programming at every
injective address vector. On other vectors we only use the range of F.
The third hypothesis on expectations charges a signed perturbation
averaged over all seeds before taking its absolute value. -/
theorem compare (w : S → ℝ) (hw : ∀ s, 0 ≤ w s) (a : S → J → X)
    (F : (X → V) → (J → V) → ℝ)
    (hf : ∀ T v, 0 ≤ F T v ∧ F T v ≤ 1) {β δ : ℝ}
    (bad : (∑ s, w s * (if ¬Function.Injective (a s) then (1:ℝ) else 0)) ≤ β)
    (close : ∀ T v, |(∑ s, w s * F (Plant.put (a s) T v) v) - F T v| ≤ δ) :
    |mean (fun T => ∑ s, w s * F T (T ∘ a s)) - mean (fun T => mean (F T))| ≤ β + δ := by
  let real := fun s T => F T (T ∘ a s)
  let mid := fun s T v => F (Plant.put (a s) T v) v
  let changed := fun T => mean (fun v => ∑ s, w s * mid s T v)
  have step (s : S) :
      |mean (real s) - mean (fun T => mean (mid s T))| ≤
        if ¬Function.Injective (a s) then (1:ℝ) else 0 := by
    by_cases hs : Function.Injective (a s)
    · rw [ite_eq_right (not_not.mpr hs)]
      have eq : mean (fun T => mean (mid s T)) = mean (real s) :=
        Plant.joint_mean (a s) hs F
      rw [eq,sub_self,abs_zero]
    · rw [ite_eq_left hs]
      have hr := range_mean (real s) (fun T => hf T _)
      have hm := range_mean (fun T => mean (mid s T))
        (fun T => range_mean (mid s T) fun v => hf _ v)
      exact abs_le.mpr ⟨by linarith, by linarith⟩
  have cost : |mean (fun T => ∑ s, w s * real s T) - mean changed| ≤ β := by
    have eq : mean changed = ∑ s, w s * mean (fun T => mean (mid s T)) := by
      unfold changed
      simp_rw [show ∀ T, mean (fun v => ∑ s, w s * mid s T v) =
        ∑ s, w s * mean (mid s T) from fun T => move w (fun s => mid s T)]
      exact move w (fun s T => mean (mid s T))
    rw [move w real, eq, ← Finset.sum_sub_distrib]
    refine (Finset.abs_sum_le_sum_abs ..).trans ((Finset.sum_le_sum ?_).trans bad)
    intro s _
    rw [← mul_sub, abs_mul, abs_of_nonneg (hw s)]
    exact mul_le_mul_of_nonneg_left (step s) (hw s)
  have rest : |mean changed - mean (fun T => mean (F T))| ≤ δ :=
    mean_gap changed _ fun T => mean_gap _ (F T) (close T)
  exact (abs_sub_le _ (mean changed) _).trans (add_le_add cost rest)

/-- Hidden-index lemma for an arbitrary finite distribution of address
vectors. The circuit and the input state for each v are independent of
the seed vector. They need not be independent of v. -/
theorem mixed_bridge (w : S → ℝ) (hw : ∀ s, 0 ≤ w s) (mass : ∑ s, w s = 1)
    (a : S → J → X) (F : (X → V) → (J → V) → ℝ) (Q2 : ℝ)
    (cost : ∀ v, Reprogram.Mixed (fun T => F T v) Q2)
    {β p : ℝ} (hp : 0 ≤ p)
    (bad : (∑ s, w s * (if ¬Function.Injective (a s) then (1:ℝ) else 0)) ≤ β)
    (hit : ∀ x, (∑ s, w s * (if x ∈ Set.range (a s) then (1:ℝ) else 0)) ≤ p) :
    |mean (fun T => ∑ s, w s * F T (T ∘ a s)) - mean (fun T => mean (F T))| ≤
      β + 4*Q2*p := by
  refine compare w hw a F (fun T v => (cost v).bounded T) bad ?_
  intro T v
  apply (cost v).planted w hw mass p hp a _ T v
  intro x
  refine le_trans (le_of_eq (Finset.sum_congr rfl ?_)) (hit x)
  intro s _
  by_cases h : x ∈ Set.range (a s) <;> simp only [h, ↓reduceIte]


/-- Deterministic query count specialization of the mixture bound. -/
theorem bridge (w : S → ℝ) (hw : ∀ s, 0 ≤ w s) (mass : ∑ s, w s = 1)
    (a : S → J → X) (F : (X → V) → (J → V) → ℝ) (Q : ℕ)
    (cost : ∀ v, Reprogram.Realized (fun T => F T v) Q)
    {β p : ℝ} (hp : 0 ≤ p)
    (bad : (∑ s, w s * (if ¬Function.Injective (a s) then (1:ℝ) else 0)) ≤ β)
    (hit : ∀ x, (∑ s, w s * (if x ∈ Set.range (a s) then (1:ℝ) else 0)) ≤ p) :
    |mean (fun T => ∑ s, w s * F T (T ∘ a s)) - mean (fun T => mean (F T))| ≤
      β + 4*(Q:ℝ)^2*p :=
  mixed_bridge w hw mass a F _ (fun v => (cost v).mixed) hp bad hit

end

private theorem mean_eq {A : Type} {i₁ i₂ : Fintype A} {f g : A → ℝ}
    (h : ∀ a, f a = g a) : @mean A i₁ f = @mean A i₂ g := by
  rw [Subsingleton.elim i₁ i₂,funext h]

/-- Two disjoint tags, each with independent uniform seeds. For u users
and c ciphertexts per user take J = Fin u and I = Fin u × Fin c. K and L
are the key and encryption seed spaces, which may have different sizes.
Q2 bounds the second moment of the coherent access count. -/
theorem mixed_tagged_bridge {J I K L V : Type} [Fintype J] [Fintype I]
    [Fintype K] [Nonempty K] [Fintype L] [Nonempty L] [Fintype V] [Nonempty V]
    (F : (K ⊕ L → V) → (J ⊕ I → V) → ℝ) (Q2 : ℝ)
    (cost : ∀ v, Reprogram.Mixed (fun T => F T v) Q2) :
    |mean (fun T => mean (fun s : (J → K) × (I → L) => F T (T ∘ SeedBounds.address s))) -
      mean (fun T => mean (F T))| ≤
      (((Fintype.card J).choose 2 : ℝ) / Fintype.card K +
       ((Fintype.card I).choose 2 : ℝ) / Fintype.card L) +
       4*Q2*max ((Fintype.card J : ℝ) / Fintype.card K)
                       ((Fintype.card I : ℝ) / Fintype.card L) := by
  let w := fun s : (J → K) × (I → L) => (PMF.uniformOfFintype _ s).toReal
  have eq (f : (J → K) × (I → L) → ℝ) : (∑ s, w s * f s) = mean f := by
    simp only [w, PMF.uniformOfFintype_apply, ENNReal.toReal_inv, ENNReal.toReal_natCast,
      ← Finset.mul_sum, mean, div_eq_inv_mul]
  have mass : ∑ s, w s = 1 := by simpa only [mul_one,mean_const] using eq (fun _ => 1)
  let : DecidableEq (K ⊕ L) := Classical.typeDecidableEq _
  let a : ((J → K) × (I → L)) → J ⊕ I → K ⊕ L := SeedBounds.address
  have bad : (∑ s, w s * (if ¬Function.Injective (a s) then (1:ℝ) else 0)) ≤
      ((Fintype.card J).choose 2 : ℝ) / Fintype.card K +
       ((Fintype.card I).choose 2 : ℝ) / Fintype.card L := by
    refine le_trans (le_of_eq (Finset.sum_congr rfl ?_)) (SeedBounds.collision J K I L)
    intro s _
    by_cases h : Function.Injective (SeedBounds.address s) <;> simp [a,w,h]
  have hits (x : K ⊕ L) : (∑ s, w s * (if x ∈ Set.range (a s) then (1:ℝ) else 0)) ≤
      max ((Fintype.card J : ℝ) / Fintype.card K) ((Fintype.card I : ℝ) / Fintype.card L) := by
    refine le_trans (le_of_eq (Finset.sum_congr rfl ?_)) (SeedBounds.hit J K I L x)
    intro s _
    by_cases h : x ∈ Set.range (SeedBounds.address s) <;> simp only [a,w,h,↓reduceIte]
  have h := mixed_bridge (S := (J → K) × (I → L)) (J := J ⊕ I) (X := K ⊕ L) (V := V)
    (p := max ((Fintype.card J : ℝ) / Fintype.card K) ((Fintype.card I : ℝ) / Fintype.card L))
    (β := ((Fintype.card J).choose 2 : ℝ) / Fintype.card K +
      ((Fintype.card I).choose 2 : ℝ) / Fintype.card L)
    w (fun _ => ENNReal.toReal_nonneg) mass a F Q2 cost
    (le_max_of_le_left (by positivity)) bad hits
  have comm (T : K ⊕ L → V) : (∑ s, w s * F T (T ∘ a s)) =
      mean (fun s => F T (T ∘ a s)) := eq (fun s => F T (T ∘ a s))
  simp_rw [comm] at h
  refine le_trans (le_of_eq (congrArg abs (congrArg₂ (· - ·) ?_ ?_))) h
  · exact mean_eq (fun _ => mean_eq (fun _ => rfl))
  · exact mean_eq (fun _ => mean_eq (fun _ => rfl))

/-- Two disjoint tags, each with independent uniform seeds. For u users
and c ciphertexts per user take J = Fin u and I = Fin u × Fin c. K and L
are the key and encryption seed spaces, which may have different sizes.
The tester has Q coherent accesses to a single raw expansion table. -/
theorem tagged_bridge {J I K L V : Type} [Fintype J] [Fintype I]
    [Fintype K] [Nonempty K] [Fintype L] [Nonempty L] [Fintype V] [Nonempty V]
    (F : (K ⊕ L → V) → (J ⊕ I → V) → ℝ) (Q : ℕ)
    (cost : ∀ v, Reprogram.Realized (fun T => F T v) Q) :
    |mean (fun T => mean (fun s : (J → K) × (I → L) => F T (T ∘ SeedBounds.address s))) -
      mean (fun T => mean (F T))| ≤
      (((Fintype.card J).choose 2 : ℝ) / Fintype.card K +
       ((Fintype.card I).choose 2 : ℝ) / Fintype.card L) +
       4*(Q:ℝ)^2*max ((Fintype.card J : ℝ) / Fintype.card K)
                       ((Fintype.card I : ℝ) / Fintype.card L) :=
  mixed_tagged_bridge F _ (fun v => (cost v).mixed)

end
end Frodo.Security.GHSFrodo.SeedGame
