import SecurityProofs.Quantum.GHS5.FailureBranch
import SecurityProofs.Quantum.GHS5.Valid
import SecurityProofs.Quantum.GHS5.FailurePrice

/-! A hybrid for the actual failure solver and an auxiliary state on
the same branch. The auxiliary state retains ordinary challenge answers,
while a compressed mark tracks failures at all other addresses. -/
namespace Frodo.Security.GHS5
open QuantumDecapInstrument QuantumExtract QuantumPuncture QuantumDecapInstrument.Sequence
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 680000
set_option synthInstance.maxSize 3000
set_option maxRecDepth 5000

open QuantumDecapInstrument.FirstFailure QuantumExtract.SelectedMarked Sequence.Growth
open Measured (visible visible_sub visible_total)
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

namespace Tree

/-- Every nonzero ordinary table coefficient satisfies the history. -/
def Consistent (F : Finset X) (p : X → Option Y → Prop) (v : Ket X Y Z) : Prop :=
  ∀ x ∈ F, ∀ z db, v (z,db) ≠ 0 → p x (db x)

private theorem Consistent.gate {F : Finset X} {p : X → Option Y → Prop} {v : Ket X Y Z}
    (ok : Consistent F p v) (U : Unitary Z) : Consistent F p (compute U v) := by
  intro x mem z db nz
  by_contra bad
  have zero : ((WithLp.equiv 2 _).symm (fun j => v (j,db)) : State Z) = 0 := by
    ext j
    change v (j,db) = 0
    exact by_contradiction (fun ne => bad (ok x mem j db ne))
  apply nz
  change U ((WithLp.equiv 2 _).symm (fun j => v (j,db))) z = 0
  rw [zero,map_zero]
  rfl

/-- This typed wrapper avoids expensive unfolding of the query's isometry. -/
private def ask (P : Port X Y Z) : Ket X Y Z → Ket X Y Z := Sequence.query P

private theorem query_mark (B : X → Finset Y) (δ : ℝ) (nn : 0 ≤ δ)
    (rate : ∀ x, (B x).card / (Fintype.card Y : ℝ) ≤ δ)
    (F : Finset X) (P : Port X Y Z) (v : Ket X Y Z) :
    stateMark (mask F B) (ask P v) ≤
      stateMark (mask F B) v + (2*Real.sqrt 2*Real.sqrt δ)*‖v‖ := by
  have cap (x : X) : (mask F B x).card / (Fintype.card Y : ℝ) ≤ δ := by
    by_cases mem : x ∈ F
    · simp [mask,mem,nn]
    · simpa only [mask,if_neg mem] using rate x
  unfold stateMark
  rw [compress_transform P v _ (by funext db z; rfl)]
  simpa only [magnitude,compress_weight,Real.sqrt_sq (norm_nonneg _)]
    using read_growth P (mask F B) δ cap (compress v)

/-- Sum the branch amplitudes of an observation. This handles both
visible measurements and classical challenge reads. -/
private theorem split_search {I : Type} [Fintype I]
    (t : I → Tree X Y Z) (U V : I → Ket X Y Z) (u v : Ket X Y Z)
    (a : I → ℝ) (A L : ℝ) (hL : 0 ≤ L) (ha : ∀ i, 0 ≤ a i)
    (cost : ltwo a ≤ A) (dist : ∑ i, ‖U i - V i‖^2 = ‖u-v‖^2)
    (mass : ∑ i, ‖V i‖^2 = ‖v‖^2)
    (branch : ∀ i, Real.sqrt ((t i).ffp (U i)) ≤ ‖U i - V i‖ + (a i + L*‖V i‖)) :
    Real.sqrt (∑ i, (t i).ffp (U i)) ≤ ‖u-v‖ + (A + L * ‖v‖) := by
  let e := fun i => ‖U i - V i‖
  have one := sqrt_sum_bound (fun i => (t i).ffp (U i)) (fun i => e i + a i)
    (fun i => ‖V i‖) L hL (fun _ => ffp_nonneg ..) (fun i => by
      simpa only [e,add_assoc] using branch i)
  rw [norm_split V v mass] at one
  have h := sum_pair e a (fun i => add_nonneg (norm_nonneg _) (ha i))
  have ed : ltwo e = ‖u-v‖ := norm_split (fun i => U i - V i) (u-v) dist
  rw [ed] at h
  rw [←add_assoc]
  exact one.trans (add_le_add (h.trans (add_le_add le_rfl cost)) le_rfl)

/-- Only public reads create fresh failure amplitude. The second
coefficient accounts for ST verification and the disturbance incurred
by skipping ineligible addresses at extraction. -/
theorem search (B : X → Finset Y) (δ ε : ℝ) (nn : 0 ≤ δ) (lo : 0 ≤ ε)
    (rate : ∀ x, (B x).card / (Fintype.card Y : ℝ) ≤ δ)
    (T : ℕ) (t : Tree X Y Z) (F : Finset X) (p : X → Option Y → Prop)
    (g d : ℕ) (cap : Valid B ε T t F p g d)
    (u v : Ket X Y Z) (ok : Consistent F p v) :
    Real.sqrt (t.ffp u) ≤ ‖u-v‖ + (stateMark (mask F B) v +
      (g * (2 * Real.sqrt 2 * Real.sqrt δ) +
        d * (2 * Real.sqrt ε + 2 * Real.sqrt (T*ε))) * ‖v‖) := by
  let G := 2 * Real.sqrt 2 * Real.sqrt δ
  let D := 2 * Real.sqrt ε + 2 * Real.sqrt (T*ε)
  have g₀ : 0 ≤ G := by unfold G; positivity
  have d₀ : 0 ≤ D := by unfold D; positivity
  change _ ≤ ‖u-v‖ + (stateMark (mask F B) v + (g*G+d*D)*‖v‖)
  induction t generalizing F p g d u v with
  | done =>
    rw [ffp,Real.sqrt_zero]
    exact add_nonneg (norm_nonneg _) (add_nonneg (Real.sqrt_nonneg _) (by positivity))
  | gate U t ih =>
    simpa only [ffp,compute_dist,compute_norm,stateMark,mark_compute]
      using ih F p g d cap (compute U u) (compute U v) (ok.gate U)
  | read P t ih =>
    obtain ⟨pos,tail⟩ := cap
    have holds : Consistent F p (ask P v) := by
      intro x mem z db nz
      exact ok x mem ((queryPerm P).symm (z,db)).1 db nz
    rw [ffp]
    apply (ih F p (g-1) d tail (ask P u) (ask P v) holds).trans
    unfold ask
    rw [←map_sub,LinearIsometryEquiv.norm_map,LinearIsometryEquiv.norm_map,
      Nat.cast_sub (Nat.succ_le_of_lt pos),Nat.cast_one]
    have h : stateMark (mask F B) (ask P v) ≤
        stateMark (mask F B) v + G*‖v‖ := query_mark B δ nn rate F P v
    unfold ask at h
    linarith only [h]
  | observe l t ih =>
    rw [ffp]
    apply split_search t (visible l u) (visible l v) u v
      (fun o => stateMark (mask F B) (visible l v o)) _ _ (by positivity)
      (fun _ => Real.sqrt_nonneg _) (mark_visible _ _ _).le _ (visible_total ..)
    · intro o
      apply ih o F p g d (cap o)
      intro x mem z db nz
      apply ok x mem z db
      intro eq
      exact nz (by simp [visible,eq])
    · simp only [←visible_sub,visible_total]
  | draw x z t ih =>
    let f := fun o : Option Y => o.getD z
    have sub (a : X) : mask (insert x F) B a ⊆ mask F B a := by
      by_cases eq : a = x <;> simp [mask,eq]
    have off : mask (insert x F) B x = ∅ := by simp [mask]
    rw [ffp]
    apply split_search t (cut x f u) (cut x f v) u v _
      _ _ (by positivity) (fun _ => Real.sqrt_nonneg _)
      (drop_mark _ _ x off sub f v) _ (cut_total ..)
    · intro y
      obtain ⟨p',step,tail⟩ := cap y
      apply ih y (insert x F) p' g d tail
      intro a mem i db nz
      have ne : v (i,db) ≠ 0 := fun e => nz (by simp [cut,e])
      refine step a mem _ (fun m => ok a m i db ne) ?_
      rintro rfl
      by_contra bad
      exact nz (by simp [cut,f,bad])
    · simp only [←cut_sub,cut_total]
  | decap r t ih =>
    obtain ⟨pos,small,wrong,few,away,tail⟩ := cap
    have miss (x : X) (mem : x ∈ F) (z : Z) (db : DB X Y) (hit : inFiber (r.S x) (db x)) :
        v (z,db) = 0 := by
      by_contra ne
      exact away x mem _ (ok x mem z db ne) hit
    have step := audit_bound B F r ε lo T small wrong few u v miss
      (g*G + (d-1:ℕ)*D) (by positivity) t (fun i a => by
        apply ih i F p g (d-1) (tail i)
        intro x mem
        exact ext_support (mask F r.S) x (by simp [mask,mem]) (p x) v (ok x mem) i)
    have eq : (g:ℝ)*G + (d-1:ℕ)*D + D = g*G + d*D := by
      rw [Nat.cast_sub (Nat.succ_le_of_lt pos),Nat.cast_one]
      ring
    exact step.trans_eq (by rw [←eq])

theorem search_uniform (B : X → Finset Y) (δ ε : ℝ) (nn : 0 ≤ δ) (lo : 0 ≤ ε)
    (rate : ∀ x, (B x).card / (Fintype.card Y : ℝ) ≤ δ)
    (T : ℕ) (t : Tree X Y Z) (g d : ℕ) (cap : Valid B ε T t ∅ (fun _ _ => True) g d)
    (ψ : State Z) (unit : ‖ψ‖ = 1) :
    t.ffp (uniformTable ψ) ≤ failurePrice g d δ ε T := by
  have h := search B δ ε nn lo rate T t ∅ _ g d cap (uniformTable ψ) (uniformTable ψ)
    (by intro x mem; simp at mem)
  rw [sub_self,norm_zero,stateMark,uniform_clean,uniform_norm,unit,mul_one,zero_add,zero_add] at h
  exact (Real.sq_sqrt (ffp_nonneg ..)).symm.trans_le
    (pow_le_pow_left₀ (Real.sqrt_nonneg _) h 2)

end Tree

end
end Frodo.Security.GHS5
