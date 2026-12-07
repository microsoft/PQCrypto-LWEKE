import SecurityProofs.Quantum.ExtractInterfaces

/-! Reordering independent RO and extraction calls. A sequence of adjacent
swaps is charged once per actual crossed pair. The gate norm is preserved
by both operations on arbitrary entangled inputs. -/
namespace Frodo.Security.QuantumExtract
open QuantumPuncture QROM
open private D_sub raw_sub from SecurityProofs.Quantum.ExtractQuery
noncomputable section
variable {X Y A E W : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y]
    [Fintype A] [Fintype E] [Fintype W]
set_option linter.unusedSectionVars false

private theorem norm_readRO (a : Y → Equiv.Perm A) (v : World X Y A E W) :
    ‖readRO a v‖ = ‖v‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [PiLp.norm_sq_eq_of_L2,PiLp.norm_sq_eq_of_L2]
  apply Finset.sum_congr rfl
  intro b _
  change ‖D (raw _ (D (v b)))‖^2 = _
  rw [norm_D,norm_raw,norm_D]

private theorem norm_readExt (S : X → Finset Y) (out : Option X → Equiv.Perm E)
    (v : World X Y A E W) : ‖readExt S out v‖ = ‖v‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [PiLp.norm_sq_eq_of_L2,PiLp.norm_sq_eq_of_L2]
  exact Finset.sum_congr rfl fun b _ => congrArg (·^2) (norm_raw _ (v b))

private theorem RO_subnorm (a : Y → Equiv.Perm A) (u v : World X Y A E W) :
    ‖readRO a u-readRO a v‖=‖u-v‖ := by
  rw [←norm_readRO a (u-v)]
  congr 1
  ext b : 1
  change D (raw _ (D (u b))) - D (raw _ (D (v b))) = D (raw _ (D (u b-v b)))
  rw [D_sub,raw_sub,D_sub]

private theorem ext_subnorm (S : X → Finset Y) (out : Option X → Equiv.Perm E)
    (u v : World X Y A E W) : ‖readExt S out u-readExt S out v‖=‖u-v‖ := by
  rw [←norm_readExt S out (u-v)]
  congr 1

abbrev Extraction (X Y E : Type) := (X → Finset Y) × (Option X → Equiv.Perm E)

def roBatch (as : List (Y → Equiv.Perm A)) (v : World X Y A E W) :=
  as.foldr readRO v

def extBatch (ts : List (Extraction X Y E)) (v : World X Y A E W) :=
  ts.foldr (fun t => readExt t.1 t.2) v

private theorem ro_norm (as : List (Y → Equiv.Perm A)) (v : World X Y A E W) :
    ‖roBatch as v‖ = ‖v‖ := by
  induction as with
  | nil => rfl
  | cons a as ih => exact (norm_readRO a _).trans ih

private theorem ext_norm (ts : List (Extraction X Y E)) (v : World X Y A E W) :
    ‖extBatch ts v‖ = ‖v‖ := by
  induction ts with
  | nil => rfl
  | cons t ts ih => exact (norm_readExt t.1 t.2 _).trans ih

private theorem one_batch (as : List (Y → Equiv.Perm A)) (t : Extraction X Y E) (ε : ℝ)
    (cap : ∀ x, (t.1 x).card/(Fintype.card Y:ℝ) ≤ ε) (v : World X Y A E W) :
    ‖roBatch as (readExt t.1 t.2 v)-readExt t.1 t.2 (roBatch as v)‖ ≤
      as.length*(8*Real.sqrt 2*Real.sqrt ε)*‖v‖ := by
  induction as with
  | nil => simp [roBatch]
  | cons a as ih =>
    apply (norm_sub_le_norm_sub_add_norm_sub _ (readRO a (readExt t.1 t.2 (roBatch as v))) _).trans
    change ‖readRO a _ - readRO a _‖ + _ ≤ _
    rw [RO_subnorm]
    have h := query_extraction_prob t.1 ε cap a t.2 (roBatch as v)
    rw [ro_norm] at h
    simp only [List.length_cons,Nat.cast_add,Nat.cast_one,add_mul,one_mul]
    exact add_le_add ih h

/-- Move a batch of ordinary queries past a batch of recorded extractions.
Each extraction may have a different target and independent output map. -/
theorem batch_commutator (as : List (Y → Equiv.Perm A)) (ts : List (Extraction X Y E)) (ε : ℝ)
    (cap : ∀ t ∈ ts, ∀ x, (t.1 x).card/(Fintype.card Y:ℝ) ≤ ε) (v : World X Y A E W) :
    ‖roBatch as (extBatch ts v)-extBatch ts (roBatch as v)‖ ≤
      ts.length*as.length*(8*Real.sqrt 2*Real.sqrt ε)*‖v‖ := by
  induction ts with
  | nil => simp [extBatch]
  | cons t ts ih =>
    apply (norm_sub_le_norm_sub_add_norm_sub _ (readExt t.1 t.2 (roBatch as (extBatch ts v))) _).trans
    have now := one_batch as t ε (cap t (by simp)) (extBatch ts v)
    rw [ext_norm] at now
    change _ + ‖readExt t.1 t.2 _ - readExt t.1 t.2 _‖ ≤ _
    rw [ext_subnorm]
    have tail := ih (fun s hs => cap s (by simp [hs]))
    simp only [List.length_cons,Nat.cast_add,Nat.cast_one,add_mul,one_mul]
    rw [add_comm (↑ts.length * ↑as.length * (8 * Real.sqrt 2 * Real.sqrt ε) * ‖v‖)]
    exact add_le_add now tail

/-- The norm budget for these swaps is at most the simulation loss in
Theorem 2 under its amended public-query budget and actual fiber-spread bound. -/
theorem budget_commutator (b : Budget) (as : List (Y → Equiv.Perm A)) (ts : List (Extraction X Y E))
    (cap : ∀ t ∈ ts, ∀ x, (t.1 x).card/(Fintype.card Y:ℝ) ≤ (2:ℝ)^(-(b.gamma:ℝ)))
    (qa : as.length ≤ b.totalQueries + 4*b.qD) (qd : ts.length ≤ b.qD) (v : World X Y A E W) (unit : ‖v‖=1) :
    ‖roBatch as (extBatch ts v)-extBatch ts (roBatch as v)‖ ≤ simulationLoss b := by
  have h := batch_commutator as ts _ cap v
  rw [unit,mul_one,Real.sqrt_eq_rpow ((2:ℝ)^(-(b.gamma:ℝ))),←Real.rpow_mul (by norm_num : (0:ℝ)≤2)] at h
  have scale : Real.sqrt 2 ≤ 3/2 := by nlinarith [Real.sq_sqrt (by norm_num : (0:ℝ)≤2)]
  have num : (8:ℝ)*Real.sqrt 2 ≤ 12 := by linarith
  have slots : (ts.length:ℝ) * as.length ≤ (b.qD:ℝ)*(b.totalQueries+4*(b.qD:ℝ)) := by
    exact_mod_cast Nat.mul_le_mul qd qa
  apply h.trans
  unfold simulationLoss
  have t := mul_le_mul slots num (by positivity) (by positivity)
  have s := mul_le_mul_of_nonneg_right t (Real.rpow_nonneg (by norm_num : (0:ℝ)≤2) (-(b.gamma:ℝ)/2))
  convert s using 1 <;> ring

/-- Exchange adjacent calls after a possibly correlated transcript has
already been stored. The transcript may select the targets, output writes
and query schedule. Each branch must obey the same displayed bounds. -/
theorem controlled_batch {T : Type} [Fintype T] (as : T → List (Y → Equiv.Perm A))
    (ts : T → List (Extraction X Y E)) (q d : ℕ) (ε : ℝ)
    (cap : ∀ i t, t ∈ ts i → ∀ x, (t.1 x).card/(Fintype.card Y:ℝ) ≤ ε)
    (qa : ∀ i, (as i).length ≤ q) (qd : ∀ i, (ts i).length ≤ d)
    (v : PiLp 2 (fun _ : T => World X Y A E W)) :
    let left := (WithLp.equiv 2 _).symm fun i => roBatch (as i) (extBatch (ts i) (v i))
    let right := (WithLp.equiv 2 _).symm fun i => extBatch (ts i) (roBatch (as i) (v i))
    ‖left - right‖ ≤ ((d:ℝ)*q*(8*Real.sqrt 2*Real.sqrt ε))*‖v‖ := by
  intro left right
  let k : ℝ := (d:ℝ)*q*(8*Real.sqrt 2*Real.sqrt ε)
  have kn : 0 ≤ k := by dsimp [k]; positivity
  apply (sq_le_sq₀ (norm_nonneg _) (mul_nonneg kn (norm_nonneg _))).mp
  rw [mul_pow,PiLp.norm_sq_eq_of_L2 (fun _ : T => World X Y A E W),
    PiLp.norm_sq_eq_of_L2 (fun _ : T => World X Y A E W),Finset.mul_sum]
  apply Finset.sum_le_sum
  intro i _
  rw [←mul_pow]
  apply (sq_le_sq₀ (norm_nonneg _) (mul_nonneg kn (norm_nonneg _))).mpr
  apply (batch_commutator (as i) (ts i) ε (cap i) (v i)).trans
  apply mul_le_mul_of_nonneg_right _ (norm_nonneg _)
  apply mul_le_mul_of_nonneg_right _ (by positivity)
  exact_mod_cast Nat.mul_le_mul (qd i) (qa i)

/-- Independent extractor-output registers record in either order without
disturbance. This identity applies to repeated targets as well. -/
theorem extraction_commutes {E₁ E₂ : Type} [Fintype E₁] [Fintype E₂] (S T : X → Finset Y)
    (r : Option X → Equiv.Perm E₁) (s : Option X → Equiv.Perm E₂)
    (v : World X Y A (E₁ × E₂) W) :
    readExt S (fun x => (r x).prodCongr (Equiv.refl E₂))
      (readExt T (fun x => (Equiv.refl E₁).prodCongr (s x)) v) =
    readExt T (fun x => (Equiv.refl E₁).prodCongr (s x))
      (readExt S (fun x => (r x).prodCongr (Equiv.refl E₂)) v) := by
  rfl

end
end Frodo.Security.QuantumExtract
