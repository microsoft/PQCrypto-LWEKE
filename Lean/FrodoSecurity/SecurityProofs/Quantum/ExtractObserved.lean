import SecurityProofs.Quantum.ExtractDeferred

/-! Observable probability after discarding the private extraction record
and compressed database. A prior classical transcript may be retained in a
coherent register and may select the targets, intervening gates, and budget. -/
namespace Frodo.Security.QuantumExtract.Deferred
open QuantumPuncture MarkedDB QROM
open scoped Classical
noncomputable section
variable {H X Y A E W : Type} [Fintype H] [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y]
    [Fintype A] [Fintype E] [Fintype W]
set_option linter.unusedSectionVars false
set_option maxHeartbeats 700000

def born (event : Finset (Live X A W)) (v : World X Y A E W) : ℝ :=
  ∑ db, ∑ e, acceptMass event (slice v db e)

theorem born_extraction (S : X → Finset Y) (out : Option X → Equiv.Perm E)
    (event : Finset (Live X A W)) (v : World X Y A E W) :
    born event (readExt S out v) = born event v := by
  unfold born
  apply Finset.sum_congr rfl; intro db _
  simp only [slice_extraction]
  exact (out (extraction S db)).symm.sum_comp (fun e => acceptMass event (slice v db e))

theorem born_records (t : Program X Y A E W) (event : Finset (Live X A W)) (v : World X Y A E W) :
    born event (run (records t) v) = born event v := by
  induction t generalizing v with
  | nil => rfl
  | cons s t ih =>
    cases s with
    | evolve | ordinary => exact ih v
    | record S out => exact (ih (readExt S out v)).trans (born_extraction ..)

def flatState (v : World X Y A E W) : State (Basis X Y A E W) :=
  (WithLp.equiv 2 _).symm fun z => slice v z.1 z.2.1 z.2.2

theorem flat_norm (v : World X Y A E W) : ‖flatState v‖=‖v‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [←sliced_norm,PiLp.norm_sq_eq_of_L2 (fun _ : Basis X Y A E W => ℂ),Fintype.sum_prod_type]
  apply Finset.sum_congr rfl; intro db _
  rw [Fintype.sum_prod_type]
  exact Finset.sum_congr rfl fun e _ => (PiLp.norm_sq_eq_of_L2 (fun _ : Live X A W => ℂ) (slice v db e)).symm

def visibleEvent (event : Finset (Live X A W)) : Finset (Basis X Y A E W) :=
  Finset.univ ×ˢ (Finset.univ ×ˢ event)

theorem born_flat (event : Finset (Live X A W)) (v : World X Y A E W) :
    born event v = acceptMass (visibleEvent event) (flatState v) := by
  simp only [born,acceptMass,visibleEvent,Finset.sum_product]
  rfl

theorem born_diff (event : Finset (Live X A W)) (u v : World X Y A E W) (hu : ‖u‖=1) (hv : ‖v‖=1) :
    |born event u-born event v| ≤ ‖u-v‖ := by
  rw [born_flat,born_flat]
  apply (QuantumHybrid.acceptMass_diff_le _ _ _ ((flat_norm _).trans hu) ((flat_norm _).trans hv)).trans_eq
  exact flat_norm (u-v)

/-- The measured acceptance gap of adding all private extraction writes,
with unrestricted interleaving and arbitrary live unitaries. -/
theorem erase_observed (t : Program X Y A E W) (ε : ℝ) (cap : bounded ε t)
    (event : Finset (Live X A W)) (v : World X Y A E W) (unit : ‖v‖=1) :
    |born event (run t v)-born event (run (erase t) v)| ≤ crossings t*scale ε := by
  rw [←born_records t event (run (erase t) v)]
  apply (born_diff _ _ _ ((run_norm ..).trans unit) ((run_norm ..).trans ((run_norm ..).trans unit))).trans
  simpa only [unit,mul_one] using defer t ε cap v

abbrev Sectors (H X Y A E W : Type) [Fintype Y] := PiLp 2 (fun _ : H => World X Y A E W)

def applySectors (f : H → World X Y A E W → World X Y A E W) (v : Sectors H X Y A E W) :
    Sectors H X Y A E W := (WithLp.equiv 2 _).symm (fun h => f h (v h))

private def flatSectors (v : Sectors H X Y A E W) : State (H × Basis X Y A E W) :=
  (WithLp.equiv 2 _).symm fun z => flatState (v z.1) z.2

private theorem sectors_norm (v : Sectors H X Y A E W) : ‖flatSectors v‖=‖v‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : H × Basis X Y A E W => ℂ),Fintype.sum_prod_type,
    PiLp.norm_sq_eq_of_L2 (fun _ : H => World X Y A E W)]
  apply Finset.sum_congr rfl; intro h _
  change (∑ i, ‖flatState (v h) i‖^2) = _
  rw [← PiLp.norm_sq_eq_of_L2 (fun _ : Basis X Y A E W => ℂ),flat_norm]

private def sectorEvent (ev : H → Finset (Live X A W)) : Finset (H × Basis X Y A E W) :=
  Finset.univ.filter (fun z => z.2 ∈ visibleEvent (ev z.1))

private theorem sectors_born (ev : H → Finset (Live X A W)) (v : Sectors H X Y A E W) :
    acceptMass (sectorEvent ev) (flatSectors v) = ∑ h, born (ev h) (v h) := by
  unfold acceptMass sectorEvent
  rw [Finset.sum_filter,Fintype.sum_prod_type]
  apply Finset.sum_congr rfl; intro h _
  rw [born_flat,acceptMass,← Finset.sum_filter]
  congr 1
  ext i; simp

private theorem apply_norm {f : H → World X Y A E W → World X Y A E W}
    (same : ∀ h u, ‖f h u‖=‖u‖) (v : Sectors H X Y A E W) : ‖applySectors f v‖=‖v‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [PiLp.norm_sq_eq_of_L2,PiLp.norm_sq_eq_of_L2]
  exact Finset.sum_congr rfl fun h _ => congrArg (·^2) (same h _)

/-- The control register holds an earlier recorded transcript; the input
can still be entangled with that register. Each compatible continuation may
use its own gates, extraction targets, and outcome predicate. -/
theorem controlled_observed (t : H → Program X Y A E W) (ε : ℝ) (cap : ∀ h, bounded ε (t h))
    (n : ℕ) (budget : ∀ h, crossings (t h) ≤ n) (ev : H → Finset (Live X A W))
    (v : Sectors H X Y A E W) (unit : ‖v‖=1) :
    |(∑ h, born (ev h) (run (t h) (v h))) -
        ∑ h, born (ev h) (run (erase (t h)) (v h))| ≤ n*scale ε := by
  let u := applySectors (fun h => run (t h)) v
  let w := applySectors (fun h a => run (records (t h)) (run (erase (t h)) a)) v
  have hu : ‖u‖=1 := (apply_norm (fun h a => run_norm (t h) a) v).trans unit
  have hw : ‖w‖=1 := (apply_norm (fun h a => (run_norm ..).trans (run_norm (erase (t h)) a)) v).trans unit
  have left := sectors_born ev u
  change acceptMass _ _ = ∑ h, born (ev h) (run (t h) (v h)) at left
  have right := sectors_born ev w
  change acceptMass _ _ = ∑ h, born (ev h) (run (records (t h)) (run (erase (t h)) (v h))) at right
  simp only [born_records] at right
  rw [← left,←right]
  apply (QuantumHybrid.acceptMass_diff_le _ _ _ ((sectors_norm _).trans hu) ((sectors_norm _).trans hw)).trans
  change ‖flatSectors (u-w)‖ ≤ _
  rw [sectors_norm]
  have nn : 0 ≤ (n:ℝ)*scale ε := by unfold scale; positivity
  have bd : ‖u-w‖ ≤ (n:ℝ)*scale ε*‖v‖ := by
    apply (sq_le_sq₀ (norm_nonneg _) (mul_nonneg nn (norm_nonneg _))).mp
    rw [mul_pow,PiLp.norm_sq_eq_of_L2 (fun _ : H => World X Y A E W),
      PiLp.norm_sq_eq_of_L2 (fun _ : H => World X Y A E W),Finset.mul_sum]
    apply Finset.sum_le_sum; intro h _
    rw [←mul_pow]
    apply (sq_le_sq₀ (norm_nonneg _) (mul_nonneg nn (norm_nonneg _))).mpr
    apply (defer (t h) ε (cap h) (v h)).trans
    exact mul_le_mul_of_nonneg_right (mul_le_mul_of_nonneg_right (by exact_mod_cast budget h)
      (by unfold scale; positivity)) (norm_nonneg _)
  simpa only [unit,mul_one] using bd

end
end Frodo.Security.QuantumExtract.Deferred
