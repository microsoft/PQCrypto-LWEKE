import SecurityProofs.Quantum.DecapInstrument
import SecurityProofs.Quantum.ExtractSpectral

/-! Single-request bound on the coherent Figure 5 key difference,
with a common extracted record. The only correctness term is true
decryption failure at a selected, reread and verified address. -/
namespace Frodo.Security.QuantumDecapInstrument
open Frodo Figure5Profile QuantumExtract QuantumPuncture
open Figure5Expansion Figure5ExpansionAtom
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {X Z Y K : Type} [LinearOrder X] [Fintype X] [Fintype Z] [Fintype Y] [Nonempty Y] [Fintype K]

theorem flag_mass (pr : Ietf.Primitives) (r : Z → Request p X) (v : Amplitudes X (G2Answer p) Z)
    (ε : ℝ) (cap : ∀ z x, ((targetFiber pr (r z) x).card : ℝ) / Fintype.card (G2Answer p) ≤ ε) :
    let w := decompressed (fun z => targetFiber pr (r z)) v
    spectralMass w (fun z => missing pr (r z)) + spectralMass w (fun z => stale pr (r z)) ≤
      2*ε*bornWeight v := by
  let xs := (Finset.univ : Finset X).toList
  let S := fun z => targetFiber pr (r z)
  let a := fun z => secretAddress pr (r z)
  have h := Spectral.full_miss_add_stale xs (Finset.nodup_toList _) (by simp [xs]) S a ε cap v
  unfold spectralMass
  simpa [Fintype.sum_option,missing,stale,xs,S,a,decompressed] using! h

theorem recorded_fiber_bound (pr : Ietf.Primitives) (r : Z → Request p X) (v : Amplitudes X (G2Answer p) Z)
    (ε : ℝ) (cap : ∀ z x, ((targetFiber pr (r z) x).card : ℝ) / Fintype.card (G2Answer p) ≤ ε) :
    ‖realState pr r v - simState pr r v‖^2 ≤
      2*(2*ε*bornWeight v + spectralMass (decompressed (fun z => targetFiber pr (r z)) v)
        (fun z => wrong pr (r z))) :=
  (recorded_distance pr r v).trans (mul_le_mul_of_nonneg_left (add_le_add_left (flag_mass pr r v ε cap) _) (by norm_num))

theorem good_recorded (p : Profile) (base : Ietf.Primitives) (T : Table p) (good : ¬Bad p base T)
    (r : Z → Request p X) (v : Amplitudes X (G2Answer p) Z) :
    let pr := primitives p base T
    ‖realState pr r v - simState pr r v‖^2 ≤
      2*(2*seedMass p*bornWeight v + spectralMass (decompressed (fun z => targetFiber pr (r z)) v)
        (fun z => wrong pr (r z))) := by
  apply recorded_fiber_bound
  intro z x
  exact good_fiber p base T good _ _ _ _ _ x

theorem write_norm_sq (w : Option X → Amplitudes X Y Z) (reply : Z → Option X → DB X Y → K) :
    ‖writeKey w reply‖^2 = spectralMass w (fun _ _ _ => True) := by
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Registers X Y Z K => ℂ)]
  simp only [spectralMass,Fintype.sum_prod_type,if_true]
  apply Finset.sum_congr rfl; intro z _
  apply Finset.sum_congr rfl; intro t _
  apply Finset.sum_congr rfl; intro db _
  change (∑ k : K, ‖(if k=reply z t db then w t db z else 0)‖^2) = _
  simp [apply_ite]

/-- Any common coherent continuation and any visible event, including
measurements that discard the private record and oracle database. -/
theorem recorded_observed (p : Profile) (base : Ietf.Primitives) (T : Table p) (good : ¬Bad p base T)
    (r : Z → Request p X) (v : Amplitudes X (G2Answer p) Z) (unit : bornWeight v = 1)
    (U : State (Registers X (G2Answer p) Z (Field p)) ≃ₗᵢ[ℂ] State (Registers X (G2Answer p) Z (Field p)))
    (E : Finset (Registers X (G2Answer p) Z (Field p))) :
    let pr := primitives p base T
    |QROM.acceptMass E (U (realState pr r v)) - QROM.acceptMass E (U (simState pr r v))| ≤
      Real.sqrt (2*(2*seedMass p + spectralMass (decompressed (fun z => targetFiber pr (r z)) v)
        (fun z => wrong pr (r z)))) := by
  intro pr
  have normalized (f : Z → Option X → DB X (G2Answer p) → Field p) :
      ‖U (writeKey (decompressed (fun z => targetFiber pr (r z)) v) f)‖ = 1 := by
    rw [LinearIsometryEquiv.norm_map]
    have e := write_norm_sq (decompressed (fun z => targetFiber pr (r z)) v) f
    rw [spectral_total,unit] at e
    nlinarith [norm_nonneg (writeKey (decompressed (fun z => targetFiber pr (r z)) v) f)]
  apply (QuantumHybrid.acceptMass_diff_le E _ _ (normalized _) (normalized _)).trans
  rw [←map_sub,LinearIsometryEquiv.norm_map]
  apply Real.le_sqrt_of_sq_le
  simpa only [unit,mul_one] using! good_recorded p base T good r v

end
end Frodo.Security.QuantumDecapInstrument
