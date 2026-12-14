import SecurityProofs.Quantum.ExtractJointSchedule

/-! Extraction and classical responses on one quantum table. A response
may expose the full ordinary answer or just its re-encryption test. -/
namespace Frodo.Security.GHS5
open QuantumDecapInstrument QuantumExtract QuantumPuncture QuantumDecapInstrument.Sequence
open QuantumDecapInstrument.Measured (visible)
open QuantumDecapInstrument.MeasNoRecord (change_coordinate applyPort packet packet_view packet_read
  packet_norm packet_sub)
open private Sequence.record_sub from SecurityProofs.Quantum.DecapSequence
open private Sequence.update from SecurityProofs.Quantum.DecapCircuit
open private MeasNoRecord.init MeasNoRecord.swap MeasNoRecord.by_view MeasNoRecord.init_compress
  MeasNoRecord.init_norm MeasNoRecord.read_init from SecurityProofs.Quantum.MeasuredQuerySwap
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 5000
set_option synthInstance.maxSize 3000
set_option maxHeartbeats 300000
variable {X Y Z Z' I : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y]
  [Fintype Z] [Fintype Z'] [Fintype I]

/-- Extract the least matching address in the compressed basis. Keep the
unnormalized branch, including its table register, in the ordinary basis. -/
def extPart (S : X → Finset Y) (v : Ket X Y Z) (t : Option X) : Ket X Y Z :=
  (WithLp.equiv 2 _).symm fun ⟨z,h⟩ => decompressed (fun _ : Z => S) (compress v) t h z

theorem ext_mask (S : X → Finset Y) (v : Ket X Y Z) (t : Option X) :
    compress (extPart S v t) = recordBranch (fun _ => S) (compress v) t :=
  change_twice _ _

theorem ext_sub (S : X → Finset Y) (u v : Ket X Y Z) (t : Option X) :
    extPart S (u-v) t = extPart S u t - extPart S v t := by
  ext ⟨z,h⟩
  simp only [extPart,decompressed,compress_sub,Sequence.record_sub,change_sub,
    WithLp.equiv_symm_apply,PiLp.toLp_apply,Pi.sub_apply,PiLp.sub_apply]

theorem ext_mass (S : X → Finset Y) (v : Ket X Y Z) (V : Finset Z) :
    (∑ t, QROM.acceptMass (V ×ˢ Finset.univ) (extPart S v t)) =
      QROM.acceptMass (V ×ˢ Finset.univ) v := by
  simp only [QROM.acceptMass,Finset.sum_product]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl
  intro z _
  change (∑ t, ∑ db, ‖basisChange _ (recordBranch (fun _ : Z => S) (compress v) t) db z‖^2) = _
  simp_rw [marginal]
  rw [Finset.sum_comm]
  calc
    _ = ∑ d, ‖compress v d z‖^2 := by
      apply Finset.sum_congr rfl
      intro d _
      simp [recordBranch,apply_ite]
    _ = _ := marginal _ (amplitude v) z

theorem ext_total (S : X → Finset Y) (v : Ket X Y Z) :
    ∑ t, ‖extPart S v t‖^2 = ‖v‖^2 := by
  simpa only [Finset.univ_product_univ,QROM.acceptMass,PiLp.norm_sq_eq_of_L2
    (fun _ : Z × DB X Y => ℂ)] using ext_mass S v Finset.univ

private theorem ext_coord (S : X → Finset Y) (v : Ket X Y Z) (w : Ket X Y Z')
    (z : Z) (z' : Z') (h : ∀ db, v (z,db) = w (z',db)) (t : Option X) (db : DB X Y) :
    extPart S v t (z,db) = extPart S w t (z',db) := by
  apply change_coordinate (Finset.univ : Finset X).toList _ _ z z'
  intro d
  simp only [recordBranch]
  split
  · exact change_coordinate _ _ _ _ _ h d
  · rfl

theorem ext_zero (S : X → Finset Y) (t : Option X) :
    extPart S (0 : Ket X Y Z) t = 0 := by
  simpa using ext_sub S (0 : Ket X Y Z) 0 t

theorem ext_gate (S : X → Finset Y) (U : Unitary Z) (v : Ket X Y Z) (t : Option X) :
    extPart S (compute U v) t = compute U (extPart S v t) := by
  have eq : compress (compute U v) = visibleGate U (compress v) := basisChange_gate _ _ _
  have comm (w : Amplitudes X Y Z) :
      recordBranch (fun _ : Z => S) (visibleGate U w) t =
      visibleGate U (recordBranch (fun _ : Z => S) w t) := by
    funext db z
    by_cases h : extraction S db = t
    · have e : recordBranch (fun _ : Z => S) w t db = w db := by funext z; simp [recordBranch,h]
      simp [visibleGate,e,recordBranch,h]
    · have e : recordBranch (fun _ : Z => S) w t db = (fun _ => 0) := by
        funext z; simp [recordBranch,h]
      simp [visibleGate,e,recordBranch,h]
      have zero : WithLp.toLp 2 (fun _ : Z => (0:ℂ)) = (0 : State Z) := rfl
      rw [zero,map_zero]; rfl
  ext ⟨z,db⟩
  change basisChange _ (recordBranch _ (compress (compute U v)) t) db z = _
  rw [eq,comm,basisChange_gate]; rfl

theorem ext_visible (S : X → Finset Y) (l : Z → Z) (v : Ket X Y Z) (o : Z) (t : Option X) :
    extPart S (visible l v o) t = visible l (extPart S v t) o := by
  ext ⟨z,d⟩
  by_cases h : l z = o
  · change _ = if l z=o then _ else _
    rw [if_pos h]
    exact ext_coord S _ v z z (fun db => by simp [visible,h]) t d
  · change _ = if l z=o then _ else _
    rw [if_neg h,ext_coord S _ (0 : Ket X Y Z) z z (fun db => by simp [visible,h]) t d,ext_zero]
    rfl

private theorem ext_packet (a : Z → X) (S : X → Finset Y) (v : Ket X Y Z) :
    packet a (extPart S v) = readExt S MeasNoRecord.swap (packet a (MeasNoRecord.init v)) := by
  apply MeasNoRecord.by_view
  rintro db x ⟨z,t,e⟩
  cases e
  change MarkedDB.view (packet a (extPart S v)) db (x,z,t,()) =
    Deferred.slice (readExt S MeasNoRecord.swap (packet a (MeasNoRecord.init v))) db t (x,z,())
  rw [packet_view,Deferred.slice_extraction]
  change _ = MarkedDB.view (packet a (MeasNoRecord.init v)) db
    (x,z,(MeasNoRecord.swap (extraction S db)).symm t,())
  rw [packet_view,MeasNoRecord.init_compress,ext_mask]
  have eq : (MeasNoRecord.swap (extraction S db)).symm t = none ↔ extraction S db = t := by
    rw [Equiv.symm_apply_eq,MeasNoRecord.swap,Equiv.swap_apply_left]; exact eq_comm
  simp only [recordBranch,eq]

theorem ext_query (S : X → Finset Y) (ε : ℝ) (cap : ∀ x, (S x).card/(Fintype.card Y:ℝ) ≤ ε)
    (P : Port X Y Z) (v : Ket X Y Z) :
    Real.sqrt (∑ t, ‖applyPort P (extPart S v t) - extPart S (applyPort P v) t‖^2)
      ≤ sharpScale ε * ‖v‖ := by
  have h := sharp_query_extraction S ε cap P.write MeasNoRecord.swap
    (packet P.address (MeasNoRecord.init v))
  rw [←ext_packet,←packet_read,←packet_read,MeasNoRecord.read_init,←ext_packet,
    ←packet_sub,MeasNoRecord.init_norm] at h
  rw [←Real.sqrt_sq (norm_nonneg _),packet_norm] at h
  exact h

/-- Classical observation of a function of one ordinary table entry. -/
def cut (x : X) (f : Option Y → I) (v : Ket X Y Z) (k : I) : Ket X Y Z :=
  (WithLp.equiv 2 _).symm fun ⟨z,h⟩ => if f (h x) = k then v (z,h) else 0

theorem cut_total (x : X) (f : Option Y → I) (v : Ket X Y Z) :
    ∑ k, ‖cut x f v k‖^2 = ‖v‖^2 := by
  simp only [PiLp.norm_sq_eq_of_L2 (fun _ : Z × DB X Y => ℂ)]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl
  rintro ⟨z,h⟩ _
  simp [cut,apply_ite]

theorem cut_sub (x : X) (f : Option Y → I) (u v : Ket X Y Z) (k : I) :
    cut x f (u-v) k = cut x f u k - cut x f v k := by
  ext ⟨z,h⟩
  by_cases e : f (h x) = k <;> simp [cut,e]

private def bundle (w : I → Ket X Y Z) : Ket X Y (Z × I) :=
  (WithLp.equiv 2 _).symm fun ⟨⟨z,k⟩,d⟩ => w k (z,d)

private theorem bundle_weight (w : I → Ket X Y Z) : ‖bundle w‖^2 = ∑ k, ‖w k‖^2 := by
  simp only [PiLp.norm_sq_eq_of_L2 (fun _ : _ × DB X Y => ℂ),Fintype.sum_prod_type,bundle]
  rw [Finset.sum_comm]; rfl

private theorem ext_bundle (S : X → Finset Y) (w : I → Ket X Y Z) (t : Option X) :
    extPart S (bundle w) t = bundle (fun k => extPart S (w k) t) := by
  ext ⟨⟨z,k⟩,d⟩
  exact ext_coord S _ (w k) (z,k) z (fun _ => rfl) t d

private def fresh (k₀ : I) (v : Ket X Y Z) : Ket X Y (Z × I) :=
  bundle (fun k => if k=k₀ then v else 0)

private theorem fresh_norm (k₀ : I) (v : Ket X Y Z) : ‖fresh k₀ v‖ = ‖v‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  simp [fresh,bundle_weight,apply_ite]

private theorem ext_fresh (S : X → Finset Y) (v : Ket X Y Z) (k₀ : I) (t : Option X) :
    extPart S (fresh k₀ v) t = fresh k₀ (extPart S v t) := by
  rw [fresh,fresh,ext_bundle]
  apply congrArg bundle
  funext k
  by_cases h : k=k₀ <;> simp [h,ext_zero]

/-- An ordinary read into a fresh register initialized at the default reply. -/
private def cutPort (x : X) (f : Option Y → I) : Port X Y (Z × I) :=
  ⟨fun _ => x,fun y => (Equiv.refl Z).prodCongr (Equiv.swap (f none) (f (some y))),fun _ _ => rfl⟩

private theorem read_cut (x : X) (f : Option Y → I) (v : Ket X Y Z) :
    applyPort (cutPort x f) (fresh (f none) v) = bundle (cut x f v) := by
  ext ⟨⟨z,k⟩,d⟩
  let a := (Sequence.update (cutPort (Z:=Z) x f) (d x)).symm (z,k)
  change (if a.2 = f none then v else (0 : Ket X Y Z)) (a.1,d) =
    (if f (d x) = k then v (z,d) else 0)
  have adr : a.1 = z := by
    unfold a
    cases d x <;> rfl
  have out : a.2 = f none ↔ f (d x) = k := by
    unfold a
    cases d x with
    | none => exact eq_comm
    | some y =>
      change (Equiv.swap (f none) (f (some y))).symm k = f none ↔ _
      rw [Equiv.symm_apply_eq,Equiv.swap_apply_left]
      exact eq_comm
  rw [adr,if_congr out (rfl : v = v) rfl]
  split <;> rfl

theorem ext_cut (S : X → Finset Y) (ε : ℝ) (cap : ∀ x, (S x).card/(Fintype.card Y:ℝ) ≤ ε)
    (x : X) (f : Option Y → I) (v : Ket X Y Z) :
    Real.sqrt (∑ o : Option X × I,
      ‖cut x f (extPart S v o.1) o.2 - extPart S (cut x f v o.2) o.1‖^2) ≤ sharpScale ε * ‖v‖ := by
  have h := ext_query S ε cap (cutPort x f) (fresh (f none) v)
  simp only [ext_fresh,read_cut,ext_bundle,fresh_norm] at h
  have eq (u w : I → Ket X Y Z) : bundle u - bundle w = bundle (u-w) := rfl
  simpa only [eq,bundle_weight,Pi.sub_apply,Fintype.sum_prod_type] using h

end
end Frodo.Security.GHS5
