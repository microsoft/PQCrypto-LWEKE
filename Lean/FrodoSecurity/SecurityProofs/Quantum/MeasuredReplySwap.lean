import SecurityProofs.Quantum.AdaptiveErasure
import SecurityProofs.Quantum.MeasuredQuerySwap

/-! Real decapsulation as a single addressed G₂-response operation with a
fresh classical output, and commutation of its measurement with an extraction. -/
namespace Frodo.Security.QuantumDecapInstrument.MeasNoRecord
open Frodo Figure5Profile QuantumExtract QuantumPuncture Sequence Measured
open Frodo.KEM (Profile)
open scoped Classical
open private Sequence.update from SecurityProofs.Quantum.DecapCircuit
noncomputable section
set_option maxRecDepth 5000
set_option linter.unusedSectionVars false
set_option maxHeartbeats 160000
variable {X Z Z' : Type} [LinearOrder X] [Fintype X] [Fintype Z] [Fintype Z'] {p : Profile}

theorem projected_coordinate (pr : Ietf.Primitives) (r : Request p X) (v : Ket X (G2Answer p) Z)
    (w : Ket X (G2Answer p) Z') (z : Z) (z' : Z') (h : ∀ db, v (z,db)=w (z',db)) (t : Option X) (db) :
    projected pr r v t (z,db)=projected pr r w t (z',db) := by
  apply change_coordinate (Finset.univ : Finset X).toList _ _ z z'
  intro d
  simp only [recordBranch]
  split
  · exact change_coordinate _ _ _ _ _ h d
  · rfl

theorem projected_zero (pr : Ietf.Primitives) (r : Request p X) (t : Option X) :
    projected pr r (0 : Ket X (G2Answer p) Z) t=0 := by
  have e : compress (0 : Ket X (G2Answer p) Z)=0 := by simpa using compress_sub (0 : Ket X (G2Answer p) Z) 0
  have c : recordBranch (fun _ : Z => targetFiber pr r) 0 t=0 := by funext d z; simp [recordBranch]
  ext ⟨z,d⟩
  change basisChange _ (recordBranch _ (compress (0 : Ket X (G2Answer p) Z)) t) d z = 0
  rw [e,c]
  have same : compress (0 : Ket X (G2Answer p) Z) d z=0 := by rw [e];rfl
  exact same

theorem project_gate (pr : Ietf.Primitives) (r : Request p X) (U : Unitary Z)
    (v : Ket X (G2Answer p) Z) (t : Option X) :
    projected pr r (compute U v) t=compute U (projected pr r v t) := by
  have eq : compress (compute U v) = visibleGate U (compress v) := basisChange_gate _ _ _
  have comm (w : Amplitudes X (G2Answer p) Z) :
      recordBranch (fun _ : Z => targetFiber pr r) (visibleGate U w) t =
      visibleGate U (recordBranch (fun _ : Z => targetFiber pr r) w t) := by
    funext db z
    by_cases h : extraction (targetFiber pr r) db=t
    · have slice : recordBranch (fun _ : Z => targetFiber pr r) w t db=w db := by funext z; simp [recordBranch,h]
      simp [visibleGate,slice,recordBranch,h]
    · have slice : recordBranch (fun _ : Z => targetFiber pr r) w t db=(fun _ => 0) := by funext z; simp [recordBranch,h]
      simp [visibleGate,slice,recordBranch,h]
      have zero : WithLp.toLp 2 (fun _ : Z => (0:ℂ)) = (0 : State Z) := rfl
      rw [zero,map_zero]; rfl
  ext ⟨z,db⟩
  change basisChange _ (recordBranch _ (compress (compute U v)) t) db z = _
  rw [eq,comm,basisChange_gate]; rfl

theorem project_visible (pr : Ietf.Primitives) (r : Request p X) (l : Z → Z)
    (v : Ket X (G2Answer p) Z) (o : Z) (t : Option X) :
    projected pr r (visible l v o) t=visible l (projected pr r v t) o := by
  ext ⟨z,d⟩
  by_cases h : l z=o
  · change _ = if l z=o then _ else _
    rw [if_pos h]
    exact projected_coordinate pr r _ v z z (fun db => by simp [visible,h]) t d
  · change _ = if l z=o then _ else _
    rw [if_neg h,projected_coordinate pr r _ (0 : Ket X (G2Answer p) Z) z z (fun db => by simp [visible,h]) t d,projected_zero];rfl

def place (k₀ : Field p) (v : Ket X (G2Answer p) Z) : Ket X (G2Answer p) (Z × Field p) :=
  (WithLp.equiv 2 _).symm fun ⟨⟨z,k⟩,d⟩ => if k=k₀ then v (z,d) else 0

def gather (w : Field p → Ket X (G2Answer p) Z) : Ket X (G2Answer p) (Z × Field p) :=
  (WithLp.equiv 2 _).symm fun ⟨⟨z,k⟩,d⟩ => w k (z,d)

theorem gather_weight (w : Field p → Ket X (G2Answer p) Z) : ‖gather w‖^2=∑ k, ‖w k‖^2 := by
  simp only [PiLp.norm_sq_eq_of_L2 (fun _ : _ × DB X (G2Answer p) => ℂ),Fintype.sum_prod_type,gather]
  rw [Finset.sum_comm];rfl

theorem place_norm (k₀ : Field p) (v : Ket X (G2Answer p) Z) : ‖place k₀ v‖=‖v‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  simp only [PiLp.norm_sq_eq_of_L2 (fun _ : _ × DB X (G2Answer p) => ℂ),Fintype.sum_prod_type,place]
  apply Finset.sum_congr rfl; intro z _
  rw [Finset.sum_comm];simp [apply_ite]

private def realPort (pr : Ietf.Primitives) (r : Request p X) : Port X (G2Answer p) (Z × Field p) :=
  ⟨fun _ => secretAddress pr r,fun y => (Equiv.refl Z).prodCongr
    (Equiv.swap (fallbackKey r) (replyAt pr r (secretAddress pr r) (some y))),fun _ _ => rfl⟩

private theorem action_at (pr : Ietf.Primitives) (r : Request p X) (v : Ket X (G2Answer p) Z) :
    applyPort (realPort pr r) (place (fallbackKey r) v)=gather (fun k => reply pr r k v) := by
  ext ⟨⟨z,k⟩,d⟩
  change (if ((Sequence.update (realPort pr r) (d (secretAddress pr r))).symm (z,k)).2=fallbackKey r then
      v (((Sequence.update (realPort pr r) (d (secretAddress pr r))).symm (z,k)).1,d) else 0) =
    (if k=realReply pr r d then v (z,d) else 0)
  cases e : d (secretAddress pr r) with
  | none =>
    by_cases hk : k = fallbackKey r <;> simp [Sequence.update,realPort,realReply,e,replyAt,hk]
  | some y =>
    simp only [Sequence.update,realPort,Option.elim_some,Equiv.prodCongr_symm,Equiv.prodCongr_apply,
      Prod.map,Equiv.refl_symm,Equiv.refl_apply,Equiv.symm_apply_eq,Equiv.swap_apply_left,realReply,e]

private theorem project_gather (pr : Ietf.Primitives) (r : Request p X) (w : Field p → Ket X (G2Answer p) Z)
    (t : Option X) : projected pr r (gather w) t=gather (fun k => projected pr r (w k) t) := by
  ext ⟨⟨z,k⟩,d⟩
  exact projected_coordinate pr r _ (w k) (z,k) z (fun _ => rfl) t d

private theorem project_place (pr : Ietf.Primitives) (r : Request p X) (v : Ket X (G2Answer p) Z)
    (k₀ : Field p) (t : Option X) : projected pr r (place k₀ v) t=place k₀ (projected pr r v t) := by
  ext ⟨⟨z,k⟩,d⟩
  by_cases h : k=k₀
  · change _ = if k=k₀ then _ else _
    rw [if_pos h]
    exact projected_coordinate pr r _ v (z,k) z (fun db => by simp [place,h]) t d
  · change _ = if k=k₀ then _ else _
    rw [if_neg h,projected_coordinate pr r _ (0 : Ket X (G2Answer p) Z) (z,k) z (fun db => by simp [place,h]) t d,projected_zero];rfl

/-- The classical-key read costs one extraction/ordinary response exchange,
even with arbitrary entanglement with the adversary's workspace. -/
theorem reply_swap (pr : Ietf.Primitives) (r a : Request p X) (ε : ℝ)
    (cap : ∀ x, ((targetFiber pr r x).card:ℝ)/Fintype.card (G2Answer p) ≤ ε)
    (v : Ket X (G2Answer p) Z) :
    Real.sqrt (∑ o : Option X × Field p,
      ‖reply pr a o.2 (projected pr r v o.1)-projected pr r (reply pr a o.2 v) o.1‖^2) ≤
      sharpScale ε*‖v‖ := by
  have h := query_swap pr r ε cap (realPort pr a) (place (fallbackKey a) v)
  simp only [project_place,action_at,project_gather,place_norm] at h
  have eq (u w : Field p → Ket X (G2Answer p) Z) : gather u-gather w=gather (u-w) := rfl
  simpa only [eq,gather_weight,Pi.sub_apply,Fintype.sum_prod_type] using h

end
end Frodo.Security.QuantumDecapInstrument.MeasNoRecord
