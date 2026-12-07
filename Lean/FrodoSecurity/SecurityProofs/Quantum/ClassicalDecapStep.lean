import SecurityProofs.Quantum.DecapRecordedCCA

/-! The extraction result is measured privately and the returned key is
classical. Both real and simulated branches read the same G₂ table. The
middle reply replaces the real reply by the fallback only on empty extraction. -/
namespace Frodo.Security.QuantumDecapInstrument.Measured
open Frodo Figure5Profile QuantumExtract QuantumPuncture Sequence
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option synthInstance.maxSize 2000
set_option maxHeartbeats 650000
set_option linter.unusedSectionVars false
variable {X Y Z K : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z] [Fintype K]
variable {p : Profile}
open private Sequence.reorder Sequence.record_sub from SecurityProofs.Quantum.DecapSequence

inductive Mode where | real | middle | sim

def key (mode : Mode) (pr : Ietf.Primitives) (r : Request p X) (t : Option X) (h : DB X (G2Answer p)) :=
  match mode with
  | .real => realReply pr r h
  | .middle => t.elim (fallbackKey r) (fun _ => realReply pr r h)
  | .sim => simulatedReply pr r t h

def bad (pr : Ietf.Primitives) (r : Request p X) (t : Option X) : Prop :=
  ∃ x, t=some x ∧ x ≠ secretAddress pr r

def projected (pr : Ietf.Primitives) (r : Request p X) (v : Ket X (G2Answer p) Z) (t : Option X) :
    Ket X (G2Answer p) Z := (WithLp.equiv 2 _).symm fun ⟨z,h⟩ =>
  decompressed (fun _ : Z => targetFiber pr r) (compress v) t h z

def branch (mode : Mode) (pr : Ietf.Primitives) (r : Request p X) (v : Ket X (G2Answer p) Z)
    (t : Option X) (k : Field p) : Ket X (G2Answer p) Z :=
  (WithLp.equiv 2 _).symm fun ⟨z,h⟩ => if k=key mode pr r t h then projected pr r v t (z,h) else 0

def slice (v : Ket X Y (Next X Z K)) (t : Option X) (k : K) : Ket X Y Z :=
  (WithLp.equiv 2 _).symm fun ⟨z,db⟩ => v ((z,t,k),db)

theorem branch_step (sim : Bool) (pr : Ietf.Primitives) (r : Request p X) (v : Ket X (G2Answer p) Z)
    (t : Option X) (k : Field p) :
    branch (if sim then .sim else .real) pr r v t k = slice (step sim pr (fun _ => r) v) t k := by
  ext ⟨z,db⟩
  cases sim <;> simp [branch,step,slice,appendReply,Sequence.reorder,writeKey,projected,key,
    LinearIsometryEquiv.piLpCongrLeft_apply]

private theorem basis_slice (xs : List X) (v : Amplitudes X Y (Next X Z K)) (t : Option X) (k : K) :
    basisChange xs (fun db z => v db (z,t,k)) = fun db z => basisChange xs v db (z,t,k) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    funext db z
    simp only [basisChange,switch,ih]

theorem compress_slice (v : Ket X Y (Next X Z K)) (t : Option X) (k : K) :
    compress (slice v t k) = fun db z => compress v db (z,t,k) := basis_slice _ (amplitude v) t k

theorem compress_projected (pr : Ietf.Primitives) (r : Request p X) (v : Ket X (G2Answer p) Z)
    (t : Option X) :
    compress (projected pr r v t) = recordBranch (fun _ => targetFiber pr r) (compress v) t :=
  change_twice _ _

theorem branch_projected (mode : Mode) (pr : Ietf.Primitives) (r : Request p X)
    (v : Ket X (G2Answer p) Z) (t : Option X) (k : Field p) :
    branch mode pr r (projected pr r v t) t k = branch mode pr r v t k := by
  have e : recordBranch (fun _ : Z => targetFiber pr r)
      (recordBranch (fun _ => targetFiber pr r) (compress v) t) t =
      recordBranch (fun _ => targetFiber pr r) (compress v) t := by
    funext db z; by_cases h : extraction (targetFiber pr r) db=t <;> simp [recordBranch,h]
  have same : projected pr r (projected pr r v t) t = projected pr r v t := by
    change (WithLp.equiv 2 _).symm _ = (WithLp.equiv 2 _).symm _
    apply congrArg (WithLp.equiv 2 _).symm
    funext ⟨z,db⟩
    change basisChange _ (recordBranch _ (compress (projected pr r v t)) t) db z = _
    rw [compress_projected,e]
    rfl
  unfold branch; rw [same]

private theorem sqcoords (v : Ket X Y Z) : ‖v‖^2 = ∑ z, ∑ h, ‖v (z,h)‖^2 := by
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Z × DB X Y => ℂ),Fintype.sum_prod_type]

theorem branch_sum_key (mode : Mode) (pr : Ietf.Primitives) (r : Request p X)
    (v : Ket X (G2Answer p) Z) (t : Option X) :
    (∑ k, ‖branch mode pr r v t k‖^2) = ‖projected pr r v t‖^2 := by
  simp_rw [sqcoords]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl; intro z _
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl; intro db _
  simp [branch,apply_ite]

theorem branch_total (mode : Mode) (pr : Ietf.Primitives) (r : Request p X) (v : Ket X (G2Answer p) Z) :
    (∑ o : Option X × Field p, ‖branch mode pr r v o.1 o.2‖^2) = ‖v‖^2 := by
  rw [Fintype.sum_prod_type]; simp_rw [branch_sum_key,sqcoords]
  rw [Finset.sum_comm]
  have eq := (spectral_total (fun _ : Z => targetFiber pr r) (compress v)).trans (compress_weight v)
  simpa only [spectralMass,if_true,projected,WithLp.equiv_symm_apply,PiLp.toLp_apply,←sqcoords] using eq

theorem branch_sub (mode : Mode) (pr : Ietf.Primitives) (r : Request p X) (u v : Ket X (G2Answer p) Z)
    (t : Option X) (k : Field p) :
    branch mode pr r (u-v) t k = branch mode pr r u t k - branch mode pr r v t k := by
  ext ⟨z,h⟩
  by_cases hk : k=key mode pr r t h <;>
      simp [branch,projected,hk,decompressed,compress_sub,Sequence.record_sub,change_sub]

theorem same_good (pr : Ietf.Primitives) (r : Request p X) (t : Option X) (ok : ¬bad pr r t)
    (v : Ket X (G2Answer p) Z) (k : Field p) :
    branch .middle pr r v t k = branch .sim pr r v t k := by
  cases t with
  | none => rfl
  | some x =>
    have e : x=secretAddress pr r := by_contra fun ne => ok ⟨x,rfl,ne⟩
    subst x; rfl

private theorem none_agree (pr : Ietf.Primitives) (r : Request p X) (db : DB X (G2Answer p))
    (hn : ¬inFiber (targetFiber pr r (secretAddress pr r)) (db (secretAddress pr r))) :
    realReply pr r db = fallbackKey r := by
  cases e : db (secretAddress pr r) with
  | none => simp [realReply,replyAt,e]
  | some y =>
    have h : y ∉ targetFiber pr r (secretAddress pr r) := by simpa [e,inFiber] using hn
    simp [realReply,replyAt,e,h]

/-- Only the empty-extractor branch can differ between real and middle.
Its disturbance has squared norm at most four times the fiber bound. -/
theorem guess_sq (pr : Ietf.Primitives) (r : Request p X) (ε : ℝ)
    (cap : ∀ x, ((targetFiber pr r x).card:ℝ)/Fintype.card (G2Answer p) ≤ ε) (v : Ket X (G2Answer p) Z) :
    (∑ o : Option X × Field p, ‖branch .real pr r v o.1 o.2-branch .middle pr r v o.1 o.2‖^2) ≤
      4*ε*‖v‖^2 := by
  let w := decompressed (fun _ : Z => targetFiber pr r) (compress v)
  let P := fun t h => key .real pr r t h
  let M := fun t h => key .middle pr r t h
  have expand : (∑ o : Option X × Field p, ‖branch .real pr r v o.1 o.2-branch .middle pr r v o.1 o.2‖^2) =
      ‖writeKey w (fun _ => P)-writeKey w (fun _ => M)‖^2 := by
    simp_rw [sqcoords]
    rw [Finset.sum_comm]
    rw [PiLp.norm_sq_eq_of_L2 (fun _ : Registers X (G2Answer p) Z (Field p) => ℂ)]
    simp only [Registers,Fintype.sum_prod_type]
    apply Finset.sum_congr rfl; intro z _
    apply Finset.sum_congr rfl; intro t _
    rw [Finset.sum_comm]
    apply Finset.sum_congr rfl; intro db _
    apply Finset.sum_congr rfl; intro k _
    by_cases a : k=P t db <;> by_cases b : k=M t db <;>
      simp [branch,projected,writeKey,w,P,M] at a b ⊢
  rw [expand,write_distance]
  have miss := Spectral.full_miss (Finset.univ : Finset X).toList (Finset.nodup_toList _) (by simp)
    (fun _ : Z => targetFiber pr r) (fun _=>secretAddress pr r) ε (fun _ => cap) (compress v)
  rw [compress_weight] at miss
  have upper : spectralMass w (fun _ t db => P t db ≠ M t db) ≤
      ∑ z, ∑ db, if inFiber (targetFiber pr r (secretAddress pr r)) (db (secretAddress pr r)) then
        ‖w none db z‖^2 else 0 := by
    apply Finset.sum_le_sum; intro z _
    rw [Fintype.sum_option]
    simp only [P,M,key,Option.elim_some,ne_eq,not_true_eq_false,if_false,Finset.sum_const_zero,add_zero,Option.elim_none]
    apply Finset.sum_le_sum; intro db _
    by_cases h : inFiber (targetFiber pr r (secretAddress pr r)) (db (secretAddress pr r))
    · rw [if_pos h]
      by_cases e : realReply pr r db = fallbackKey r <;> simp [e, sq_nonneg]
    · simp [h,none_agree pr r db h]
  exact (mul_le_mul_of_nonneg_left (upper.trans miss) (by norm_num : (0:ℝ) ≤ 2)).trans_eq (by ring)

end
end Frodo.Security.QuantumDecapInstrument.Measured
