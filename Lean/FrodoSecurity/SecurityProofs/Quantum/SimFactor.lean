import SecurityProofs.Quantum.MultiFrameTransport

/-! # All-state factorization of the measured Frodo simulator

Extraction happens once, as a common private projection. The final function
only changes the post-projection reply instrument. All equalities below are
on arbitrary (possibly entangled and unnormalised) incoming kets. -/
namespace Frodo.Security.QuantumDecapInstrument.SimFactor
open Frodo Figure5Profile QuantumPuncture QuantumExtract Sequence
open Figure5MeasuredCompiler (changeDB change_twice_ket change_sub_ket)
open QuantumDecapInstrument.Measured (projected simInput setFinal)
open MultiFrame (frames frames_nil frames_cons)
open CrossUserFrame (compressedBranch away retain transposed)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 230000

-- `Sequence.Ket` and `QuantumChallengeCell.frame` both use this enumeration.
-- Specify it locally so the order on addresses is used by extraction, not by
-- re-synthesising a different finite database instance for a linear map.
local instance (priority := 2000) databaseFinite (D A : Type) [Fintype D] [Fintype A] :
    Fintype (D → Option A) :=
  @Pi.instFintype D (fun _ => Option A) (Classical.typeDecidableEq D) inferInstance (fun _ => inferInstance)

open private CrossUserFrame.restricted_transposed CrossUserFrame.record_transposed
  from SecurityProofs.Quantum.CrossUserFrame
open private Sequence.record_sub from SecurityProofs.Quantum.DecapSequence

-- Database norm formulas can arrive with two extensionally equal finite
-- enumeration dictionaries. Transport these explicitly without reducing
-- the enumeration of the profile's function space.
private theorem normInst {I : Type} (f g : Fintype I) (v : EuclideanSpace ℂ I) :
    (@PiLp.instNorm 2 I (fun _ => ℂ) f (fun _ => inferInstance)).norm v =
      (@PiLp.instNorm 2 I (fun _ => ℂ) g (fun _ => inferInstance)).norm v :=
  congrArg (fun h : Fintype I => (@PiLp.instNorm 2 I (fun _ => ℂ) h (fun _ => inferInstance)).norm v)
    (Subsingleton.elim f g)

private theorem sqNormInst {I : Type} (f g : Fintype I) (v : EuclideanSpace ℂ I) :
    ((@PiLp.instNorm 2 I (fun _ => ℂ) f (fun _ => inferInstance)).norm v)^2 =
      ((@PiLp.instNorm 2 I (fun _ => ℂ) g (fun _ => inferInstance)).norm v)^2 :=
  congrArg (fun x : ℝ => x^2) (normInst f g v)

section Masks
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]
local notation "V" => Ket X Y Z

/-- Coordinate restriction in the basis of the supplied state. -/
def maskDB (P : DB X Y → Prop) (v : V) : V :=
  (WithLp.equiv 2 _).symm fun ⟨z,d⟩ => if P d then v (z,d) else 0

@[simp] theorem maskDB_at (P : DB X Y → Prop) (v : V) (z : Z) (d : DB X Y) :
    maskDB P v (z,d) = if P d then v (z,d) else 0 := rfl

theorem maskDB_sub (P : DB X Y → Prop) (u v : V) :
    maskDB P (u-v) = maskDB P u - maskDB P v := by
  ext ⟨z,d⟩
  by_cases h : P d <;> simp [maskDB_at,h]

private theorem change_zero : changeDB (0 : V) = 0 := by
  simpa only [sub_self] using (change_sub_ket (0 : V) 0)

private theorem amp_change (v : V) : amplitude (changeDB v) = compress v := rfl

private theorem amp_twice (v : V) : compress (changeDB v) = amplitude v := by
  rw [←amp_change,change_twice_ket]

/-- On the compressed side a conjugated ordinary mask commutes with each
transposition at an address the mask does not inspect. -/
theorem mask_change_frame (a : X) (y : Y) (P : DB X Y → Prop) (off : away a P) (v : V) :
    changeDB (maskDB P (changeDB (QuantumChallengeCell.frame a y v))) =
      QuantumChallengeCell.frame a y (changeDB (maskDB P (changeDB v))) := by
  ext ⟨z,d⟩
  have eq := CrossUserFrame.restricted_transposed a y P off (amplitude v)
  exact congrFun (congrFun eq d) z

theorem mask_change_frames (xs : List (X × Y)) (P : DB X Y → Prop)
    (off : ∀ e ∈ xs, away e.1 P) (v : V) :
    changeDB (maskDB P (changeDB (frames xs v))) = frames xs (changeDB (maskDB P (changeDB v))) := by
  induction xs with
  | nil => rfl
  | cons e es ih =>
    rw [frames_cons,frames_cons,mask_change_frame e.1 e.2 P (off e (by simp)),
      ih (fun j hj => off j (List.mem_cons_of_mem _ hj))]

/-- The conjugated ordinary-basis frame action preserves every ordinary
coordinate mask independent of the installed cells. -/
theorem ordinary_frames_mask (xs : List (X × Y)) (P : DB X Y → Prop)
    (off : ∀ e ∈ xs, away e.1 P) (o : V) :
    changeDB (frames xs (changeDB (maskDB P o))) =
      maskDB P (changeDB (frames xs (changeDB o))) := by
  have eq := mask_change_frames xs P off (changeDB o)
  have z := congrArg (fun v : V => changeDB v) eq
  simpa only [change_twice_ket] using z.symm

private theorem frames_zero (xs : List (X × Y)) : frames xs (0 : V) = 0 := by
  induction xs with
  | nil => rfl
  | cons e es ih =>
    rw [frames_cons,ih]
    ext ⟨z,db⟩
    rw [QuantumChallengeCell.frame_at]
    rfl

private theorem mask_zero (P : DB X Y → Prop) : maskDB P (0 : V) = 0 := by
  simpa only [sub_self] using (maskDB_sub P (0 : V) 0)

private theorem frames_symm_zero (xs : List (X × Y)) : (frames xs).symm (0 : V) = 0 := by
  have eq := congrArg (fun w : V => (frames xs).symm w) (frames_zero (Z:=Z) xs)
  rw [LinearIsometryEquiv.symm_apply_apply] at eq
  exact eq.symm

end Masks

section Simulator
variable {X Z : Type} [LinearOrder X] [Fintype X] [Fintype Z] {p : Profile}
local notation "Y" => G2Answer p
local notation "V" => Ket X Y Z
local notation "B" => Z × DB X Y

/-- The ordinary-basis output of the actual private extractor. -/
def privateProjection (pr : Ietf.Primitives) (r : Request p X) (v : V) (t : Option X) : V :=
  projected (Z:=Z) pr r (changeDB v) t

private theorem project_frame (pr : Ietf.Primitives) (r : Request p X)
    (a : X) (y : Y) (safe : y ∉ targetFiber pr r a) (v : V) (t : Option X) :
    changeDB (privateProjection pr r (QuantumChallengeCell.frame a y v) t) =
      QuantumChallengeCell.frame a y (changeDB (privateProjection pr r v t)) := by
  have recorded : compress (privateProjection pr r (QuantumChallengeCell.frame a y v) t) =
      recordBranch (fun _ : Z => targetFiber pr r) (amplitude (QuantumChallengeCell.frame a y v)) t := by
    rw [privateProjection,Measured.compress_projected,amp_twice]
  have plain : compress (privateProjection pr r v t) =
      recordBranch (fun _ : Z => targetFiber pr r) (amplitude v) t := by
    rw [privateProjection,Measured.compress_projected,amp_twice]
  ext ⟨z,d⟩
  rw [QuantumChallengeCell.frame_at]
  change compress (privateProjection pr r (QuantumChallengeCell.frame a y v) t) d z =
    compress (privateProjection pr r v t) (QuantumChallengeCell.swapDB a y d) z
  rw [recorded,plain,CrossUserFrame.record_transposed a y (targetFiber pr r) safe v t]
  rfl

/-- Compressed private extraction intertwines all safe frames on *all*
incoming states. No address is required to be vacant. -/
theorem projection_frames (pr : Ietf.Primitives) (r : Request p X) (xs : List (X × Y))
    (safe : ∀ e ∈ xs, e.2 ∉ targetFiber pr r e.1) (v : V) (t : Option X) :
    changeDB (privateProjection pr r (frames xs v) t) = frames xs (changeDB (privateProjection pr r v t)) := by
  induction xs with
  | nil => rfl
  | cons e es ih =>
    rw [frames_cons,frames_cons,project_frame pr r e.1 e.2 (safe e (by simp)),
      ih (fun j hj => safe j (List.mem_cons_of_mem _ hj))]

theorem ordinary_projection_frames (pr : Ietf.Primitives) (r : Request p X) (xs : List (X × Y))
    (safe : ∀ e ∈ xs, e.2 ∉ targetFiber pr r e.1) (v : V) (t : Option X) :
    privateProjection pr r (frames xs v) t = changeDB (frames xs (changeDB (privateProjection pr r v t))) := by
  have h := congrArg (fun u : V => changeDB u) (projection_frames pr r xs safe v t)
  simpa only [change_twice_ket] using h

/-- One aligned post-hash branch: Γ⁻¹ ∘ C ∘ key-mask ∘ C ∘ Γ ∘ C.
The private outcome `t` is fixed, not given to the public continuation. -/
def postHash (xs : List (X × Y)) (pr : Ietf.Primitives) (r : Request p X)
    (F : List Bool → Field p) (t : Option X) (k : Field p) (o : V) : V :=
  (frames xs).symm (changeDB (maskDB (fun d => k = F (simInput pr r t d))
    (changeDB (frames xs (changeDB o)))))

/-- Exact branch equality for the archive's real `.sim` evaluator at the
framed input, with its output expressed in aligned compressed coordinates. -/
theorem postHash_factor (xs : List (X × Y)) (pr : Ietf.Primitives) (r : Request p X)
    (F : List Bool → Field p) (safe : ∀ e ∈ xs, e.2 ∉ targetFiber pr r e.1)
    (v : V) (t : Option X) (k : Field p) :
    postHash xs pr r F t k (privateProjection pr r v t) =
      (frames xs).symm (compressedBranch pr r F (frames xs v) t k) := by
  have branchEq : maskDB (fun d => k = F (simInput pr r t d))
      (privateProjection pr r (frames xs v) t) =
    Measured.branch .sim pr (setFinal r F) (changeDB (frames xs v)) t k := by
    ext ⟨z,d⟩
    rw [maskDB_at,Measured.branch_sim_final]
    by_cases h : k = F (simInput pr r t d) <;> simp [h,privateProjection]
  unfold postHash compressedBranch
  rw [←ordinary_projection_frames pr r xs safe v t,branchEq]

/-- Did private extraction select any installed address? The test ignores
its answer. It is a condition of the monitor, not a public rejection rule. -/
def installedHit (xs : List (X × Y)) (t : Option X) : Prop := ∃ e ∈ xs, t = some e.1

private theorem away_of_input (pr : Ietf.Primitives) (r : Request p X) (a : X)
    (t : Option X) (off : t ≠ some a) (P : List Bool → Prop) :
    away a (fun d => P (simInput pr r t d)) := by
  intro d e same
  cases t with
  | none => rfl
  | some j =>
    have ne : j ≠ a := fun h => off (congrArg some h)
    simp only [simInput,same j ne]

/-- If `t` names no installed cell, the aligned post-hash branch equals the
unframed one on every ordinary post-extraction state, for any final table. -/
theorem postHash_off_installed (xs : List (X × Y)) (pr : Ietf.Primitives) (r : Request p X)
    (F : List Bool → Field p) (t : Option X) (k : Field p) (no : ¬installedHit xs t) (o : V) :
    postHash xs pr r F t k o = changeDB (maskDB (fun d => k = F (simInput pr r t d)) o) := by
  let P := fun d => k = F (simInput pr r t d)
  have near (e : X × Y) (he : e ∈ xs) : away e.1 P :=
    away_of_input pr r e.1 t (fun h => no ⟨e,he,h⟩) (fun q => k = F q)
  change (frames xs).symm (changeDB (maskDB P (changeDB (frames xs (changeDB o))))) = _
  rw [←ordinary_frames_mask xs P near o,change_twice_ket,LinearIsometryEquiv.symm_apply_apply]

/-- Coordinates removed before a post-hash operation. When the private index
names a framed cell, the whole branch is marked. Otherwise only actual raw
final-input addresses in `programmed` are marked. -/
def postMark (xs : List (X × Y)) (pr : Ietf.Primitives) (r : Request p X)
    (programmed : Finset (List Bool)) (t : Option X) : Finset B :=
  if installedHit xs t then Finset.univ
  else Finset.univ.filter fun u : B => simInput pr r t u.2 ∈ programmed

@[simp] theorem keep_postMark_hit (xs : List (X × Y)) (pr : Ietf.Primitives) (r : Request p X)
    (programmed : Finset (List Bool)) (t : Option X) (hit : installedHit xs t) (o : V) :
    keep (postMark (Z:=Z) xs pr r programmed t) o = 0 := by
  ext ⟨z,d⟩
  simp [keep,postMark,hit]

theorem keep_postMark_miss (xs : List (X × Y)) (pr : Ietf.Primitives) (r : Request p X)
    (programmed : Finset (List Bool)) (t : Option X) (no : ¬installedHit xs t) (o : V) :
    keep (postMark (Z:=Z) xs pr r programmed t) o = maskDB (fun d => simInput pr r t d ∉ programmed) o := by
  ext ⟨z,d⟩
  by_cases h : simInput pr r t d ∈ programmed <;> simp [keep,postMark,no,maskDB_at,h]

@[simp] theorem postHash_zero (xs : List (X × Y)) (pr : Ietf.Primitives) (r : Request p X)
    (F : List Bool → Field p) (t : Option X) (k : Field p) : postHash (Z:=Z) xs pr r F t k 0 = 0 := by
  simp only [postHash,change_zero,frames_zero,mask_zero,frames_symm_zero]

/-- Two aligned worlds, possibly with different installed frames, agree on
***every*** kept state. The common mark covers the union of installed
addresses and all programmed raw final addresses. -/
theorem postHash_agree_keep_cover (xs ys cover : List (X × Y))
    (covered : ∀ e ∈ xs ++ ys, e ∈ cover) (pr : Ietf.Primitives) (r : Request p X)
    (F H : List Bool → Field p) (programmed : Finset (List Bool))
    (agree : ∀ addr ∉ programmed, F addr = H addr) (t : Option X) (k : Field p) (o : V) :
    postHash xs pr r F t k (keep (postMark (Z:=Z) cover pr r programmed t) o) =
      postHash ys pr r H t k (keep (postMark (Z:=Z) cover pr r programmed t) o) := by
  by_cases hit : installedHit cover t
  · rw [keep_postMark_hit _ pr r programmed t hit]
    simp only [postHash_zero]
  · have hx : ¬installedHit xs t := by
      intro h; obtain ⟨e,he,q⟩ := h
      exact hit ⟨e,covered e (List.mem_append_left _ he),q⟩
    have hy : ¬installedHit ys t := by
      intro h; obtain ⟨e,he,q⟩ := h
      exact hit ⟨e,covered e (List.mem_append_right _ he),q⟩
    rw [keep_postMark_miss _ pr r programmed t hit,postHash_off_installed _ pr r F t k hx,
      postHash_off_installed _ pr r H t k hy]
    apply congrArg (fun u : V => changeDB u)
    ext ⟨z,d⟩
    by_cases atPatch : simInput pr r t d ∈ programmed
    · simp [maskDB_at,atPatch]
    · simp [maskDB_at,atPatch,agree _ atPatch]

theorem postHash_agree_keep (xs ys : List (X × Y)) (pr : Ietf.Primitives) (r : Request p X)
    (F H : List Bool → Field p) (programmed : Finset (List Bool))
    (agree : ∀ addr ∉ programmed, F addr = H addr) (t : Option X) (k : Field p) (o : V) :
    postHash xs pr r F t k (keep (postMark (Z:=Z) (xs ++ ys) pr r programmed t) o) =
      postHash ys pr r H t k (keep (postMark (Z:=Z) (xs ++ ys) pr r programmed t) o) :=
  postHash_agree_keep_cover xs ys (xs ++ ys) (fun _ h => h) pr r F H programmed agree t k o

/-- The ordinary action also preserves the kept-coordinate projector itself
when the private outcome is not one of the installed addresses. -/
theorem ordinary_frames_keep (xs : List (X × Y)) (pr : Ietf.Primitives) (r : Request p X)
    (programmed : Finset (List Bool)) (t : Option X) (no : ¬installedHit xs t) (o : V) :
    changeDB (frames xs (changeDB (keep (postMark (Z:=Z) xs pr r programmed t) o))) =
      keep (postMark (Z:=Z) xs pr r programmed t) (changeDB (frames xs (changeDB o))) := by
  rw [keep_postMark_miss _ pr r programmed t no,keep_postMark_miss _ pr r programmed t no]
  exact ordinary_frames_mask xs _ (fun e h => away_of_input pr r e.1 t
    (fun q => no ⟨e,h,q⟩) (fun addr => addr ∉ programmed)) o

/-- The private extraction does not need a final function, and preserves
subtraction before it hands its (unnormalised) outcome to the post step. -/
theorem privateProjection_sub (pr : Ietf.Primitives) (r : Request p X) (t : Option X) (u v : V) :
    privateProjection pr r (u-v) t = privateProjection pr r u t - privateProjection pr r v t := by
  unfold privateProjection
  rw [change_sub_ket]
  ext ⟨z,d⟩
  change decompressed (fun _ : Z => targetFiber pr r) (compress (changeDB u-changeDB v)) t d z =
    decompressed (fun _ : Z => targetFiber pr r) (compress (changeDB u)) t d z -
      decompressed (fun _ : Z => targetFiber pr r) (compress (changeDB v)) t d z
  rw [compress_sub]
  unfold decompressed
  rw [Sequence.record_sub,Sequence.change_sub]
  rfl

/-- The complete private instrument preserves mass, including `none`. -/
theorem privateProjection_total (pr : Ietf.Primitives) (r : Request p X) (v : V) :
    (∑ t : Option X, ‖privateProjection pr r v t‖^2) = ‖v‖^2 := by
  have h := Measured.branch_total (Z:=Z) .sim pr r (changeDB v)
  rw [Fintype.sum_prod_type] at h
  simp_rw [Measured.branch_sum_key] at h
  rw [Sparse.compressed_norm] at h
  unfold privateProjection
  refine Eq.trans ?_ (Eq.trans h ?_)
  · apply Finset.sum_congr rfl
    intro t _
    exact sqNormInst _ _ _
  · exact sqNormInst _ _ _

/-- Every aligned post branch is subtractive, on the whole state space. -/
theorem postHash_sub (xs : List (X × Y)) (pr : Ietf.Primitives) (r : Request p X)
    (F : List Bool → Field p) (t : Option X) (k : Field p) (u v : V) :
    postHash xs pr r F t k (u-v) = postHash xs pr r F t k u-postHash xs pr r F t k v := by
  simp only [postHash,change_sub_ket,maskDB_sub,LinearIsometryEquiv.map_sub]

open private MultiFrame.frames_norm_sub_instances from SecurityProofs.Quantum.MultiFrameTransport

private theorem frames_norm (xs : List (X × Y)) (v : V) : ‖frames xs v‖ = ‖v‖ := by
  have eq : ‖frames xs v - frames xs (0:V)‖ = ‖v-(0:V)‖ :=
    MultiFrame.frames_norm_sub_instances (Z:=Z) xs v 0 _ _
  simpa only [frames_zero,sub_zero] using eq

private theorem frames_symm_norm (xs : List (X × Y)) (v : V) : ‖(frames xs).symm v‖ = ‖v‖ := by
  have norm := frames_norm xs ((frames xs).symm v)
  rw [LinearIsometryEquiv.apply_symm_apply] at norm
  exact norm.symm

private theorem change_norm (v : V) : ‖changeDB v‖ = ‖v‖ := by
  have eq := Sparse.compressed_norm v
  refine Eq.trans ?_ (Eq.trans eq ?_) <;> exact normInst _ _ _

private theorem mask_total (T : DB X Y → Field p) (v : V) :
    (∑ k : Field p, ‖maskDB (fun d => k = T d) v‖^2) = ‖v‖^2 := by
  simp only [PiLp.norm_sq_eq_of_L2 (fun _ : B => ℂ)]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl
  rintro ⟨z,d⟩ _
  simp [maskDB_at,apply_ite]

/-- The visible reply partition is norm-preserving when all keys are
summed. This is independent of both the frame safety and the mark. -/
theorem postHash_total (xs : List (X × Y)) (pr : Ietf.Primitives) (r : Request p X)
    (F : List Bool → Field p) (t : Option X) (o : V) :
    (∑ k : Field p, ‖postHash xs pr r F t k o‖^2) = ‖o‖^2 := by
  let w : V := changeDB (frames xs (changeDB o))
  have each (k : Field p) : ‖postHash xs pr r F t k o‖ = ‖maskDB (fun d => k = F (simInput pr r t d)) w‖ := by
    unfold postHash
    let x : V := maskDB (fun d => k = F (simInput pr r t d)) w
    have a := frames_symm_norm xs (changeDB x)
    have b := change_norm x
    refine Eq.trans ?_ (Eq.trans a (Eq.trans ?_ (Eq.trans b ?_))) <;> exact normInst _ _ _
  have eq₁ : ‖w‖ = ‖frames xs (changeDB o)‖ := by
    have e := change_norm (frames xs (changeDB o))
    refine Eq.trans ?_ (Eq.trans e ?_) <;> exact normInst _ _ _
  have eq₂ : ‖frames xs (changeDB o)‖ = ‖changeDB o‖ := frames_norm xs (changeDB o)
  have eq₃ : ‖changeDB o‖ = ‖o‖ := change_norm o
  calc
    _ = ∑ k : Field p, ‖maskDB (fun d => k = F (simInput pr r t d)) w‖^2 :=
      Finset.sum_congr rfl fun k _ => congrArg (fun q : ℝ => q^2) (each k)
    _ = ‖w‖^2 := mask_total _ w
    _ = ‖o‖^2 := congrArg (fun q : ℝ => q^2) (eq₁.trans (eq₂.trans eq₃))

/-- The two-stage factorization has the Born weights of the original
instrument, including private outcomes that the monitor later marks. -/
theorem factor_total (xs : List (X × Y)) (pr : Ietf.Primitives) (r : Request p X)
    (F : List Bool → Field p) (v : V) :
    (∑ t : Option X, ∑ k : Field p, ‖postHash xs pr r F t k (privateProjection pr r v t)‖^2) = ‖v‖^2 := by
  simp_rw [postHash_total]
  exact privateProjection_total pr r v

end Simulator
end
end Frodo.Security.QuantumDecapInstrument.SimFactor
