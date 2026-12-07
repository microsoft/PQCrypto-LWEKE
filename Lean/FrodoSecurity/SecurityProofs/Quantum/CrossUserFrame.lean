import SecurityProofs.Quantum.Figure5.MeasuredCompileQuery
import SecurityProofs.Quantum.MeasuredSimReply

/-! A controlled local compatibility lemma for the actual simulated
Frodo decapsulation. No relation between the user at the planted address
and the receiver of the simulated request is assumed. -/
namespace Frodo.Security.QuantumDecapInstrument.CrossUserFrame
open Frodo Figure5Profile QuantumPuncture QuantumExtract Sequence
open QuantumChallengeCell (frame frame_at swapDB swap_update extraction_swap)
open Figure5MeasuredCompiler (Vac changeDB change_twice_ket change_sub_ket)
open QuantumDecapInstrument.Measured (setFinal simInput projected branch_sim_final simDisagreement)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 180000
open private QuantumExtract.first_mem from SecurityProofs.Quantum.ExtractSelected

variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

abbrev Mask (X Y : Type) := DB X Y → Prop

def away (a : X) (P : Mask X Y) : Prop := ∀ d e, (∀ j ≠ a, d j = e j) → (P d ↔ P e)

def retain (P : Mask X Y) (v : Amplitudes X Y Z) : Amplitudes X Y Z :=
  fun d z => if P d then v d z else 0

def transposed (a : X) (y : Y) (v : Amplitudes X Y Z) : Amplitudes X Y Z :=
  fun d z => v (swapDB a y d) z

def EmptyAt (a : X) (v : Amplitudes X Y Z) : Prop := ∀ d z, d a ≠ none → v d z = 0

private theorem swap_other (a : X) (y : Y) (d : DB X Y) (j : X) (h : j ≠ a) :
    swapDB a y d j = d j :=
  @Function.update_of_ne _ _ (Classical.typeDecidableEq X) _ _ h _ _

private theorem swap_update' (a j : X) (y : Y) (h : j ≠ a) (d : DB X Y) (o : Option Y) :
    swapDB a y (Function.update d j o) = Function.update (swapDB a y d) j o := by
  funext i
  by_cases hi : i = a
  · subst i; simp [swapDB,Ne.symm h]
  · by_cases he : i = j
    · subst i; simp [swapDB,Function.update_apply,h]
    · simp [swapDB,Function.update_apply,hi,he]

private theorem switch_retain (a : X) (P : Mask X Y) (h : away a P) (v : Amplitudes X Y Z) :
    switch a (retain P v) = retain P (switch a v) := by
  funext d z
  have eq (o : Option Y) : P (Function.update d a o) ↔ P d :=
    h _ _ fun j hj => Function.update_of_ne hj o d
  by_cases hd : P d
  · have hu (o : Option Y) : P (Function.update d a o) := (eq o).mpr hd
    simp only [switch,retain,hd,hu,ite_true]
  · have hu (o : Option Y) : ¬ P (Function.update d a o) := fun hp => hd ((eq o).mp hp)
    simp only [switch,retain,hd,hu,ite_false,mul_zero,Finset.sum_const_zero]

private theorem switch_transposed (a j : X) (y : Y) (h : j ≠ a) (v : Amplitudes X Y Z) :
    switch j (transposed a y v) = transposed a y (switch j v) := by
  funext d z
  simp only [switch,transposed,swap_other a y d j h,swap_update' a j y h]

private theorem outside_transposed (xs : List X) (a : X) (y : Y) (h : a ∉ xs) (v : Amplitudes X Y Z) :
    basisChange xs (transposed a y v) = transposed a y (basisChange xs v) := by
  induction xs with
  | nil => rfl
  | cons j js ih =>
    rw [basisChange,basisChange,ih (fun ha => h (List.mem_cons_of_mem _ ha)),switch_transposed]
    exact fun e => h (List.mem_cons.mpr (Or.inl e.symm))

private theorem outside_vac (xs : List X) (a : X) (h : a ∉ xs) (v : Amplitudes X Y Z)
    (vac : EmptyAt a v) : EmptyAt a (basisChange xs v) := by
  induction xs with
  | nil => exact vac
  | cons j js ih =>
    intro d z occ
    have hj : a ≠ j := fun e => h (List.mem_cons.mpr (Or.inl e))
    have tail := ih (fun ha => h (List.mem_cons_of_mem _ ha))
    simp only [basisChange,switch]
    apply Finset.sum_eq_zero; intro o _
    erw [tail (Function.update d j o) z (by rwa [Function.update_of_ne hj]),mul_zero]

private theorem pull_switch (xs : List X) (a : X) (h : a ∈ xs) (v : Amplitudes X Y Z) :
    basisChange xs v = switch a (basisChange (xs.erase a) v) := by
  induction xs with
  | nil => cases h
  | cons j js ih =>
    by_cases eq : j=a
    · subst j; simp [basisChange]
    · have ht : a ∈ js := (List.mem_cons.mp h).resolve_left (Ne.symm eq)
      rw [List.erase_cons_tail (by simpa using eq),basisChange,basisChange,ih ht,switch_comm]

private theorem no_cell (a : X) (P : Mask X Y) (off : away a P) (v : Amplitudes X Y Z) :
    let xs := (Finset.univ : Finset X).toList
    basisChange xs (retain P (basisChange xs v)) =
      basisChange (xs.erase a) (retain P (basisChange (xs.erase a) v)) := by
  intro xs
  have mem : a ∈ xs := by simp [xs]
  rw [pull_switch xs a mem (retain P (basisChange xs v)),pull_switch xs a mem v,
    ←switch_retain a P off,basisChange_switch,switch_twice]

private theorem retain_transposed (a : X) (y : Y) (P : Mask X Y) (off : away a P) (v : Amplitudes X Y Z) :
    retain P (transposed a y v) = transposed a y (retain P v) := by
  funext d z
  have eq : P (swapDB a y d) ↔ P d := off _ _ (fun j hj => swap_other a y d j hj)
  simp only [retain,transposed,eq]

private theorem retain_vac (a : X) (P : Mask X Y) (v : Amplitudes X Y Z) (vac : EmptyAt a v) :
    EmptyAt a (retain P v) := by
  intro d z occ; simp [retain,vac d z occ]

private theorem restricted_transposed (a : X) (y : Y) (P : Mask X Y) (off : away a P) (v : Amplitudes X Y Z) :
    let xs := (Finset.univ : Finset X).toList
    basisChange xs (retain P (basisChange xs (transposed a y v))) =
      transposed a y (basisChange xs (retain P (basisChange xs v))) := by
  intro xs
  have nf : a ∉ xs.erase a := List.Nodup.not_mem_erase (Finset.nodup_toList _)
  rw [no_cell a P off,no_cell a P off,outside_transposed _ a y nf,retain_transposed a y P off,
    outside_transposed _ a y nf]

private theorem restricted_vac (a : X) (P : Mask X Y) (off : away a P) (v : Amplitudes X Y Z)
    (vac : EmptyAt a v) :
    let xs := (Finset.univ : Finset X).toList
    EmptyAt a (basisChange xs (retain P (basisChange xs v))) := by
  intro xs
  rw [no_cell a P off]
  have nf : a ∉ xs.erase a := List.Nodup.not_mem_erase (Finset.nodup_toList _)
  exact outside_vac _ _ nf _ (retain_vac _ _ _ (outside_vac _ _ nf _ vac))

variable {p : Profile}

/-- The actual measured simulator, conjugated to the compressed database basis. -/
def compressedBranch (pr : Ietf.Primitives) (r : Request p X) (F : List Bool → Field p)
    (v : Ket X (G2Answer p) Z) (t : Option X) (k : Field p) : Ket X (G2Answer p) Z :=
  changeDB (Measured.branch (Z:=Z) .sim pr (setFinal r F) (changeDB v) t k)

private def gate (pr : Ietf.Primitives) (r : Request p X) (F : List Bool → Field p) (t : Option X)
    (k : Field p) : Mask X (G2Answer p) := fun d => k = F (simInput pr r t d)

private theorem gate_away (pr : Ietf.Primitives) (r : Request p X) (F : List Bool → Field p)
    (a : X) (t : Option X) (k : Field p) (off : t ≠ some a) : away a (gate pr r F t k) := by
  intro d e eq
  cases t with
  | none => rfl
  | some j =>
    have hj : j ≠ a := fun h => off (congrArg some h)
    simp only [gate,simInput,eq j hj]

private theorem compressed_amplitude (pr : Ietf.Primitives) (r : Request p X)
    (F : List Bool → Field p) (v : Ket X (G2Answer p) Z) (t : Option X) (k : Field p) :
    amplitude (compressedBranch pr r F v t k) =
      basisChange Finset.univ.toList (retain (gate pr r F t k) (basisChange Finset.univ.toList
        (recordBranch (fun _ : Z => targetFiber pr r) (amplitude v) t))) := by
  unfold compressedBranch
  change basisChange Finset.univ.toList (amplitude (Measured.branch .sim pr (setFinal r F) (changeDB v) t k)) = _
  apply congrArg (basisChange Finset.univ.toList)
  funext db z
  rw [show amplitude (Measured.branch .sim pr (setFinal r F) (changeDB v) t k) db z =
    Measured.branch .sim pr (setFinal r F) (changeDB v) t k (z,db) from rfl,branch_sim_final]
  have twice : compress (changeDB v) = amplitude v := by
    funext d j
    exact congrArg (fun x : Ket X (G2Answer p) Z => x (j,d)) (change_twice_ket v)
  change (if k = F (simInput pr r t db) then
      decompressed (fun _ : Z => targetFiber pr r) (compress (changeDB v)) t db z else 0) = _
  rw [twice]
  by_cases hk : k = F (simInput pr r t db) <;> simp [retain,gate,hk,decompressed]

private theorem record_transposed (a : X) (y : G2Answer p) (S : X → Finset (G2Answer p))
    (safe : y ∉ S a) (v : Ket X (G2Answer p) Z) (t : Option X) :
    recordBranch (fun _ : Z => S) (amplitude (frame a y v)) t =
      transposed a y (recordBranch (fun _ : Z => S) (amplitude v) t) := by
  funext d z
  simp only [recordBranch,transposed,amplitude,frame_at,extraction_swap S a y safe]

private theorem record_vac (a : X) (S : X → Finset (G2Answer p))
    (v : Ket X (G2Answer p) Z) (vac : Vac a v) (t : Option X) :
    EmptyAt a (recordBranch (fun _ : Z => S) (amplitude v) t) := by
  intro d z occ; simp [recordBranch,amplitude,vac z d occ]

private theorem record_empty_branch (a : X) (S : X → Finset (G2Answer p))
    (v : Ket X (G2Answer p) Z) (vac : Vac a v) :
    recordBranch (fun _ : Z => S) (amplitude v) (some a) = 0 := by
  funext d z
  by_cases hit : extraction S d = some a
  · have mem := QuantumExtract.first_mem _ _ hit
    have val := (Finset.mem_filter.mp mem).2
    have occ : d a ≠ none := by intro h; simp [h,inFiber] at val
    simp [recordBranch,amplitude,hit,vac z d occ]
  · simp [recordBranch,hit]

private theorem switch_zero (xs : List X) : basisChange xs (0 : Amplitudes X (G2Answer p) Z) = 0 := by
  induction xs with
  | nil => rfl
  | cons j js ih =>
    rw [basisChange,ih]
    funext d z; simp [switch]

/-- Local planted-frame transparency for one actual `.sim` request with a
common final function. This holds separately for every private extraction
index and visible key; it does not renormalize the vacant input. -/
theorem compressed_frame (pr : Ietf.Primitives) (r : Request p X) (F : List Bool → Field p)
    (a : X) (y : G2Answer p) (safe : y ∉ targetFiber pr r a)
    (v : Ket X (G2Answer p) Z) (vac : Vac a v) (t : Option X) (k : Field p) :
    Vac a (compressedBranch pr r F v t k) ∧
      compressedBranch pr r F (frame a y v) t k = frame a y (compressedBranch pr r F v t k) := by
  have base := compressed_amplitude pr r F v t k
  have plant := compressed_amplitude pr r F (frame a y v) t k
  rw [record_transposed a y (targetFiber pr r) safe v t] at plant
  by_cases h : t = some a
  · subst t
    rw [record_empty_branch a _ v vac,switch_zero] at base
    have zero : retain (gate pr r F (some a) k) (0 : Amplitudes X (G2Answer p) Z) = 0 := by
      funext d z; simp [retain]
    rw [zero,switch_zero] at base
    have tr : transposed a y (0 : Amplitudes X (G2Answer p) Z) = 0 := rfl
    rw [record_empty_branch a _ v vac,tr,switch_zero,zero,switch_zero] at plant
    constructor
    · intro z d _; exact congrFun (congrFun base d) z
    · ext ⟨z,d⟩; rw [frame_at]; exact (congrFun (congrFun plant d) z).trans (congrFun (congrFun base (swapDB a y d)) z).symm
  · have off := gate_away pr r F a t k h
    let w := recordBranch (fun _ : Z => targetFiber pr r) (amplitude v) t
    have hv : EmptyAt a w := record_vac a (targetFiber pr r) v vac t
    have vp := restricted_vac a _ off w hv
    constructor
    · intro z d occ; exact (congrFun (congrFun base d) z).trans (vp d z occ)
    · have eq := plant.trans (restricted_transposed a y _ off w)
      change amplitude (compressedBranch pr r F v t k) =
        basisChange Finset.univ.toList (retain (gate pr r F t k) (basisChange Finset.univ.toList w)) at base
      rw [←base] at eq
      ext ⟨z,d⟩; exact congrFun (congrFun eq d) z

/-- On the framed side it suffices to agree on the selected final addresses
on the actual post-extraction ordinary support. Agreement on all the
request's possible final addresses implies this condition. -/
theorem compressed_frame_agree (pr : Ietf.Primitives) (r : Request p X) (F H : List Bool → Field p)
    (a : X) (y : G2Answer p) (safe : y ∉ targetFiber pr r a)
    (v : Ket X (G2Answer p) Z) (vac : Vac a v) (t : Option X) (k : Field p)
    (agree : ∀ z db, projected pr r (changeDB (frame a y v)) t (z,db) ≠ 0 →
      H (simInput pr r t db) = F (simInput pr r t db)) :
    Vac a (compressedBranch pr r F v t k) ∧
      compressedBranch pr r H (frame a y v) t k = frame a y (compressedBranch pr r F v t k) := by
  have base := compressed_frame pr r F a y safe v vac t k
  refine ⟨base.1,?_⟩
  have point := Measured.branch_sim_agree pr r H F (changeDB (frame a y v)) t k agree
  exact (congrArg (fun w : Ket X (G2Answer p) Z => changeDB w) point).trans base.2

/-- The same identity in the ordinary table basis, using the conjugate of
`frame`. Ordinary-basis `frame` alone is not the planted-cell operator. -/
theorem ordinary_frame_agree (pr : Ietf.Primitives) (r : Request p X) (F H : List Bool → Field p)
    (a : X) (y : G2Answer p) (safe : y ∉ targetFiber pr r a)
    (v : Ket X (G2Answer p) Z) (vac : Vac a v) (t : Option X) (k : Field p)
    (agree : ∀ z db, projected pr r (changeDB (frame a y v)) t (z,db) ≠ 0 →
      H (simInput pr r t db) = F (simInput pr r t db)) :
    Measured.branch .sim pr (setFinal r H) (changeDB (frame a y v)) t k =
      changeDB (frame a y (changeDB (Measured.branch .sim pr (setFinal r F) (changeDB v) t k))) := by
  have e := (compressed_frame_agree pr r F H a y safe v vac t k agree).2
  have q := congrArg (fun w : Ket X (G2Answer p) Z => changeDB w) e
  simpa only [compressedBranch,change_twice_ket] using q

/-- If the final hashes differ, the frame removal itself adds no error:
all remaining branch distance is exactly the post-extraction replay mass. -/
theorem compressed_frame_replay_l2 (pr : Ietf.Primitives) (r : Request p X) (F H : List Bool → Field p)
    (a : X) (y : G2Answer p) (safe : y ∉ targetFiber pr r a)
    (v : Ket X (G2Answer p) Z) (vac : Vac a v) :
    (∑ t : Option X, ∑ k : Field p,
      ‖compressedBranch pr r H (frame a y v) t k - frame a y (compressedBranch pr r F v t k)‖^2) =
      2 * simDisagreement pr r H F (changeDB (frame a y v)) := by
  refine Eq.trans ?_ (Measured.branch_sim_switch_l2 pr r H F (changeDB (frame a y v)))
  apply Finset.sum_congr rfl; intro t _
  apply Finset.sum_congr rfl; intro k _
  rw [←(compressed_frame pr r F a y safe v vac t k).2]
  unfold compressedBranch
  rw [←change_sub_ket, Sparse.compressed_norm]

/-- An address that does not encode any message for this receiver/request
has an empty target fiber. Another user index alone is not this premise. -/
theorem fiber_empty_of_wrong_address (pr : Ietf.Primitives) (r : Request p X) (a : X)
    (off : ∀ m, r.atMessage m ≠ a) : targetFiber pr r a = ∅ := by
  have h : decode r a = none := by
    cases e : decode r a with
    | none => rfl
    | some m => exact (off m (at_decode r e)).elim
  simp [targetFiber,decapFiber,h]

/-- Distinct digest or salt suffices for G₂ locality in the actual typed
request. This does not imply locality of its final hash, which binds the
ciphertext and the selected key, but not the receiver digest. -/
theorem wire_fiber_empty_of_digest_salt (pr : Ietf.Primitives)
    (pk : Pub p) (sk : Algebraic.Mat p.d p.n 8) (digest fb : Field p)
    (ct : Body p × Salt p) (F : List Bool → Field p) (a : Field p × Field p × Salt p)
    [LinearOrder (Field p × Field p × Salt p)] (off : a.1 ≠ digest ∨ a.2.2 ≠ ct.2) :
    targetFiber pr (wireRequest p pk sk digest fb ct F) a = ∅ := by
  apply fiber_empty_of_wrong_address
  intro m eq
  rcases off with h | h
  · exact h (congrArg Prod.fst eq).symm
  · exact h (congrArg (fun x : Field p × Field p × Salt p => x.2.2) eq).symm

open Figure5DecapExclusion (finish)

/-- Local protection against one final-address patch, even for a legal cross-
user replay of the same ciphertext, if neither fallback nor an active valid
candidate selects the patched prekey. -/
theorem compressed_frame_off_replay (pr : Ietf.Primitives) (r : Request p X)
    (F H : List Bool → Field p) (ct : Body p × Salt p) (k₀ : Field p)
    (hash : ∀ x, x ≠ finish (wire p) ct (.inl k₀) → H x = F x)
    (a : X) (y : G2Answer p) (safe : y ∉ targetFiber pr r a)
    (v : Ket X (G2Answer p) Z) (vac : Vac a v) (t : Option X) (k : Field p)
    (off : r.ct ≠ ct ∨ (r.fallback ≠ k₀ ∧ ∀ z db j u,
      projected pr r (changeDB (frame a y v)) t (z,db) ≠ 0 →
      t = some j → db j = some u → u ∈ targetFiber pr r j → u.2 ≠ k₀)) :
    Vac a (compressedBranch pr r F v t k) ∧
      compressedBranch pr r H (frame a y v) t k = frame a y (compressedBranch pr r F v t k) := by
  apply compressed_frame_agree pr r F H a y safe v vac t k
  intro z db active
  apply hash
  intro hit
  obtain ⟨isCt, fb | cand⟩ := Measured.simInput_replay_cases pr r t db ct k₀ hit
  · rcases off with ne | ⟨ne,_⟩
    · exact ne isCt
    · exact ne fb
  · rcases off with ne | ⟨_,no⟩
    · exact ne isCt
    · obtain ⟨j,u,ex,ans,valid,key⟩ := cand
      exact no z db j u active ex ans valid key

/-- A same-ciphertext request can really distinguish the patched final hash
on its nonzero empty-extraction branch when its fallback equals the issued
challenge prekey. No collision or independence premise is inferred here. -/
theorem fallback_replay_incompatible (pr : Ietf.Primitives) (r : Request p X)
    (F H : List Bool → Field p) (ct : Body p × Salt p) (k₀ : Field p)
    (same : r.ct = ct) (fallback : r.fallback = k₀)
    (different : F (finish (wire p) ct (.inl k₀)) ≠ H (finish (wire p) ct (.inl k₀)))
    (v : Ket X (G2Answer p) Z) (nonzero : projected pr r v none ≠ 0) :
    Measured.branch .sim pr (setFinal r F) v none (F (finish (wire p) ct (.inl k₀))) ≠
      Measured.branch .sim pr (setFinal r H) v none (F (finish (wire p) ct (.inl k₀))) := by
  intro eq
  apply nonzero
  ext ⟨z,db⟩
  have localEq := congrArg (fun w : Ket X (G2Answer p) Z => w (z,db)) eq
  rw [branch_sim_final,branch_sim_final] at localEq
  have atFallback : simInput pr r none db = finish (wire p) ct (.inl k₀) := by
    change finish (wire p) r.ct (.inr r.fallback) = _
    rw [same,fallback]
    rfl
  let q := finish (wire p) ct (.inl k₀)
  have hit : F q = F (simInput pr r none db) := congrArg F atFallback.symm
  have miss : F q ≠ H (simInput pr r none db) := by rw [atFallback]; exact different
  rw [ite_eq_left hit,ite_eq_right miss] at localEq
  exact localEq

/-- An ordinary no-extraction branch is nonzero whenever its compressed
input is a nonzero state supported wholly on no extraction. -/
theorem projected_none_of_no_extract (pr : Ietf.Primitives) (r : Request p X)
    (v : Ket X (G2Answer p) Z)
    (off : ∀ z db, v (z,db) ≠ 0 → extraction (targetFiber pr r) db = none) :
    projected pr r (changeDB v) none = changeDB v := by
  have twice : compress (changeDB v) = amplitude v := by
    funext d j
    exact congrArg (fun x : Ket X (G2Answer p) Z => x (j,d)) (change_twice_ket v)
  have hrec : recordBranch (fun _ : Z => targetFiber pr r) (amplitude v) none = amplitude v := by
    funext db z
    by_cases nz : v (z,db) ≠ 0
    · simp [recordBranch,off z db nz]
    · simp [recordBranch,amplitude,not_not.mp nz]
  ext ⟨z,db⟩
  change basisChange Finset.univ.toList (recordBranch (fun _ : Z => targetFiber pr r)
    (compress (changeDB v)) none) db z = basisChange Finset.univ.toList (amplitude v) db z
  rw [twice,hrec]

/-- The fallback obstruction is realizable for any safe planted answer:
start from a workspace basis state with the entire compressed table empty.
Even then, a same-ciphertext fallback collision can change a visible reply. -/
theorem fallback_replay_on_empty_frame (pr : Ietf.Primitives) (r : Request p X)
    (F H : List Bool → Field p) (ct : Body p × Salt p) (k₀ : Field p)
    (same : r.ct = ct) (fallback : r.fallback = k₀)
    (different : F (finish (wire p) ct (.inl k₀)) ≠ H (finish (wire p) ct (.inl k₀)))
    (a : X) (y : G2Answer p) (safe : y ∉ targetFiber pr r a) (z₀ : Z) :
    let v : Ket X (G2Answer p) Z := EuclideanSpace.single (z₀, (fun _ : X => none)) 1
    let w := changeDB (frame a y v)
    Vac a v ∧
      Measured.branch .sim pr (setFinal r F) w none (F (finish (wire p) ct (.inl k₀))) ≠
        Measured.branch .sim pr (setFinal r H) w none (F (finish (wire p) ct (.inl k₀))) := by
  intro v w
  let blank : DB X (G2Answer p) := fun _ => none
  have supp (z : Z) (db : DB X (G2Answer p)) (nw : v (z,db) ≠ 0) : db = blank := by
    by_contra ne
    apply nw
    have pair : (z₀,blank) ≠ (z,db) := fun eq => ne (congrArg Prod.snd eq).symm
    simp [v,blank,Ne.symm pair]
  constructor
  · intro z db occ
    by_contra nz
    exact occ (by rw [supp z db nz])
  · apply fallback_replay_incompatible pr r F H ct k₀ same fallback different w
    have ehr : extraction (targetFiber pr r) blank = none := by simp [extraction,first,blank,inFiber]
    have off (z : Z) (db : DB X (G2Answer p)) (nz : frame a y v (z,db) ≠ 0) :
        extraction (targetFiber pr r) db = none := by
      have ns : v (z,swapDB a y db) ≠ 0 := by simpa only [frame_at] using nz
      rw [←extraction_swap (targetFiber pr r) a y safe, supp z (swapDB a y db) ns,ehr]
    change projected pr r (changeDB (frame a y v)) none ≠ 0
    rw [projected_none_of_no_extract pr r _ off]
    intro zero
    have chZero : changeDB (0 : Ket X (G2Answer p) Z) = 0 := by
      ext ⟨z,db⟩
      change basisChange Finset.univ.toList (0 : Amplitudes X (G2Answer p) Z) db z = 0
      rw [switch_zero]; rfl
    have u := congrArg (fun w' : Ket X (G2Answer p) Z => changeDB w') zero
    rw [change_twice_ket,chZero] at u
    have uv := congrArg (fun w' : Ket X (G2Answer p) Z => frame a y w') u
    rw [QuantumChallengeCell.frame_twice] at uv
    have impossible := congrArg (fun w' : Ket X (G2Answer p) Z => w' (z₀,blank)) uv
    rw [frame_at] at impossible
    simp [v,blank] at impossible

end
end Frodo.Security.QuantumDecapInstrument.CrossUserFrame
