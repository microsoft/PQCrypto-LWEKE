import SecurityProofs.Quantum.RewindPatch
import SecurityProofs.Quantum.Figure5.MeasuredCompileQuery

/-! GHS Eq. (7) in the moving compressed-database frame. The controls are
arbitrary functions of the retained history, so the issued slots and the
current extraction request may both be adaptive. The list is newest first. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Frame
open QuantumExtract QuantumChallengeCell
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 5000
set_option maxHeartbeats 65000

abbrev Address (PK M S : Type) := PK × M × S
abbrev Target (C PK S : Type) := C × PK × S

variable {PK M S R C J H E X : Type} [Fintype X] [Fintype R] [Nonempty R]
  [Fintype H] [Fintype E]

/-- The full extraction tag. Different users with the same public key
and salt produce identical tags whenever the ciphertexts agree. -/
def tag (enc : PK → M → R → C) (x : Address PK M S) (r : R) : Target C PK S :=
  (enc x.1 x.2.1 r, x.1, x.2.2)

/-- The public transcript supplies the blocked tuples for all issued slots.
The extractor is unrestricted on tags outside this list. -/
def allowed (enc : PK → M → R → C) (x : J → Address PK M S) (r : J → R)
    (issued : List J) (t : Target C PK S) : Prop :=
  t ∉ issued.map (fun j => tag enc (x j) (r j))

theorem allowed_cons (enc : PK → M → R → C) (x : J → Address PK M S) (r : J → R)
    (j : J) (issued : List J) (t : Target C PK S) :
    allowed enc x r (j :: issued) t ↔
      tag enc (x j) (r j) ≠ t ∧ allowed enc x r issued t := by
  simp only [allowed,List.map_cons,List.mem_cons,not_or,ne_eq,eq_comm]

/-- Each new slot adds one transposition to the physical database.
This is a permutation even when addresses happen to coincide. -/
def swaps (x : J → X) (r : J → R) : List J → Equiv.Perm (DB X R)
  | [] => Equiv.refl _
  | j :: js => (swaps x r js).trans (permutation (x j) (r j))

@[simp] theorem swaps_cons (x : J → X) (r : J → R) (j : J) (js : List J) (db : DB X R) :
    swaps x r (j :: js) db = swapDB (x j) (r j) (swaps x r js db) := rfl

/-- Moving coordinates undo the physical permutation, separately on
each coherent history component. -/
def undo (x : J → X) (r : J → R) (issued : H → List J) : Unitary (H × DB X R) :=
  act fun h => LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ (swaps x r (issued h)).symm

@[simp] theorem undo_at (x : J → X) (r : J → R) (issued : H → List J)
    (v : State (H × DB X R)) (h : H) (db : DB X R) :
    undo x r issued v (h,db) = v (h,swaps x r (issued h) db) := rfl

@[simp] theorem undo_empty (x : J → X) (r : J → R) (v : State (H × DB X R)) :
    undo x r (fun _ => []) v = v := by
  ext ⟨h,db⟩
  rfl

/-- Extending the retained transcript by the just-issued slot cancels
the matching physical swap, including on superpositions of histories. -/
theorem undo_issue (x : J → X) (r : J → R) (issued : H → List J) (j : H → J)
    (v : State (H × DB X R)) :
    undo x r (fun h => j h :: issued h) (undo x r (fun h => [j h]) v) = undo x r issued v := by
  ext ⟨h,db⟩
  simp only [undo_at,swaps_cons]
  exact congrArg (fun d => v (h,d)) (swap_twice _ _ _)

/-- The decision can depend on any visible register. Tracing out the
compressed database makes the frame change unobservable. -/
theorem undo_decision (x : J → X) (r : J → R) (issued : H → List J)
    (v : State (H × DB X R)) (event : Finset H) :
    QROM.acceptMass (event ×ˢ Finset.univ) (undo x r issued v) =
      QROM.acceptMass (event ×ˢ Finset.univ) v := by
  simp only [QROM.acceptMass,Finset.sum_product,undo_at]
  exact Finset.sum_congr rfl fun h _ => Equiv.sum_comp (swaps x r (issued h)) (fun d => ‖v (h,d)‖^2)

def marks (X R : Type) [Fintype X] [Fintype R] (test : H → Prop) : Finset (H × DB X R) :=
  Finset.univ.filter fun a => test a.1

theorem undo_symm_keep (x : J → X) (r : J → R) (issued : H → List J)
    (test : H → Prop) (v : State (H × DB X R)) :
    (undo x r issued).symm (keep (marks X R test) v) =
      keep (marks X R test) ((undo x r issued).symm v) := by
  have commute (w : State (H × DB X R)) :
      undo x r issued (keep (marks X R test) w) = keep (marks X R test) (undo x r issued w) := by
    ext ⟨h,d⟩
    simp [undo_at,keep,marks]
  apply (undo x r issued).injective
  rw [commute,LinearIsometryEquiv.apply_symm_apply,LinearIsometryEquiv.apply_symm_apply]

-- Use the same function-space enumeration as Sequence.Ket.
section Extract
attribute [local instance 2000] Classical.typeDecidableEq
variable [Fintype PK] [Fintype M] [Fintype S] [LinearOrder (Address PK M S)]

/-- The exact first matching address for an allowed full tuple is unchanged
by all swaps so far. No independence, freshness or distinct-key condition
is needed for this identity. -/
theorem extraction_swaps (enc : PK → M → R → C) (x : J → Address PK M S) (r : J → R)
    (issued : List J) (t : Target C PK S) (ok : allowed enc x r issued t)
    (db : DB (Address PK M S) R) :
    extraction (QuantumExtract.fiber (tag enc) t) (swaps x r issued db) =
      extraction (QuantumExtract.fiber (tag enc) t) db := by
  induction issued with
  | nil => rfl
  | cons j js ih =>
    obtain ⟨miss,tail⟩ := (allowed_cons enc x r j js t).mp ok
    have safe : r j ∉ QuantumExtract.fiber (tag enc) t (x j) := by simp [QuantumExtract.fiber,miss]
    rw [swaps_cons,extraction_swap _ _ _ safe,ih tail]

/-- A response permutation can write a fresh label, uncompute it, or
operate on another entangled output register. Blocked requests perform
the identity, so even histories padding unreachable branches are covered. -/
def response (enc : PK → M → R → C) (x : J → Address PK M S) (r : J → R)
    (issued : H → List J) (t : H → Target C PK S)
    (out : H → Option (Address PK M S) → Equiv.Perm E)
    (h : H) (db : DB (Address PK M S) R) : Equiv.Perm E :=
  if allowed enc x r (issued h) (t h)
  then out h (extraction (QuantumExtract.fiber (tag enc) (t h)) db)
  else Equiv.refl E

theorem response_swaps (enc : PK → M → R → C) (x : J → Address PK M S) (r : J → R)
    (issued : H → List J) (t : H → Target C PK S)
    (out : H → Option (Address PK M S) → Equiv.Perm E)
    (h : H) (db : DB (Address PK M S) R) :
    response enc x r issued t out h (swaps x r (issued h) db) =
      response enc x r issued t out h db := by
  unfold response
  split
  next ok => rw [extraction_swaps enc x r _ _ ok]
  · rfl

private def controlledWrite (f : H → DB X R → Equiv.Perm E) : Equiv.Perm ((H × E) × DB X R) where
  toFun := fun ⟨⟨h,e⟩,db⟩ => ((h,f h db e),db)
  invFun := fun ⟨⟨h,e⟩,db⟩ => ((h,(f h db).symm e),db)
  left_inv := by rintro ⟨⟨h,e⟩,db⟩; simp
  right_inv := by rintro ⟨⟨h,e⟩,db⟩; simp

def coherent (enc : PK → M → R → C) (x : J → Address PK M S) (r : J → R)
    (issued : H → List J) (t : H → Target C PK S)
    (out : H → Option (Address PK M S) → Equiv.Perm E) :
    Unitary ((H × E) × DB (Address PK M S) R) :=
  LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ (controlledWrite (response enc x r issued t out))

/-- Equality as a coherent action, including controlled rejection. It
holds also when the recorded history and the database are entangled. -/
theorem undo_coherent (enc : PK → M → R → C) (x : J → Address PK M S) (r : J → R)
    (issued : H → List J) (t : H → Target C PK S)
    (out : H → Option (Address PK M S) → Equiv.Perm E)
    (v : State ((H × E) × DB (Address PK M S) R)) :
    undo x r (fun he => issued he.1) (coherent enc x r issued t out v) =
      coherent enc x r issued t out (undo x r (fun he => issued he.1) v) := by
  ext ⟨⟨h,e⟩,db⟩
  change v ((h,(response enc x r issued t out h (swaps x r (issued h) db)).symm e),
    swaps x r (issued h) db) = v ((h,(response enc x r issued t out h db).symm e),swaps x r (issued h) db)
  rw [response_swaps]

end Extract

section PublicG

open QuantumDecapInstrument.Sequence
open Figure5MeasuredCompiler (compressedRead compressedRead_sum read_off)
open private QuantumDecapInstrument.Sequence.update from SecurityProofs.Quantum.DecapCircuit
variable [LinearOrder X]

private theorem swaps_off (x : J → X) (r : J → R) (js : List J) (a : X)
    (off : ∀ j ∈ js, a ≠ x j) (d : DB X R) : swaps x r js d a = d a := by
  induction js with
  | nil => rfl
  | cons j js ih =>
    rw [swaps_cons]
    have same (db : DB X R) : swapDB (x j) (r j) db a = db a :=
      @Function.update_of_ne _ _ (Classical.typeDecidableEq X) _ _ (off j (by simp)) _ _
    rw [same,ih (fun k hk => off k (List.mem_cons_of_mem j hk))]

private theorem swaps_update (x : J → X) (r : J → R) (js : List J) (a : X)
    (off : ∀ j ∈ js, a ≠ x j) (d : DB X R) (o : Option R) :
    swaps x r js (Function.update d a o) = Function.update (swaps x r js d) a o := by
  induction js with
  | nil => rfl
  | cons j js ih =>
    rw [swaps_cons,swaps_cons,ih (fun k hk => off k (List.mem_cons_of_mem j hk))]
    have aux := swap_update (x j) a (r j) (off j (by simp)) (swaps x r js d) o
    have upd (d₁ d₂ : DecidableEq X) (b : DB X R) :
        @Function.update X (fun _ => Option R) d₁ b a o = @Function.update X (fun _ => Option R) d₂ b a o :=
      congrArg (fun q => @Function.update X (fun _ => Option R) q b a o) (Subsingleton.elim ..)
    convert aux using 1
    · exact congrArg (swapDB (x j) (r j)) (upd _ _ _)
    · exact upd _ _ _

attribute [local instance 2000] Classical.typeDecidableEq

/-- An ordinary coherent G query can select different addresses in
superposition. It must retain the issuance history, but its answer register
and database may be entangled. Off the issued addresses it commutes with
the frame at this output coordinate. -/
theorem undo_G_at (x : J → X) (r : J → R) (issued : H → List J) (P : Port X R H)
    (retain : ∀ y h, issued (P.write y h) = issued h)
    (v : State (H × DB X R)) (h : H) (d : DB X R)
    (off : ∀ j ∈ issued h, P.address h ≠ x j) :
    compressedRead P (undo x r issued v) (h,d) = undo x r issued (compressedRead P v) (h,d) := by
  have same (i : Option R) : issued ((QuantumDecapInstrument.Sequence.update P i).symm h) = issued h := by
    cases i with
    | none => rfl
    | some y => simpa [QuantumDecapInstrument.Sequence.update] using (retain y ((P.write y).symm h)).symm
  rw [undo_at,compressedRead_sum,compressedRead_sum]
  simp only [undo_at,swaps_off x r _ _ off]
  apply Finset.sum_congr rfl
  intro i _
  apply congrArg (_ * ·)
  apply Finset.sum_congr rfl
  intro j _
  rw [same i,swaps_update x r _ _ off]

/-- The common mark set may include all slots, even unissued ones. -/
def gMarks (x : J → X) (P : Port X R H) : Finset (H × DB X R) :=
  marks X R fun h => ∃ j, P.address h = x j

/-- Equality on the entire surviving subspace in the form used by the
rewind layer's off-mark hypothesis. -/
theorem undo_G_keep (x : J → X) (r : J → R) (issued : H → List J) (P : Port X R H)
    (retain : ∀ y h, issued (P.write y h) = issued h) (v : State (H × DB X R)) :
    compressedRead P (undo x r issued (keep (gMarks x P) v)) =
      undo x r issued (compressedRead P (keep (gMarks x P) v)) := by
  ext ⟨h,d⟩
  by_cases marked : ∃ j, P.address h = x j
  · obtain ⟨j,hj⟩ := marked
    have zero (z : H) (hz : P.address z = x j) (db : DB X R) : keep (gMarks x P) v (z,db) = 0 := by
      have mem : (z,db) ∈ gMarks x P := Finset.mem_filter.mpr ⟨Finset.mem_univ _,j,hz⟩
      simp [keep,mem]
    rw [undo_at,read_off P _ _ (fun z hz db => zero z hz (swaps x r (issued z) db)) h hj]
    exact (read_off P _ _ zero h hj _).symm
  · exact undo_G_at x r issued P retain _ h d (fun j _ e => marked ⟨j,e⟩)

theorem undo_G_conj (x : J → X) (r : J → R) (issued : H → List J) (P : Port X R H)
    (retain : ∀ y h, issued (P.write y h) = issued h) (v : State (H × DB X R)) :
    compressedRead P (keep (gMarks x P) v) =
      undo x r issued (compressedRead P ((undo x r issued).symm (keep (gMarks x P) v))) := by
  have h := undo_G_keep x r issued P retain ((undo x r issued).symm v)
  unfold gMarks at h
  rw [←undo_symm_keep,LinearIsometryEquiv.apply_symm_apply] at h
  exact h

end PublicG

section PublicH
attribute [local instance 2000] Classical.typeDecidableEq
variable [Fintype PK] [Fintype M] [Fintype S]
open QuantumDecapInstrument.Sequence (Port)
variable {K : Type}

private def hashPerm (P : Port (Patch.Address PK M C S) K H) (f : Patch.Address PK M C S → K) :
    Equiv.Perm (H × DB X R) where
  toFun := fun a => (P.write (f (P.address a.1)) a.1,a.2)
  invFun := fun a => ((P.write (f (P.address a.1))).symm a.1,a.2)
  left_inv := by rintro ⟨h,db⟩; simp [P.fixed]
  right_inv := by
    rintro ⟨h,db⟩
    have eq (y : K) : P.address ((P.write y).symm h) = P.address h := by
      simpa using (P.fixed y ((P.write y).symm h)).symm
    simp [eq]

def hashRead (P : Port (Patch.Address PK M C S) K H) (f : Patch.Address PK M C S → K) :
    Unitary (H × DB X R) :=
  LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ (hashPerm P f)

/-- The common H mark ignores the ciphertext component of its input. -/
def hMarks (x : J → Address PK M S) (P : Port (Patch.Address PK M C S) K H) : Finset (H × DB X R) :=
  marks X R fun h => ∃ j, Patch.triple (P.address h) = x j

theorem undo_H_same (x : J → X) (r : J → R) (issued : H → List J)
    (P : Port (Patch.Address PK M C S) K H) (retain : ∀ y h, issued (P.write y h) = issued h)
    (f : Patch.Address PK M C S → K) (v : State (H × DB X R)) :
    hashRead P f (undo x r issued v) = undo x r issued (hashRead P f v) := by
  ext ⟨h,db⟩
  let z := (P.write (f (P.address h))).symm h
  have eq : issued z = issued h := by simpa [z] using (retain (f (P.address h)) z).symm
  change v (z,swaps x r (issued z) db) = v (z,swaps x r (issued h) db)
  rw [eq]

/-- A programmed ordinary H query and its reference agree on all survivors,
with the G frame controlled by the same retained issuance history. -/
theorem undo_H_keep (x : J → Address PK M S) (r : J → R) (issued : H → List J)
    (P : Port (Patch.Address PK M C S) K H) (retain : ∀ y h, issued (P.write y h) = issued h)
    (c : J → C) (k : J → K) (f : Patch.Address PK M C S → K)
    (v : State (H × DB (Address PK M S) R)) :
    hashRead P f (undo x r issued (keep (hMarks x P) v)) =
      undo x r issued (hashRead P (Patch.patch (Patch.addresses x c) f k) (keep (hMarks x P) v)) := by
  ext ⟨h,db⟩
  let z := fun y => (P.write y).symm h
  have hz (y) : issued (z y) = issued h := by simpa [z] using (retain y (z y)).symm
  have addr (y) : P.address (z y) = P.address h := by simpa [z] using (P.fixed y (z y)).symm
  let w := keep (hMarks x P) v
  change undo x r issued w (z (f (P.address h)),db) =
    w (z (Patch.patch (Patch.addresses x c) f k (P.address h)),swaps x r (issued h) db)
  rw [undo_at,hz]
  by_cases hit : ∃ j, Patch.triple (P.address h) = x j
  · have zero (y) (d) : w (z y,d) = 0 := by
      have mem : (z y,d) ∈ hMarks x P := Finset.mem_filter.mpr ⟨Finset.mem_univ _,by simpa only [addr] using hit⟩
      simp [w,keep,mem]
    rw [zero,zero]
  · rw [Patch.off_mark x c f k _ (fun j e => hit ⟨j,e.symm⟩)]

theorem undo_H_conj (x : J → Address PK M S) (r : J → R) (issued : H → List J)
    (P : Port (Patch.Address PK M C S) K H) (retain : ∀ y h, issued (P.write y h) = issued h)
    (c : J → C) (k : J → K) (f : Patch.Address PK M C S → K) (b : Bool)
    (v : State (H × DB (Address PK M S) R)) :
    hashRead P f (keep (hMarks x P) v) = undo x r issued
      (hashRead P (if b then Patch.patch (Patch.addresses x c) f k else f)
        ((undo x r issued).symm (keep (hMarks x P) v))) := by
  cases b with
  | false =>
    simp only [Bool.false_eq_true,ite_false,←undo_H_same x r issued P retain,LinearIsometryEquiv.apply_symm_apply]
    rfl
  | true =>
    have h := undo_H_keep x r issued P retain c k f ((undo x r issued).symm v)
    unfold hMarks at h
    erw [←undo_symm_keep,LinearIsometryEquiv.apply_symm_apply] at h
    simpa only [hMarks,ite_true] using! h

end PublicH
end
end Frodo.Security.QuantumPuncture.Rewind.Frame
