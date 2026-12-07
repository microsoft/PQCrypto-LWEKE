import SecurityProofs.AppendixC.Lemma4Tight
import SecurityProofs.Quantum.SimFactor
import SecurityProofs.Quantum.JointMeasuredTransportFactor

/-! The tagged ST/U simulator: the coin table is indexed by `(m,salt)`,
while the final key is indexed by `(pk,m,(body,salt))`. This file is local:
it does not compile an adaptive source or assume frames from other users
are transparent. -/
namespace Frodo.Security.Tagged.SimReply
open QuantumPuncture QuantumExtract
open QROM (acceptMass)
open QuantumDecapInstrument (DB recordBranch decompressed)
open QuantumDecapInstrument.Sequence (Ket amplitude weight)
open QuantumDecapInstrument.MultiFrame (frames frames_nil frames_cons)
open QuantumDecapInstrument.SimFactor (maskDB maskDB_at maskDB_sub ordinary_frames_mask)
open Figure5MeasuredCompiler (changeDB change_twice_ket change_sub_ket)
open QuantumParallel.Shared.Transport (Instrument Reference Local Kind)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 800000
set_option backward.isDefEq.respectTransparency false

-- Use the same enumeration as the database and frame algebra throughout.
local instance (priority := 2000) databaseFinite (D A : Type) [Fintype D] [Fintype A] :
    Fintype (D → Option A) :=
  @Pi.instFintype D (fun _ => Option A) (Classical.typeDecidableEq D) inferInstance (fun _ => inferInstance)

abbrev GAddr (M Salt : Type) := M × Salt
abbrev FAddr (PK M C Salt : Type) := Lemma4Tight.TagAddr PK M C Salt

/-- The simulator's request retains no decoder. The context includes the salt. -/
structure Request (PK M C Salt : Type) where
  pk : PK
  fallback : M
  ctx : C × Salt

section Typed
variable {PK SK M C Salt R K : Type} [Fintype R]

/-- Acceptance uses the receiving key even when the address in G came from
another user's challenge. -/
def fiber [DecidableEq C] [DecidableEq Salt] (P : STU.Base PK SK C M R)
    (r : Request PK M C Salt) (a : GAddr M Salt) : Finset R :=
  Finset.univ.filter fun y => a.2 = r.ctx.2 ∧ P.enc r.pk a.1 y = r.ctx.1

@[simp] theorem mem_fiber [DecidableEq C] [DecidableEq Salt] (P : STU.Base PK SK C M R)
    (r : Request PK M C Salt) (a : GAddr M Salt) (y : R) :
    y ∈ fiber P r a ↔ a.2 = r.ctx.2 ∧ P.enc r.pk a.1 y = r.ctx.1 := by
  simp [fiber]

/-- Verify the extracted address in the ordinary basis. A stale record,
wrong salt, or failing reencryption selects the fallback. -/
def selected [DecidableEq C] [DecidableEq Salt] (P : STU.Base PK SK C M R)
    (r : Request PK M C Salt) (t : Option (GAddr M Salt)) (d : DB (GAddr M Salt) R) : Option M :=
  t.bind fun a => (d a).bind fun y => if y ∈ fiber P r a then some a.1 else none

def simInput [DecidableEq C] [DecidableEq Salt] (P : STU.Base PK SK C M R)
    (r : Request PK M C Salt) (t : Option (GAddr M Salt)) (d : DB (GAddr M Salt) R) : FAddr PK M C Salt :=
  (r.pk, (selected P r t d).getD r.fallback, r.ctx)

/-- The real checked decoder's extension to the enlarged ordinary database.
On actual fixed G tables every entry is `some`; `none` is not a real G answer. -/
def checkedDB [DecidableEq C] (P : STU.Base PK SK C M R)
    (r : Request PK M C Salt) (sk : SK) (d : DB (GAddr M Salt) R) : Option M :=
  (P.dec sk r.ctx.1).bind fun m => (d (m,r.ctx.2)).bind fun y =>
    if r.ctx.1 = P.enc r.pk m y then some m else none

def realInput [DecidableEq C] (P : STU.Base PK SK C M R)
    (r : Request PK M C Salt) (sk : SK) (d : DB (GAddr M Salt) R) : FAddr PK M C Salt :=
  (r.pk, (checkedDB P r sk d).getD r.fallback, r.ctx)

@[simp] theorem checkedDB_full [DecidableEq C] (P : STU.Base PK SK C M R)
    (r : Request PK M C Salt) (sk : SK) (G : M → Salt → R) :
    checkedDB P r sk (fun a => some (G a.1 a.2)) = STU.checked P G r.pk sk r.ctx := by
  simp [checkedDB, STU.checked]

open private Lemma4Tight.tagEval Lemma4Tight.tag_dec_eval from SecurityProofs.AppendixC.Lemma4Tight

/-- Exact fixed-table interpretation of the actual tagged scheme, not the
Figure 5 wire adapter. -/
theorem real_fixed [Fintype PK] [Fintype SK] [Fintype C] [Fintype M] [Fintype Salt] [Fintype K]
    [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq Salt] [DecidableEq R]
    [Nonempty M] [Nonempty Salt] [Nonempty R] [Nonempty K]
    [OracleComp.SelectableType R] [OracleComp.SelectableType K]
    [∀ j, OracleComp.SelectableType ((Lemma4Tight.TagOracles PK M Salt C R K).range j)]
    [∀ j, OracleComp.SelectableType ((STU.Oracles M Salt C R K).range j)]
    (P : STU.Base PK SK C M R) (r : Request PK M C Salt) (sk : SK)
    (G : M → Salt → R) (F : FAddr PK M C Salt → K) :
    Lemma4Tight.tagEval G F ((Lemma4Tight.uTagged P).decaps ((sk,r.pk),r.fallback) r.ctx) =
      pure (F (realInput P r sk (fun a => some (G a.1 a.2)))) := by
  rw [Lemma4Tight.tag_dec_eval, realInput, checkedDB_full]

variable [DecidableEq C] [DecidableEq Salt]

/-- If the simulator and checked decoder have the same success/fallback
choice, all final functions agree on their replies. This is a sufficient
condition, not necessary when the choices or F outputs collide. -/
theorem selected_eq_checked (P : STU.Base PK SK C M R) (r : Request PK M C Salt) (sk : SK)
    (t : Option (GAddr M Salt)) (d : DB (GAddr M Salt) R)
    (miss : t = none → checkedDB P r sk d = none)
    (correct : ∀ a, t = some a → P.dec sk r.ctx.1 = some a.1 ∧ a.2 = r.ctx.2) :
    selected P r t d = checkedDB P r sk d := by
  cases t with
  | none => simpa [selected] using (miss rfl).symm
  | some a =>
    obtain ⟨dec,salt⟩ := correct a rfl
    have addr : (a.1, r.ctx.2) = a := Prod.ext rfl salt.symm
    cases read : d a with
    | none => simp [selected, checkedDB, dec, addr, read]
    | some y =>
      by_cases h : P.enc r.pk a.1 y = r.ctx.1
      · have pass : y ∈ fiber P r a := (mem_fiber P r a y).2 ⟨salt,h⟩
        simp only [selected,checkedDB,dec,addr,read,Option.bind_some,ite_eq_left pass,ite_eq_left h.symm]
      · have fail : y ∉ fiber P r a := fun hp => h ((mem_fiber P r a y).1 hp).2
        simp only [selected,checkedDB,dec,addr,read,Option.bind_some,ite_eq_right fail,ite_eq_right (Ne.symm h)]

/-- A typed F patch is irrelevant if it belongs to another tag, or to an
issued context refused for this user. The proof covers fallback collisions
as well as verified messages. No corresponding conclusion is made for G. -/
theorem simInput_ne (P : STU.Base PK SK C M R) (r : Request PK M C Salt)
    (t : Option (GAddr M Salt)) (d : DB (GAddr M Salt) R) (a : FAddr PK M C Salt)
    (legal : r.pk ≠ a.1 ∨ r.ctx ≠ a.2.2) : simInput P r t d ≠ a := by
  intro eq
  rcases legal with h | h
  · exact h (congrArg Prod.fst eq)
  · exact h (congrArg (fun q : FAddr PK M C Salt => q.2.2) eq)

/-- The same G cell remains a candidate under a different public key if
reencryption under *that* key produces the requested body. No digest is
available in G to discharge this test. -/
theorem crossUser_live (P : STU.Base PK SK C M R) (r : Request PK M C Salt)
    (m : M) (y : R) (reencrypt : P.enc r.pk m y = r.ctx.1) :
    y ∈ fiber P r (m,r.ctx.2) := (mem_fiber P r (m,r.ctx.2) y).2 ⟨rfl,reencrypt⟩

end Typed

section Instrument
variable {X Y Z O : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y]
    [Fintype Z] [Fintype O]

local notation "B" => Z × DB X Y
local notation "V" => Ket X Y Z

/-- Measure just the finite label `L`, preserving coherence within a label. -/
def label (L : DB X Y → O) : Instrument B O where
  branch v o := maskDB (fun d => o = L d) v
  sub u v o := maskDB_sub _ u v
  bound v := by
    apply le_of_eq
    simp only [PiLp.norm_sq_eq_of_L2 (fun _ : B => ℂ)]
    rw [Finset.sum_comm]
    apply Finset.sum_congr rfl
    rintro ⟨z,d⟩ _
    simp [maskDB_at,apply_ite]

theorem label_total (L : DB X Y → O) : (label (Z:=Z) L).Total := by
  intro v
  change (∑ o, ‖maskDB (fun d => o = L d) v‖^2) = ‖v‖^2
  simp only [PiLp.norm_sq_eq_of_L2 (fun _ : B => ℂ)]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl
  rintro ⟨z,d⟩ _
  simp [maskDB_at,apply_ite]

/-- The private extractor of the generic cell interface, with an arbitrary
row fiber. Input is compressed and output is in the ordinary basis. -/
def projection (S : X → Finset Y) (v : V) (t : Option X) : V :=
  changeDB (maskDB (fun d => t = extraction S d) v)

theorem projection_at (S : X → Finset Y) (v : V) (t : Option X) (z : Z) (d : DB X Y) :
    projection S v t (z,d) = decompressed (fun _ : Z => S) (amplitude v) t d z := by
  unfold projection decompressed
  change basisChange _ (amplitude (maskDB (fun d => t = extraction S d) v)) d z = _
  suffices e : amplitude (maskDB (fun d => t = extraction S d) v) =
      recordBranch (fun _ : Z => S) (amplitude v) t by rw [e]
  funext j w
  simp only [amplitude,maskDB_at,recordBranch,eq_comm]

/-- Ordinary output of the actual framed private projection. This is not
assumed equal between worlds. -/
def nativeBranch (S : X → Finset Y) (L : Option X → DB X Y → O)
    (v : V) (t : Option X) (k : O) : V :=
  changeDB ((label (Z:=Z) (L t)).branch (projection S v t) k)

/-- Equality on exactly the active coordinates of the actual (possibly
framed) ordinary private projection is enough. The key, not the selected
input, is the measured public label. -/
theorem nativeBranch_agree (S : X → Finset Y) (L H : Option X → DB X Y → O)
    (v : V) (t : Option X) (k : O)
    (agree : ∀ z d, projection S v t (z,d) ≠ 0 → L t d = H t d) :
    nativeBranch S L v t k = nativeBranch S H v t k := by
  apply congrArg (fun o : V => changeDB o)
  ext ⟨z,d⟩
  change (if k = L t d then projection S v t (z,d) else 0) =
    (if k = H t d then projection S v t (z,d) else 0)
  by_cases h : projection S v t (z,d) = 0
  · simp [h]
  · rw [agree z d h]

end Instrument

section Agreement
variable {PK SK M C Salt R K Z : Type} [Fintype R] [Nonempty R] [LinearOrder (GAddr M Salt)]
    [Fintype (GAddr M Salt)] [Fintype Z] [Fintype K] [DecidableEq C] [DecidableEq Salt]
local notation "X" => GAddr M Salt
local notation "V" => Ket X R Z

/-- Legal decapsulation's F-agreement, in each actual framed world; it
does not compare or identify the worlds' private projections. -/
theorem legal_branch_agree (P : STU.Base PK SK C M R) (r : Request PK M C Salt)
    (F H : FAddr PK M C Salt → K) (patch : Finset (FAddr PK M C Salt))
    (agree : ∀ a ∉ patch, F a = H a)
    (legal : ∀ a ∈ patch, r.pk ≠ a.1 ∨ r.ctx ≠ a.2.2)
    (xs : List (X × R)) (v : V) (t : Option X) (k : K) :
    nativeBranch (Z:=Z) (fiber P r) (fun j d => F (simInput P r j d)) (frames xs v) t k =
      nativeBranch (Z:=Z) (fiber P r) (fun j d => H (simInput P r j d)) (frames xs v) t k := by
  apply nativeBranch_agree
  intro z d _
  apply agree
  intro atPatch
  exact simInput_ne P r t d _ (legal _ atPatch) rfl

/-- Same-instrument real-checked versus simulated reply reduction on the
actual ordinary private projection. No correctness is presumed on all rows. -/
theorem native_real_agree (P : STU.Base PK SK C M R) (r : Request PK M C Salt) (sk : SK)
    (F : FAddr PK M C Salt → K) (v : V) (t : Option X) (k : K)
    (miss : ∀ z d, projection (fiber P r) v t (z,d) ≠ 0 → t = none → checkedDB P r sk d = none)
    (correct : ∀ z d, projection (fiber P r) v t (z,d) ≠ 0 → ∀ a, t = some a →
      P.dec sk r.ctx.1 = some a.1 ∧ a.2 = r.ctx.2) :
    nativeBranch (Z:=Z) (fiber P r) (fun _ d => F (realInput P r sk d)) v t k =
      nativeBranch (Z:=Z) (fiber P r) (fun j d => F (simInput P r j d)) v t k := by
  apply nativeBranch_agree
  intro z d active
  rw [realInput,simInput,selected_eq_checked P r sk t d (miss z d active) (correct z d active)]

end Agreement

section Local
variable {X Y Z K A : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y]
    [Fintype Z] [Fintype K]
local notation "B" => Z × DB X Y
local notation "V" => Ket X Y Z
open QuantumDecapInstrument.CrossUserFrame (away)

/-- Pullback of a compressed database coordinate through the ordered frame.
This is a permutation even for repeated addresses. -/
def frameDB : List (X × Y) → Equiv.Perm (DB X Y)
  | [] => Equiv.refl _
  | e :: es => (QuantumChallengeCell.permutation e.1 e.2).trans (frameDB es)

theorem frames_at (xs : List (X × Y)) (v : V) (z : Z) (d : DB X Y) :
    frames xs v (z,d) = v (z,frameDB xs d) := by
  induction xs generalizing d with
  | nil => rfl
  | cons e es ih =>
    rw [frames_cons,QuantumChallengeCell.frame_at,ih] ; rfl

/-- Private outcome on an aligned compressed coordinate. -/
def openingLabel (S : X → Finset Y) (xs : List (X × Y)) (d : DB X Y) : Option X :=
  extraction S ((frameDB xs).symm d)

theorem openingLabel_nil (S : X → Finset Y) (d : DB X Y) : openingLabel S [] d = extraction S d := rfl

/-- Absence from the *actual* receiving request's reencryption fiber is a
sufficient safety condition for this single transposition. -/
theorem openingLabel_single_safe (S : X → Finset Y) (a : X) (y : Y) (safe : y ∉ S a)
    (d : DB X Y) : openingLabel S [(a,y)] d = extraction S d :=
  QuantumChallengeCell.extraction_swap S a y safe d

/-- A live frame really changes the extraction label on the empty row.
In particular, changing only the F tag does not justify a common extractor. -/
theorem openingLabel_single_live (S : X → Finset Y) (a : X) (y : Y) (live : y ∈ S a) :
    openingLabel S [(a,y)] (fun _ => none) = some a ∧
      extraction S (fun _ => none) = none := by
  have here : QuantumChallengeCell.swapDB a y (fun _ => none) a = some y := by
    simp [QuantumChallengeCell.swapDB]
  have off (j : X) (ne : j ≠ a) : QuantumChallengeCell.swapDB a y (fun _ => none) j = none := by
    simp [QuantumChallengeCell.swapDB,ne]
  have one : (Finset.univ.filter fun j : X =>
      inFiber (S j) (QuantumChallengeCell.swapDB a y (fun _ => none) j)) = {a} := by
    ext j
    simp only [Finset.mem_filter,Finset.mem_univ,true_and,Finset.mem_singleton]
    by_cases h : j = a
    · subst j; simp [here,inFiber,live]
    · simp [off j h,inFiber,h]
  constructor
  · change extraction S (QuantumChallengeCell.swapDB a y (fun _ => none)) = some a
    rw [extraction,one]
    simp [first]
  · simp [extraction,first,inFiber]

open private QuantumDecapInstrument.SimFactor.normInst QuantumDecapInstrument.SimFactor.sqNormInst
  from SecurityProofs.Quantum.SimFactor

private theorem change_norm (v : V) : ‖changeDB v‖ = ‖v‖ := by
  have h := (weight (changeDB v)).symm.trans (QuantumDecapInstrument.Sequence.compress_weight v)
  have eq : ‖changeDB v‖^2 = ‖v‖^2 :=
    (QuantumDecapInstrument.SimFactor.sqNormInst _ _ _).trans
      (h.trans (QuantumDecapInstrument.SimFactor.sqNormInst _ _ _))
  exact le_antisymm (le_of_sq_le_sq eq.le (norm_nonneg _)) (le_of_sq_le_sq eq.ge (norm_nonneg _))

private theorem frames_norm (xs : List (X × Y)) (v : V) : ‖frames xs v‖ = ‖v‖ := by
  have h := (frames xs).norm_map v
  exact (QuantumDecapInstrument.SimFactor.normInst _ _ _).trans
    (h.trans (QuantumDecapInstrument.SimFactor.normInst _ _ _))

private theorem frames_symm_norm (xs : List (X × Y)) (v : V) : ‖(frames xs).symm v‖ = ‖v‖ := by
  have h := frames_norm xs ((frames xs).symm v)
  rw [LinearIsometryEquiv.apply_symm_apply] at h
  exact h.symm

private def opening (S : X → Finset Y) (xs : List (X × Y)) : Instrument B (Option X) where
  branch v t := changeDB ((label (Z:=Z) (openingLabel S xs)).branch v t)
  sub u v t := by rw [(label (Z:=Z) (openingLabel S xs)).sub,change_sub_ket]
  bound v := by
    apply le_of_eq
    simp only [change_norm]
    exact label_total (openingLabel S xs) v

private theorem opening_total (S : X → Finset Y) (xs : List (X × Y)) : (opening (Z:=Z) S xs).Total := by
  intro v
  change (∑ t, ‖changeDB ((label (Z:=Z) (openingLabel S xs)).branch v t)‖^2) = ‖v‖^2
  simp only [change_norm]
  exact label_total (openingLabel S xs) v

private theorem opening_native (S : X → Finset Y) (xs : List (X × Y)) (v : V) (t : Option X) :
    changeDB (frames xs (changeDB ((opening (Z:=Z) S xs).branch v t))) =
      projection S (frames xs v) t := by
  change changeDB (frames xs (changeDB (changeDB (maskDB (fun d => t = openingLabel S xs d) v)))) = _
  rw [change_twice_ket,projection]
  apply congrArg (fun o : V => changeDB o)
  ext ⟨z,d⟩
  simp only [frames_at,maskDB_at,openingLabel,Equiv.symm_apply_apply]

-- The two following stages use a one-outcome reference prefix. The two
-- different coordinate masks must not be moved through a basis change.
private def pointReference {O : Type} [Fintype O] (mark : Finset B)
    (finish : Instrument B O) : Reference B Unit O where
  extract := Instrument.ofUnitary (LinearIsometryEquiv.refl ℂ (State B))
  marked _ := mark
  finish _ := finish

private theorem pointReference_total {O : Type} [Fintype O] (mark : Finset B)
    (finish : Instrument B O) (total : finish.Total) : (pointReference mark finish).Total :=
  ⟨Instrument.ofUnitary_total _,fun _ => total⟩

private def pointLocal {O : Type} [Fintype O] (mark : Finset B)
    (finish : Instrument B O) (world : Bool → Instrument B O) (tot : ∀ b, (world b).Total)
    (same : ∀ b v k, (world b).branch (keep mark v) k = finish.branch (keep mark v) k) : Local B :=
  let ref := pointReference mark finish
  ref.toDecap (fun b => ref.extract.comp (fun _ => world b))
    (fun b => Instrument.comp_total _ _ (Instrument.ofUnitary_total _) (fun _ => tot b))
    (ref.compatible_of_agree (fun b _ => world b) (fun b _ => same b))

/-- The opening cut charges exactly the compressed coordinates at which
at least one world's *actual extractor label* differs from the reference.
In particular the mark does not assume frames are safe for other keys. -/
def openingMark (S : X → Finset Y) (fs : Bool → List (X × Y)) : Finset B :=
  Finset.univ.filter fun q : B => ∃ b, openingLabel S (fs b) q.2 ≠ extraction S q.2

private theorem opening_agree_keep (S : X → Finset Y) (fs : Bool → List (X × Y))
    (b : Bool) (v : V) (t : Option X) :
    (opening (Z:=Z) S (fs b)).branch (keep (openingMark (Z:=Z) S fs) v) t =
      (opening (Z:=Z) S []).branch (keep (openingMark (Z:=Z) S fs) v) t := by
  change changeDB (maskDB (fun d => t = openingLabel S (fs b) d) (keep (openingMark S fs) v)) =
    changeDB (maskDB (fun d => t = extraction S d) (keep (openingMark S fs) v))
  apply congrArg (fun o : V => changeDB o)
  ext ⟨z,d⟩
  by_cases hit : ∃ b, openingLabel S (fs b) d ≠ extraction S d
  · have mark : (z,d) ∈ openingMark (Z:=Z) S fs := Finset.mem_filter.mpr ⟨Finset.mem_univ _,hit⟩
    simp [maskDB_at,keep,mark]
  · have eq : openingLabel S (fs b) d = extraction S d := by
      by_contra ne; exact hit ⟨b,ne⟩
    simp only [maskDB_at,eq]

def openingLocal (S : X → Finset Y) (fs : Bool → List (X × Y)) : Local B :=
  pointLocal (openingMark S fs) (opening (Z:=Z) S []) (fun b => opening S (fs b))
    (fun b => opening_total S (fs b)) (opening_agree_keep S fs)

theorem openingLocal_mass (S : X → Finset Y) (fs : Bool → List (X × Y)) (v : V) :
    (openingLocal (Z:=Z) S fs).mass v =
      ∑ q : B, if ∃ b, openingLabel S (fs b) q.2 ≠ extraction S q.2 then ‖v q‖^2 else 0 := by
  change (∑ _ : Unit, acceptMass (openingMark (Z:=Z) S fs) v) = _
  simp [acceptMass,openingMark,Finset.sum_filter]

private theorem post_energy (xs : List (X × Y)) (L : DB X Y → K) (o : V) :
    (∑ k, ‖(frames xs).symm (changeDB ((label (Z:=Z) L).branch
      (changeDB (frames xs (changeDB o))) k))‖^2) = ‖o‖^2 := by
  let w : V := changeDB (frames xs (changeDB o))
  calc
    _ = ∑ k, ‖(label (Z:=Z) L).branch w k‖^2 := by
      apply Finset.sum_congr rfl
      intro k _
      exact congrArg (fun q : ℝ => q^2) ((frames_symm_norm xs _).trans (change_norm _))
    _ = ‖w‖^2 := label_total L w
    _ = ‖o‖^2 := congrArg (fun q : ℝ => q^2)
      ((change_norm _).trans ((frames_norm xs _).trans (change_norm _)))

private def post (xs : List (X × Y)) (L : DB X Y → K) : Instrument B K where
  branch o k :=
    (frames xs).symm (changeDB ((label (Z:=Z) L).branch (changeDB (frames xs (changeDB o))) k))
  sub u v k := by
    simp only [change_sub_ket,LinearIsometryEquiv.map_sub,(label (Z:=Z) L).sub]
  bound o := (post_energy xs L o).le

private theorem post_total (xs : List (X × Y)) (L : DB X Y → K) : (post (Z:=Z) xs L).Total :=
  post_energy xs L

private theorem post_off (xs : List (X × Y)) (L : DB X Y → K)
    (indep : ∀ e ∈ xs, ∀ d d', (∀ a ≠ e.1, d a = d' a) → L d = L d') (o : V) (k : K) :
    (post (Z:=Z) xs L).branch o k = changeDB ((label (Z:=Z) L).branch o k) := by
  let Q := fun d => k = L d
  have off : ∀ e ∈ xs, away e.1 Q := by
    intro e he d d' same
    simp only [Q,indep e he d d' same]
  change (frames xs).symm (changeDB (maskDB Q (changeDB (frames xs (changeDB o))))) = _
  rw [←ordinary_frames_mask xs Q off o,change_twice_ket,LinearIsometryEquiv.symm_apply_apply] ; rfl

/-- Reply cut in the ordinary basis. A selected installed G address is
charged even when the tag is disjoint. Otherwise the exact typed F input
is checked; there is no measurement of a raw address or table. -/
def replyMark (L : DB X Y → A) (patch : Finset A) (cover : List (X × Y))
    (t : Option X) : Finset B :=
  if ∃ e ∈ cover, t = some e.1 then Finset.univ
  else Finset.univ.filter fun q : B => L q.2 ∈ patch

private theorem post_agree_keep (L : DB X Y → A) (F : Bool → A → K) (H : A → K)
    (patch : Finset A) (agree : ∀ b a, a ∉ patch → F b a = H a)
    (fs : Bool → List (X × Y)) (cover : List (X × Y)) (covered : ∀ b e, e ∈ fs b → e ∈ cover)
    (t : Option X) (indep : ∀ a, t ≠ some a → ∀ d d', (∀ j ≠ a, d j = d' j) → L d = L d')
    (b : Bool) (v : V) (k : K) :
    (post (Z:=Z) (fs b) (fun d => F b (L d))).branch (keep (replyMark L patch cover t) v) k =
    (post (Z:=Z) [] (fun d => H (L d))).branch (keep (replyMark L patch cover t) v) k := by
  by_cases hit : ∃ e ∈ cover, t = some e.1
  · have zero : keep (replyMark (Z:=Z) L patch cover t) v = 0 := by
      ext ⟨z,d⟩
      simp [replyMark,hit,keep]
    rw [zero]
    have allZero (p : Instrument B K) : p.branch (0 : V) k = 0 := by
      simpa only [sub_self] using (p.sub (0 : V) 0 k)
    rw [allZero,allZero]
  · rw [post_off _ _ (fun e he d d' eq => congrArg (F b)
      (indep e.1 (fun h => hit ⟨e,covered b e he,h⟩) d d' eq)),
      post_off [] _ (by simp)]
    apply congrArg (fun o : V => changeDB o)
    ext ⟨z,d⟩
    by_cases h : L d ∈ patch
    · simp [label,maskDB_at,keep,replyMark,hit,h]
    · simp [label,maskDB_at,agree b (L d) h]

def replyLocal (L : DB X Y → A) (F : Bool → A → K) (H : A → K)
    (patch : Finset A) (agree : ∀ b a, a ∉ patch → F b a = H a)
    (fs : Bool → List (X × Y)) (cover : List (X × Y)) (covered : ∀ b e, e ∈ fs b → e ∈ cover)
    (t : Option X) (indep : ∀ a, t ≠ some a → ∀ d d', (∀ j ≠ a, d j = d' j) → L d = L d') : Local B :=
  pointLocal (replyMark L patch cover t) (post (Z:=Z) [] (fun d => H (L d)))
    (fun b => post (fs b) (fun d => F b (L d)))
    (fun b => post_total (fs b) _) (post_agree_keep L F H patch agree fs cover covered t indep)

/-- The reply cut made after opening is evaluated on the ordinary state
handed to this occurrence, not the input to the compressed extractor. -/
theorem replyLocal_mass (L : DB X Y → A) (F : Bool → A → K) (H : A → K)
    (patch : Finset A) (agree : ∀ b a, a ∉ patch → F b a = H a)
    (fs : Bool → List (X × Y)) (cover : List (X × Y)) (covered : ∀ b e, e ∈ fs b → e ∈ cover)
    (t : Option X) (indep : ∀ a, t ≠ some a → ∀ d d', (∀ j ≠ a, d j = d' j) → L d = L d') (o : V) :
    (replyLocal (Z:=Z) L F H patch agree fs cover covered t indep).mass o =
      if ∃ e ∈ cover, t = some e.1 then ‖o‖^2
      else ∑ q : B, if L q.2 ∈ patch then ‖o q‖^2 else 0 := by
  change (∑ _ : Unit, acceptMass (replyMark (Z:=Z) L patch cover t) o) = _
  by_cases hit : ∃ e ∈ cover, t = some e.1
  · simp [acceptMass,replyMark,hit,PiLp.norm_sq_eq_of_L2 (fun _ : B => ℂ)]
  · simp [acceptMass,replyMark,hit,Finset.sum_filter]

private theorem pointLocal_conserves {O : Type} [Fintype O] (mark : Finset B)
    (finish : Instrument B O) (finishTotal : finish.Total)
    (world : Bool → Instrument B O) (tot : ∀ b, (world b).Total)
    (same : ∀ b v k, (world b).branch (keep mark v) k = finish.branch (keep mark v) k) (v : V) :
    let a := pointLocal (Z:=Z) mark finish world tot same
    a.mass v + (∑ o, ‖a.miss v o‖^2) = ‖v‖^2 :=
  (pointReference mark finish).miss_conserves (pointReference_total mark finish finishTotal) v

/-- Two marked local stages, with a basis change in between. Both worlds
always execute their actual maps, even on branches that the analysis drops.
Only the shifted public key `k`, not either private record, reaches `next`. -/
def node (S : X → Finset Y) (L : Option X → DB X Y → A)
    (F : Bool → A → K) (H : A → K) (patch : Finset A)
    (agree : ∀ b a, a ∉ patch → F b a = H a)
    (fs : Bool → List (X × Y)) (cover : List (X × Y)) (covered : ∀ b e, e ∈ fs b → e ∈ cover)
    (indep : ∀ t a, t ≠ some a → ∀ d d', (∀ j ≠ a, d j = d' j) → L t d = L t d')
    (next : K → QuantumParallel.Shared.Transport.Tree B) : QuantumParallel.Shared.Transport.Tree B :=
  .node (openingLocal S fs) fun i =>
    .node (replyLocal (L i.2) F H patch agree fs cover covered i.2 (indep i.2)) fun k => next k.2

open QuantumParallel.Shared.Transport (score Fits Conserves publicCost decapCost)

/-- Exact continuation score for the *native* measured simulator with
arbitrary installed frames. No safety premise is needed. -/
theorem node_score (S : X → Finset Y) (L : Option X → DB X Y → A)
    (F : Bool → A → K) (H : A → K) (patch : Finset A)
    (agree : ∀ b a, a ∉ patch → F b a = H a)
    (fs : Bool → List (X × Y)) (cover : List (X × Y)) (covered : ∀ b e, e ∈ fs b → e ∈ cover)
    (indep : ∀ t a, t ≠ some a → ∀ d d', (∀ j ≠ a, d j = d' j) → L t d = L t d')
    (next : K → QuantumParallel.Shared.Transport.Tree B) (b : Bool) (v : V) :
    score b (node S L F H patch agree fs cover covered indep next) v =
      ∑ t : Option X, ∑ k : K, score b (next k)
        ((frames (fs b)).symm (nativeBranch S (fun j d => F b (L j d)) (frames (fs b) v) t k)) := by
  rw [node,score]
  change (∑ e : Unit × Option X, score b
    (.node (replyLocal (L e.2) F H patch agree fs cover covered e.2 (indep e.2)) (fun k => next k.2))
    ((opening (Z:=Z) S (fs b)).branch v e.2)) = _
  rw [Fintype.sum_prod_type]
  simp only [Fintype.sum_unique]
  apply Finset.sum_congr rfl
  intro t _
  rw [score]
  change (∑ e : Unit × K, score b (next e.2)
    ((post (Z:=Z) (fs b) (fun d => F b (L t d))).branch ((opening (Z:=Z) S (fs b)).branch v t) e.2)) = _
  rw [Fintype.sum_prod_type]
  simp only [Fintype.sum_unique]
  apply Finset.sum_congr rfl
  intro k _
  change score b (next k) ((frames (fs b)).symm (changeDB ((label (Z:=Z) (fun d => F b (L t d))).branch
    (changeDB (frames (fs b) (changeDB ((opening (Z:=Z) S (fs b)).branch v t)))) k))) = _
  rw [opening_native, nativeBranch]

/-- The generic transport budget charges two decapsulation microsteps and
no public layer for one logical decapsulation. This factor is explicit. -/
theorem node_fits (S : X → Finset Y) (L : Option X → DB X Y → A)
    (F : Bool → A → K) (H : A → K) (patch : Finset A)
    (agree : ∀ b a, a ∉ patch → F b a = H a)
    (fs : Bool → List (X × Y)) (cover : List (X × Y)) (covered : ∀ b e, e ∈ fs b → e ∈ cover)
    (indep : ∀ t a, t ≠ some a → ∀ d d', (∀ j ≠ a, d j = d' j) → L t d = L t d')
    (next : K → QuantumParallel.Shared.Transport.Tree B) (D d : ℕ) (hnext : ∀ k, Fits (next k) D d) :
    Fits (node S L F H patch agree fs cover covered indep next) D (d+2) := by
  refine ⟨Nat.zero_le _, by change 1 ≤ d+2; omega, fun i => ?_⟩
  refine ⟨Nat.zero_le _, by change 1 ≤ d+2-1; omega, fun k => ?_⟩
  change Fits (next k.2) D (d+2-1-1)
  rw [show d+2-1-1 = d by omega]
  exact hnext k.2

/-- No mass disappears except the two displayed reference cuts. -/
theorem node_conserves (S : X → Finset Y) (L : Option X → DB X Y → A)
    (F : Bool → A → K) (H : A → K) (patch : Finset A)
    (agree : ∀ b a, a ∉ patch → F b a = H a)
    (fs : Bool → List (X × Y)) (cover : List (X × Y)) (covered : ∀ b e, e ∈ fs b → e ∈ cover)
    (indep : ∀ t a, t ≠ some a → ∀ d d', (∀ j ≠ a, d j = d' j) → L t d = L t d')
    (next : K → QuantumParallel.Shared.Transport.Tree B) (hnext : ∀ k, Conserves (next k)) :
    Conserves (node S L F H patch agree fs cover covered indep next) := by
  refine ⟨fun v => pointLocal_conserves _ _ (opening_total S []) _ _ _ v, ?_⟩
  intro i
  exact ⟨fun o => pointLocal_conserves _ _ (post_total [] _) _ _ _ o, fun k => hnext k.2⟩

end Local

section Single
variable {X Y Z K : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y]
    [Fintype Z] [Fintype K]
local notation "B" => Z × DB X Y
local notation "V" => Ket X Y Z
open QuantumParallel.Shared.Transport (score Fits Conserves publicCost decapCost)

/-- With no possible F disagreement, the two G events can be merged into a
single compressed-basis cut: extractor mismatch, or selection of an installed
G address by the reference extractor. The union is measured exactly once. -/
def singleMark (S : X → Finset Y) (fs : Bool → List (X × Y)) (cover : List (X × Y)) : Finset B :=
  Finset.univ.filter fun q : B =>
    (∃ b, openingLabel S (fs b) q.2 ≠ extraction S q.2) ∨
    (∃ e ∈ cover, extraction S q.2 = some e.1)

private theorem single_open_eq (S : X → Finset Y) (fs : Bool → List (X × Y))
    (cover : List (X × Y)) (b : Bool) (v : V) (t : Option X) :
    (opening (Z:=Z) S (fs b)).branch (keep (singleMark S fs cover) v) t =
      (opening (Z:=Z) S []).branch (keep (singleMark S fs cover) v) t := by
  change changeDB (maskDB (fun d => t = openingLabel S (fs b) d) (keep (singleMark S fs cover) v)) =
    changeDB (maskDB (fun d => t = extraction S d) (keep (singleMark S fs cover) v))
  apply congrArg (fun o : V => changeDB o)
  ext ⟨z,d⟩
  by_cases hit : ∃ b, openingLabel S (fs b) d ≠ extraction S d
  · have mark : (z,d) ∈ singleMark (Z:=Z) S fs cover :=
      Finset.mem_filter.mpr ⟨Finset.mem_univ _,Or.inl hit⟩
    simp [maskDB_at,keep,mark]
  · have eq : openingLabel S (fs b) d = extraction S d := by
      by_contra ne; exact hit ⟨b,ne⟩
    simp only [maskDB_at,eq]

private theorem single_open_zero (S : X → Finset Y) (fs : Bool → List (X × Y))
    (cover : List (X × Y)) (v : V) (t : Option X) (hit : ∃ e ∈ cover, t = some e.1) :
    (opening (Z:=Z) S []).branch (keep (singleMark S fs cover) v) t = 0 := by
  change changeDB (maskDB (fun d => t = extraction S d) (keep (singleMark S fs cover) v)) = 0
  have zero : maskDB (fun d => t = extraction S d) (keep (singleMark S fs cover) v) = 0 := by
    ext ⟨z,d⟩
    by_cases h : t = extraction S d
    · have mark : (z,d) ∈ singleMark S fs cover := by
        rcases hit with ⟨e,he,e'⟩
        simp only [singleMark,Finset.mem_filter,Finset.mem_univ,true_and]
        exact Or.inr ⟨e,he,h.symm.trans e'⟩
      simp [maskDB_at,h,keep,mark]
    · simp [maskDB_at,h]
  rw [zero]
  simpa only [sub_self] using (change_sub_ket (0 : V) 0)

private def finishOne (S : X → Finset Y) (L : Option X → DB X Y → K) (xs : List (X × Y)) :
    Instrument B (Option X × K) := (opening (Z:=Z) S xs).comp (fun t => post xs (L t))

private theorem finishOne_total (S : X → Finset Y) (L : Option X → DB X Y → K)
    (xs : List (X × Y)) : (finishOne (Z:=Z) S L xs).Total :=
  Instrument.comp_total _ _ (opening_total S xs) (fun t => post_total xs (L t))

private theorem finishOne_keep (S : X → Finset Y) (L : Bool → Option X → DB X Y → K)
    (H : Option X → DB X Y → K) (agree : ∀ b t d, L b t d = H t d)
    (fs : Bool → List (X × Y)) (cover : List (X × Y)) (covered : ∀ b e, e ∈ fs b → e ∈ cover)
    (indep : ∀ t a, t ≠ some a → ∀ d d', (∀ j ≠ a, d j = d' j) → H t d = H t d')
    (b : Bool) (v : V) (q : Option X × K) :
    (finishOne (Z:=Z) S (L b) (fs b)).branch (keep (singleMark S fs cover) v) q =
      (finishOne (Z:=Z) S H []).branch (keep (singleMark S fs cover) v) q := by
  obtain ⟨t,k⟩ := q
  change (post (Z:=Z) (fs b) (L b t)).branch
    ((opening (Z:=Z) S (fs b)).branch (keep (singleMark S fs cover) v) t) k =
    (post (Z:=Z) [] (H t)).branch ((opening (Z:=Z) S []).branch (keep (singleMark S fs cover) v) t) k
  rw [single_open_eq S fs cover b v t]
  by_cases hit : ∃ e ∈ cover, t = some e.1
  · rw [single_open_zero S fs cover v t hit]
    have zero (p : Instrument B K) : p.branch (0 : V) k = 0 := by
      simpa only [sub_self] using (p.sub (0 : V) 0 k)
    rw [zero,zero]
  · have same : L b t = H t := funext (agree b t)
    rw [same,post_off _ _ (fun e he => indep t e.1 (fun h => hit ⟨e,covered b e he,h⟩)),
      post_off [] _ (by simp)]

def singleLocal (S : X → Finset Y) (L : Bool → Option X → DB X Y → K)
    (H : Option X → DB X Y → K) (agree : ∀ b t d, L b t d = H t d)
    (fs : Bool → List (X × Y)) (cover : List (X × Y)) (covered : ∀ b e, e ∈ fs b → e ∈ cover)
    (indep : ∀ t a, t ≠ some a → ∀ d d', (∀ j ≠ a, d j = d' j) → H t d = H t d') : Local B :=
  pointLocal (singleMark S fs cover) (finishOne (Z:=Z) S H []) (fun b => finishOne S (L b) (fs b))
    (fun b => finishOne_total S (L b) (fs b)) (finishOne_keep S L H agree fs cover covered indep)

theorem singleLocal_mass (S : X → Finset Y) (L : Bool → Option X → DB X Y → K)
    (H : Option X → DB X Y → K) (agree : ∀ b t d, L b t d = H t d)
    (fs : Bool → List (X × Y)) (cover : List (X × Y)) (covered : ∀ b e, e ∈ fs b → e ∈ cover)
    (indep : ∀ t a, t ≠ some a → ∀ d d', (∀ j ≠ a, d j = d' j) → H t d = H t d') (v : V) :
    (singleLocal (Z:=Z) S L H agree fs cover covered indep).mass v =
      ∑ q : B, if (∃ b, openingLabel S (fs b) q.2 ≠ extraction S q.2) ∨
        (∃ e ∈ cover, extraction S q.2 = some e.1) then ‖v q‖^2 else 0 := by
  change (∑ _ : Unit, acceptMass (singleMark (Z:=Z) S fs cover) v) = _
  simp [acceptMass,singleMark,Finset.sum_filter]

def singleNode (S : X → Finset Y) (L : Bool → Option X → DB X Y → K)
    (H : Option X → DB X Y → K) (agree : ∀ b t d, L b t d = H t d)
    (fs : Bool → List (X × Y)) (cover : List (X × Y)) (covered : ∀ b e, e ∈ fs b → e ∈ cover)
    (indep : ∀ t a, t ≠ some a → ∀ d d', (∀ j ≠ a, d j = d' j) → H t d = H t d')
    (next : K → QuantumParallel.Shared.Transport.Tree B) : QuantumParallel.Shared.Transport.Tree B :=
  .node (singleLocal S L H agree fs cover covered indep) (fun e => next e.2.2)

theorem singleNode_score (S : X → Finset Y) (L : Bool → Option X → DB X Y → K)
    (H : Option X → DB X Y → K) (agree : ∀ b t d, L b t d = H t d)
    (fs : Bool → List (X × Y)) (cover : List (X × Y)) (covered : ∀ b e, e ∈ fs b → e ∈ cover)
    (indep : ∀ t a, t ≠ some a → ∀ d d', (∀ j ≠ a, d j = d' j) → H t d = H t d')
    (next : K → QuantumParallel.Shared.Transport.Tree B) (b : Bool) (v : V) :
    score b (singleNode S L H agree fs cover covered indep next) v =
      ∑ t : Option X, ∑ k : K, score b (next k)
        ((frames (fs b)).symm (nativeBranch S (L b) (frames (fs b) v) t k)) := by
  rw [singleNode,score]
  change (∑ e : Unit × (Option X × K), score b (next e.2.2)
      ((finishOne (Z:=Z) S (L b) (fs b)).branch v e.2)) = _
  rw [Fintype.sum_prod_type]
  simp only [Fintype.sum_unique]
  rw [Fintype.sum_prod_type]
  apply Finset.sum_congr rfl
  intro t _
  apply Finset.sum_congr rfl
  intro k _
  change score b (next k) ((frames (fs b)).symm (changeDB ((label (Z:=Z) (L b t)).branch
    (changeDB (frames (fs b) (changeDB ((opening (Z:=Z) S (fs b)).branch v t)))) k))) = _
  rw [opening_native,nativeBranch]

theorem singleNode_fits (S : X → Finset Y) (L : Bool → Option X → DB X Y → K)
    (H : Option X → DB X Y → K) (agree : ∀ b t d, L b t d = H t d)
    (fs : Bool → List (X × Y)) (cover : List (X × Y)) (covered : ∀ b e, e ∈ fs b → e ∈ cover)
    (indep : ∀ t a, t ≠ some a → ∀ d d', (∀ j ≠ a, d j = d' j) → H t d = H t d')
    (next : K → QuantumParallel.Shared.Transport.Tree B) (D d : ℕ) (hnext : ∀ k, Fits (next k) D d) :
    Fits (singleNode S L H agree fs cover covered indep next) D (d+1) := by
  refine ⟨Nat.zero_le _, by change 1 ≤ d+1; omega, fun e => ?_⟩
  change Fits (next e.2.2) D (d+1-1)
  rw [show d+1-1 = d by omega]
  exact hnext e.2.2

theorem singleNode_conserves (S : X → Finset Y) (L : Bool → Option X → DB X Y → K)
    (H : Option X → DB X Y → K) (agree : ∀ b t d, L b t d = H t d)
    (fs : Bool → List (X × Y)) (cover : List (X × Y)) (covered : ∀ b e, e ∈ fs b → e ∈ cover)
    (indep : ∀ t a, t ≠ some a → ∀ d d', (∀ j ≠ a, d j = d' j) → H t d = H t d')
    (next : K → QuantumParallel.Shared.Transport.Tree B) (hnext : ∀ k, Conserves (next k)) :
    Conserves (singleNode S L H agree fs cover covered indep next) :=
  ⟨fun v => pointLocal_conserves _ _ (finishOne_total S H []) _ _ _ v, fun e => hnext e.2.2⟩

end Single

section TaggedLocal
variable {PK SK M C Salt R K Z : Type} [Fintype R] [Nonempty R] [LinearOrder (GAddr M Salt)]
    [Fintype (GAddr M Salt)] [Fintype Z] [Fintype K] [DecidableEq C] [DecidableEq Salt]
local notation "X" => GAddr M Salt
local notation "B" => Z × DB X R

private theorem simInput_indep (P : STU.Base PK SK C M R) (r : Request PK M C Salt)
    (t : Option X) (a : X) (off : t ≠ some a) (d d' : DB X R)
    (same : ∀ j ≠ a, d j = d' j) : simInput P r t d = simInput P r t d' := by
  cases t with
  | none => rfl
  | some j =>
    have ne : j ≠ a := fun h => off (congrArg some h)
    simp only [simInput,selected,Option.bind_some,same j ne]

/-- The generic local constructor instantiated with the typed tagged ST/U
request, in aligned compressed coordinates on both external edges. -/
def taggedNode (P : STU.Base PK SK C M R) (r : Request PK M C Salt)
    (F : Bool → FAddr PK M C Salt → K) (H : FAddr PK M C Salt → K)
    (patch : Finset (FAddr PK M C Salt)) (agree : ∀ b a, a ∉ patch → F b a = H a)
    (fs : Bool → List (X × R)) (cover : List (X × R)) (covered : ∀ b e, e ∈ fs b → e ∈ cover)
    (next : K → QuantumParallel.Shared.Transport.Tree B) : QuantumParallel.Shared.Transport.Tree B :=
  node (fiber P r) (simInput P r) F H patch agree fs cover covered (simInput_indep P r) next

/-- A legal F patch contributes no mass to the ordinary-coordinate cutoff.
The selected-installed-G case is still charged, even for other-user tags. -/
theorem legal_reply_mass (P : STU.Base PK SK C M R) (r : Request PK M C Salt)
    (F : Bool → FAddr PK M C Salt → K) (H : FAddr PK M C Salt → K)
    (patch : Finset (FAddr PK M C Salt)) (agree : ∀ b a, a ∉ patch → F b a = H a)
    (legal : ∀ a ∈ patch, r.pk ≠ a.1 ∨ r.ctx ≠ a.2.2)
    (fs : Bool → List (X × R)) (cover : List (X × R)) (covered : ∀ b e, e ∈ fs b → e ∈ cover)
    (t : Option X) (o : Ket X R Z) :
    (replyLocal (simInput P r t) F H patch agree fs cover covered t (simInput_indep P r t)).mass o =
      if ∃ e ∈ cover, t = some e.1 then ‖o‖^2 else 0 := by
  rw [replyLocal_mass]
  have off (d : DB X R) : simInput P r t d ∉ patch := fun hp =>
    simInput_ne P r t d _ (legal _ hp) rfl
  simp only [off,ite_false,Finset.sum_const_zero]

private theorem legal_agree (P : STU.Base PK SK C M R) (r : Request PK M C Salt)
    (F : Bool → FAddr PK M C Salt → K) (H : FAddr PK M C Salt → K)
    (patch : Finset (FAddr PK M C Salt)) (agree : ∀ b a, a ∉ patch → F b a = H a)
    (legal : ∀ a ∈ patch, r.pk ≠ a.1 ∨ r.ctx ≠ a.2.2) (b : Bool) (t : Option X) (d : DB X R) :
    F b (simInput P r t d) = H (simInput P r t d) :=
  agree b _ (fun hp => simInput_ne P r t d _ (legal _ hp) rfl)

/-- One charged decapsulation for the legal tagged case. The F patch is
proved irrelevant, but live G effects are kept in the actual world maps
and charged by `singleMark` in the reference experiment. -/
def legalNode (P : STU.Base PK SK C M R) (r : Request PK M C Salt)
    (F : Bool → FAddr PK M C Salt → K) (H : FAddr PK M C Salt → K)
    (patch : Finset (FAddr PK M C Salt)) (agree : ∀ b a, a ∉ patch → F b a = H a)
    (legal : ∀ a ∈ patch, r.pk ≠ a.1 ∨ r.ctx ≠ a.2.2)
    (fs : Bool → List (X × R)) (cover : List (X × R)) (covered : ∀ b e, e ∈ fs b → e ∈ cover)
    (next : K → QuantumParallel.Shared.Transport.Tree B) : QuantumParallel.Shared.Transport.Tree B :=
  singleNode (fiber P r) (fun b t d => F b (simInput P r t d)) (fun t d => H (simInput P r t d))
    (legal_agree P r F H patch agree legal) fs cover covered
    (fun t a off d d' same => congrArg H (simInput_indep P r t a off d d' same)) next

open QuantumParallel.Shared.Transport (score Fits Conserves)

/-- This score sums out the extractor and runs the public continuation
only on the visible keys of the actual framed simulator. -/
theorem legalNode_score (P : STU.Base PK SK C M R) (r : Request PK M C Salt)
    (F : Bool → FAddr PK M C Salt → K) (H : FAddr PK M C Salt → K)
    (patch : Finset (FAddr PK M C Salt)) (agree : ∀ b a, a ∉ patch → F b a = H a)
    (legal : ∀ a ∈ patch, r.pk ≠ a.1 ∨ r.ctx ≠ a.2.2)
    (fs : Bool → List (X × R)) (cover : List (X × R)) (covered : ∀ b e, e ∈ fs b → e ∈ cover)
    (next : K → QuantumParallel.Shared.Transport.Tree B) (b : Bool) (v : Ket X R Z) :
    score b (legalNode P r F H patch agree legal fs cover covered next) v =
      ∑ t : Option X, ∑ k : K, score b (next k)
        ((frames (fs b)).symm (nativeBranch (fiber P r) (fun j d => F b (simInput P r j d))
          (frames (fs b) v) t k)) := by
  unfold legalNode
  exact singleNode_score _ _ _ _ _ _ _ _ _ _ _

/-- One (not two) decap charge when every programmed F input is illegal
for this request. There is no public-layer charge. -/
theorem legalNode_fits (P : STU.Base PK SK C M R) (r : Request PK M C Salt)
    (F : Bool → FAddr PK M C Salt → K) (H : FAddr PK M C Salt → K)
    (patch : Finset (FAddr PK M C Salt)) (agree : ∀ b a, a ∉ patch → F b a = H a)
    (legal : ∀ a ∈ patch, r.pk ≠ a.1 ∨ r.ctx ≠ a.2.2)
    (fs : Bool → List (X × R)) (cover : List (X × R)) (covered : ∀ b e, e ∈ fs b → e ∈ cover)
    (next : K → QuantumParallel.Shared.Transport.Tree B) (D d : ℕ) (hnext : ∀ k, Fits (next k) D d) :
    Fits (legalNode P r F H patch agree legal fs cover covered next) D (d+1) := by
  unfold legalNode
  exact singleNode_fits _ _ _ _ _ _ _ _ _ _ _ hnext

end TaggedLocal

end
end Frodo.Security.Tagged.SimReply
