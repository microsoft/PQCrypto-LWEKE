import SecurityProofs.Quantum.Figure5.MeasuredMultiTape
import SecurityProofs.Quantum.JointProgramming
import SecurityProofs.Quantum.CrossUserFrame
import SecurityProofs.Quantum.Figure5.ProspectiveCollision

/-! The exact whole-table programming hop for adaptive framed Figure 5.
Both branches hand the same independently uniform candidate keys to the
controller, at the actual issuance times. The real branch programs F on the
complete family of prospective addresses, including before issuance. Public
F queries and the real extracted decapsulation both use the resulting F.
The comparison explicitly charges address collisions; it does not assume
that no cross-user request can read a programmed cell. -/
namespace Frodo.Security.Figure5MeasuredMulti
open Frodo Games Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open Figure5MixtureSecurity Figure5Expansion QuantumDecapInstrument.Sequence
open Figure5MeasuredCCA (Cipher Work publication targetAddress request)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option linter.unusedSectionVars false
set_option maxRecDepth 7000
set_option synthInstance.maxSize 3000
set_option maxHeartbeats 520000
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)] {u cap : ℕ}
local instance (priority := 2100) progDecDerive (p : Profile) [o : LinearOrder (Derive p)] : DecidableEq (Derive p) := o.toDecidableEq

abbrev CoreEntry (p : Profile) := (Field p × Salt p) × Pair p
abbrev CoreTape (p : Profile) (u cap : ℕ) := Slot u cap → CoreEntry p
abbrev KeyTape (p : Profile) (u cap : ℕ) := Slot u cap → Field p

private def packEntry (core : CoreEntry p) (z : Field p) : Entry p := ((core.1.1,core.1.2,z),core.2)
private def coreOf (e : Entry p) : CoreEntry p := ((e.1.1,e.1.2.1),e.2)

def packTape (core : CoreTape p u cap) (z : KeyTape p u cap) : FullTape p u cap := fun i => packEntry (core i) (z i)

def canonicalTape (core : CoreTape p u cap) : FullTape p u cap :=
  packTape core (fun _ => Vector.replicate p.secBytes 0)

private def splitTape : FullTape p u cap ≃ CoreTape p u cap × KeyTape p u cap where
  toFun t := (fun i => coreOf (t i), fun i => (t i).1.2.2)
  invFun w := packTape w.1 w.2
  left_inv t := by
    funext i
    change packEntry (coreOf (t i)) (t i).1.2.2 = t i
    rcases t i with ⟨⟨m,s,z⟩,y⟩
    rfl
  right_inv w := by rcases w with ⟨core,z⟩; rfl

open private Figure5MeasuredCCA.avg_pair from SecurityProofs.Quantum.Figure5.MeasuredPublic
open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private Figure5MeasuredMulti.forSlot Figure5MeasuredMulti.zeroSlot from SecurityProofs.Quantum.Figure5.MeasuredMulti

/-- Splitting off the dummy-key tape is an exact independent product law. -/
theorem mean_splitTape (K : FullTape p u cap → ℝ) :
    mean (SHAKEMatrix.flat (FullTape p u cap)) K =
    mean (SHAKEMatrix.flat (CoreTape p u cap)) (fun core =>
      mean (SHAKEMatrix.flat (KeyTape p u cap)) (fun z => K (packTape core z))) := by
  rw [←SHAKEMatrix.flat_equiv (splitTape (p:=p) (u:=u) (cap:=cap)).symm]
  simp only [PMF.map,Figure5QuantumCPA.mean_bind,Figure5QuantumCPA.mean_pure,Function.comp_apply]
  rw [Figure5MeasuredCCA.avg_pair]
  rfl

/-- Actual honest challenge ciphertexts in the fixed ideal expansion, from
core entries alone. The sampled candidate keys play no role in the body. -/
def coreCipher (pr : Ietf.Primitives) (keys : Fin u → Key p) (core : CoreTape p u cap) (i : Slot u cap) : Cipher p :=
  let r := core i
  ((pke p pr).encrypt (keys i.1).1 r.1.1 r.2.1,r.1.2)

def finalAddress (pr : Ietf.Primitives) (keys : Fin u → Key p) (core : CoreTape p u cap) (i : Slot u cap) : Final p :=
  let ct := coreCipher pr keys core i
  (ct.1,ct.2,(core i).2.2)

/-- A receiver-specific digest in a derivation cell, unlike a final cell. -/
def coreAddress (cfg : Config p u cap) (core : CoreTape p u cap) (i : Slot u cap) : Derive p :=
  slotAddress cfg i (canonicalTape core i)

/-- Ready for a tester that supplies ciphertexts. Only the next legal slot's
entry is disclosed; no front-loading of the adversary's view. -/
def fixedIssuer (c : Slot u cap → Cipher p) (z : KeyTape p u cap) : Issuer p u cap := fun i _ => (c i,z i)

/-- Agreement on the committed entries suffices for all continuations. -/
theorem tapeRun_committed (plant : Bool) (pr : Ietf.Primitives) (cfg : Config p u cap)
    (s t : FullTape p u cap) (P Q : Issuer p u cap) (same : ∀ i, P i (s i)=Q i (t i))
    (addr : ∀ i, slotAddress cfg i (s i)=slotAddress cfg i (t i)) (ans : ∀ i, (s i).2=(t i).2)
    (A : Program p Z u) (hist : History p u cap) (v : IssuanceState p Z) :
    tapeRun plant pr cfg (pureTape s) P A hist v = tapeRun plant pr cfg (pureTape t) Q A hist v := by
  induction A generalizing hist v with
  | done | abort => rfl
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => exact ih _ _
  | observe L k ih => exact Finset.sum_congr rfl fun o _ => ih o.2 _ _
  | decap j ct k ih =>
    by_cases e : ct ∈ hist.entries j
    · simp only [tapeRun,ite_eq_left e]; exact ih none _ _
    · simp only [tapeRun,ite_eq_right e]; exact Finset.sum_congr rfl fun o _ => ih (some o.2) _ _
  | challenge j k ih =>
    by_cases room : (hist.entries j).length < cap
    · simp only [tapeRun,dite_eq_left room,pureTape,Figure5QuantumCPA.mean_pure]
      let i : Slot u cap := (j,⟨(hist.entries j).length,room⟩)
      change tapeRun plant pr cfg (pureTape s) P (k (P i (s i)))
        (hist.record j (P i (s i)).1 room) (if plant then frameOrd (slotAddress cfg i (s i)) (s i).2 v else v) = _
      rw [same i,addr i,ans i]
      exact ih _ _ _
    · simp only [tapeRun,dite_eq_right room]

/-- Both taped branches have the exact Figure 5 ciphertexts. The `real`
published-key tape is an evaluation of F, and the other tape is independent. -/
theorem taped_with_issuer (plant : Bool) (pr : Ietf.Primitives) (cfg : Config p u cap)
    (core : CoreTape p u cap) (z : KeyTape p u cap) (real : Bool)
    (P : Program p Z u) (hist : History p u cap) (v : IssuanceState p Z) :
    tapeRun plant pr cfg (pureTape (packTape core z)) (actualIssuer pr cfg real) P hist v =
    tapeRun plant pr cfg (pureTape (canonicalTape core))
      (fixedIssuer (coreCipher pr cfg.keys core) (if real then cfg.f ∘ finalAddress pr cfg.keys core else z)) P hist v := by
  exact tapeRun_committed plant pr cfg (packTape core z) (canonicalTape core)
    (actualIssuer pr cfg real) (fixedIssuer (coreCipher pr cfg.keys core)
      (if real then cfg.f ∘ finalAddress pr cfg.keys core else z))
    (fun i => by cases real <;> rfl) (fun i => rfl) (fun i => rfl) P hist v

/-- The framed score conditioned on key and oracle setup and on the core
tape; `z` is the only published key tape. `plant=false` is the unframed
candidate reference and otherwise keeps all legitimate decapsulations. -/
def framedScore (plant : Bool) (pr : Ietf.Primitives) (cfg : Config p u cap) (core : CoreTape p u cap)
    (c : Slot u cap → Cipher p) (z : KeyTape p u cap) (P : Program p Z u) (hist : History p u cap)
    (v : IssuanceState p Z) : ℝ :=
  tapeRun plant pr cfg (pureTape (canonicalTape core)) (fixedIssuer c z) P hist v

/-- A genuine unframed execution with fixed public ciphertexts and
candidate keys uses neither the hidden derivation address nor the hidden
seed/prekey. It still runs the actual `.sim` with the shared ROM. -/
theorem unframed_blind (pr : Ietf.Primitives) (cfg : Config p u cap)
    (r s : CoreTape p u cap) (c : Slot u cap → Cipher p) (z : KeyTape p u cap)
    (P : Program p Z u) (h : History p u cap) (v : IssuanceState p Z) :
    framedScore false pr cfg r c z P h v = framedScore false pr cfg s c z P h v := by
  unfold framedScore
  induction P generalizing h v with
  | done | abort => rfl
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => exact ih _ _
  | observe l k ih => exact Finset.sum_congr rfl (fun o _ => ih o.2 _ _)
  | decap j ct k ih =>
    by_cases refused : ct ∈ h.entries j
    · simp only [tapeRun,ite_eq_left refused]; exact ih none _ _
    · simp only [tapeRun,ite_eq_right refused]; exact Finset.sum_congr rfl (fun o _ => ih (some o.2) _ _)
  | challenge j k ih =>
    by_cases room : (h.entries j).length < cap
    · simp only [tapeRun,dite_eq_left room,pureTape,Figure5QuantumCPA.mean_pure,Bool.false_eq_true,ite_false,fixedIssuer]
      exact ih _ _ _
    · simp only [tapeRun,dite_eq_right room]

/-- On distinct prospective final addresses, program the entire F table
exactly. No premise about public query histories or replay is used. -/
theorem conditional_program (plant : Bool) (pr : Ietf.Primitives) (cfg : Config p u cap)
    (core : CoreTape p u cap) (a : Slot u cap ↪ Final p)
    (P : Program p Z u) (hist : History p u cap) (v : IssuanceState p Z) :
    mean (SHAKEMatrix.flat (F p)) (fun f =>
      framedScore plant pr {cfg with f} core (coreCipher pr cfg.keys core) (f ∘ a) P hist v) =
    mean (SHAKEMatrix.flat (F p)) (fun f => mean (SHAKEMatrix.flat (KeyTape p u cap)) (fun z =>
      framedScore plant pr {cfg with f := QuantumJointProgramming.program a f z} core (coreCipher pr cfg.keys core) z P hist v)) :=
  QuantumJointProgramming.mean_program_enumerations (I:=Final p) (J:=Slot u cap) (Y:=Field p) a
    (fun f z => framedScore plant pr {cfg with f} core (coreCipher pr cfg.keys core) z P hist v)
    inferInstance inferInstance

/-- A pathwise record of the intended ciphertext in each spent slot. Used
only internally: the adversary is not given an ordinary full tape. -/
def HistoryContains (c : Slot u cap → Cipher p) (h : History p u cap) : Prop :=
  ∀ i, i.2.val < (h.entries i.1).length → c i ∈ h.entries i.1

theorem historyContains_empty (c : Slot u cap → Cipher p) : HistoryContains c (Hist.empty : History p u cap) := by
  intro i h
  change i.2.val < 0 at h
  omega

theorem historyContains_record (c : Slot u cap → Cipher p) (h : History p u cap)
    (ok : HistoryContains c h) (j : Fin u) (room : (h.entries j).length < cap) :
    HistoryContains c (h.record j (c (j,⟨(h.entries j).length,room⟩)) room) := by
  intro i early
  rcases i with ⟨a,l⟩
  by_cases same : a=j
  · subst a
    rw [Hist.record_self,List.length_cons] at early
    change l.val < (h.entries j).length + 1 at early
    by_cases e : l.val = (h.entries j).length
    · have fl : l=⟨(h.entries j).length,room⟩ := Fin.ext e
      subst l; rw [Hist.record_self]; exact List.mem_cons_self
    · rw [Hist.record_self]
      exact List.mem_cons_of_mem _ (ok (j,l) (by change l.val < (h.entries j).length; omega))
  · rw [Hist.record_other _ _ _ _ _ same] at early ⊢
    exact ok (a,l) early

/-- Every installed derivation value misses this permitted request's fiber
when receiver digests are injective. The other receiver may still submit the
same ciphertext; its *different digest* proves only derivation-cell safety. -/
theorem installed_answer_safe (pr : Ietf.Primitives) (cfg : Config p u cap)
    (core : CoreTape p u cap) (dig : Function.Injective (fun i => cfg.g (cfg.keys i).1))
    (h : History p u cap) (hist : HistoryContains (coreCipher pr cfg.keys core) h)
    (j : Fin u) (ct : Cipher p) (legal : ct ∉ h.entries j) (i : Slot u cap)
    (issued : i.2.val < (h.entries i.1).length) :
    (core i).2 ∉ targetFiber pr (request (cfg.receiver j) ct) (coreAddress cfg core i) := by
  let r := request (cfg.receiver j) ct
  let a := coreAddress cfg core i
  have off (h : a.1 ≠ r.digest ∨ a.2.2 ≠ ct.2) : targetFiber pr r a = ∅ :=
    CrossUserFrame.wire_fiber_empty_of_digest_salt pr r.pk r.sk r.digest r.fallback ct r.hashF a h
  by_cases user : i.1=j
  · by_cases salt : (core i).1.2=ct.2
    · have e : r.atMessage (core i).1.1 = a := by
        change (cfg.g (cfg.keys j).1,(core i).1.1,ct.2) = (cfg.g (cfg.keys i.1).1,(core i).1.1,(core i).1.2)
        rw [user,salt]
      have parse : decode r a = some (core i).1.1 := e ▸ decode_at r (core i).1.1
      intro hit
      change (core i).2 ∈ targetFiber pr r a at hit
      rw [targetFiber,QuantumExtract.decapFiber,parse] at hit
      have body : (pke p pr).encrypt (cfg.keys j).1 (core i).1.1 (core i).2.1 = ct.1 :=
        (Finset.mem_filter.mp hit).2
      have ctEq : coreCipher pr cfg.keys core i = ct := by
        change ((pke p pr).encrypt (cfg.keys i.1).1 (core i).1.1 (core i).2.1,(core i).1.2) = ct
        rw [user,body,salt]
      have logged := hist i issued
      rw [user] at logged
      exact legal (ctEq ▸ logged)
    · rw [off (Or.inr salt)]; exact Finset.notMem_empty _
  · have digest : a.1 ≠ r.digest := fun e => user (dig e)
    rw [off (Or.inl digest)]; exact Finset.notMem_empty _

section ProgrammedGame

/-- The part of the setup sampled identically in both programmed branches.
The final table field is overwritten before the controller is run. -/
def setupMean (base : Ietf.Primitives) (K : Ietf.Primitives → Config p u cap → CoreTape p u cap → ℝ) : ℝ :=
  mean (SHAKEMatrix.flat (Fin u → KeyCoins p)) fun coins =>
    mean (tableLaw p) fun T => mean (SHAKEMatrix.flat (G₁ p)) fun g =>
      let pr := primitives p base T
      let cfg := generate (cap:=cap) pr coins (fun _ _ => Figure5MeasuredMulti.zeroSlot p) g (fun _ => Vector.replicate p.secBytes 0)
      mean (SHAKEMatrix.flat (CoreTape p u cap)) fun core => K pr cfg core

private theorem setupMean_abs (base : Ietf.Primitives)
    (K L M : Ietf.Primitives → Config p u cap → CoreTape p u cap → ℝ)
    (point : ∀ pr cfg core, |K pr cfg core-L pr cfg core| ≤ M pr cfg core) :
    |setupMean base K-setupMean base L| ≤ setupMean base M := by
  unfold setupMean
  apply (mean_abs_diff _ _ _).trans; apply mean_mono _; intro coins _
  apply (mean_abs_diff _ _ _).trans; apply mean_mono _; intro T _
  apply (mean_abs_diff _ _ _).trans; apply mean_mono _; intro g _
  apply (mean_abs_diff _ _ _).trans; apply mean_mono _; intro core _
  exact point _ _ core

private def scoreInit (A : Strategy p Z u) (plant : Bool) (pr : Ietf.Primitives) (cfg : Config p u cap)
    (core : CoreTape p u cap) (f : F p) (z : KeyTape p u cap) : ℝ :=
  framedScore plant pr {cfg with f} core (coreCipher pr cfg.keys core) z (A.play cfg.pubs) Hist.empty
    (uniformTable (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) (stateFor cfg A))

private theorem scoreInit_bounds (A : Strategy p Z u) (plant : Bool) (pr : Ietf.Primitives) (cfg : Config p u cap)
    (core : CoreTape p u cap) (f : F p) (z : KeyTape p u cap) :
    0 ≤ scoreInit A plant pr cfg core f z ∧ scoreInit A plant pr cfg core f z ≤ 1 := by
  let v : IssuanceState p Z := uniformTable (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) (stateFor cfg A)
  have unit : ‖v‖=1 := (uniform_norm (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) _).trans (stateFor_norm cfg A)
  simpa only [scoreInit,framedScore,unit,one_pow] using
    tapeRun_bounds plant pr {cfg with f} (pureTape (canonicalTape core)) (fixedIssuer (coreCipher pr cfg.keys core) z)
      (A.play cfg.pubs) (Hist.empty : History p u cap) v

private def rawTapeScore (A : Strategy p Z u) (real : Bool) (pr : Ietf.Primitives) (cfg : Config p u cap)
    (core : CoreTape p u cap) : ℝ :=
  mean (SHAKEMatrix.flat (F p)) fun f => mean (SHAKEMatrix.flat (KeyTape p u cap)) fun z =>
    scoreInit A true pr cfg core f (if real then f ∘ finalAddress pr cfg.keys core else z)

private theorem tapedGame_setup (base : Ietf.Primitives) (A : Strategy p Z u) (cap : ℕ) (real : Bool) :
    tapedGame base A cap real = setupMean base (rawTapeScore (cap:=cap) A real) := by
  unfold tapedGame setupMean rawTapeScore
  apply congrArg (mean (SHAKEMatrix.flat (Fin u → KeyCoins p))); funext coins
  apply congrArg (mean (tableLaw p)); funext T
  apply congrArg (mean (SHAKEMatrix.flat (G₁ p))); funext g
  simp_rw [mean_splitTape (p:=p) (u:=u) (cap:=cap)]
  rw [Figure5MeasuredCCA.mean_switch (SHAKEMatrix.flat (F p)) (SHAKEMatrix.flat (CoreTape p u cap))]
  apply congrArg (mean (SHAKEMatrix.flat (CoreTape p u cap))); funext core
  apply congrArg (mean (SHAKEMatrix.flat (F p))); funext f
  apply congrArg (mean (SHAKEMatrix.flat (KeyTape p u cap))); funext z
  let pr := primitives p base T
  let cfg := generate (cap:=cap) pr coins (fun _ _ => Figure5MeasuredMulti.zeroSlot p) g f
  let v : IssuanceState p Z := uniformTable (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) (stateFor cfg A)
  exact taped_with_issuer true pr cfg core z real (A.play cfg.pubs) Hist.empty v

/-- The random-branch table is unchanged. The real branch patches the whole
family in one operation, and uses the unprogrammed table only on a collision.
Both return the same independent challenge-key tape. -/
def fProgram (pr : Ietf.Primitives) (cfg : Config p u cap) (core : CoreTape p u cap)
    (f : F p) (z : KeyTape p u cap) (real : Bool) : F p :=
  if real then
    if emb : Function.Injective (finalAddress pr cfg.keys core) then
      QuantumJointProgramming.program ⟨_,emb⟩ f z
    else f
  else f

private def programmedScore (A : Strategy p Z u) (real : Bool) (pr : Ietf.Primitives) (cfg : Config p u cap)
    (core : CoreTape p u cap) : ℝ :=
  mean (SHAKEMatrix.flat (F p)) fun f => mean (SHAKEMatrix.flat (KeyTape p u cap)) fun z =>
    scoreInit A true pr cfg core (fProgram pr cfg core f z real) z

def programmedGame (base : Ietf.Primitives) (A : Strategy p Z u) (cap : ℕ) (real : Bool) : ℝ :=
  setupMean base (programmedScore (cap:=cap) A real)

def finalCollision (base : Ietf.Primitives) (u cap : ℕ) : ℝ :=
  setupMean (p:=p) (u:=u) (cap:=cap) base fun pr cfg core => Figure5ProspectiveCollision.bad (finalAddress pr cfg.keys core)

private theorem score_avg01 (A : Strategy p Z u) (pr : Ietf.Primitives) (cfg : Config p u cap)
    (core : CoreTape p u cap) (table : F p → KeyTape p u cap → F p) (out : F p → KeyTape p u cap → KeyTape p u cap) :
    let s := mean (SHAKEMatrix.flat (F p)) fun f => mean (SHAKEMatrix.flat (KeyTape p u cap)) fun z =>
      scoreInit A true pr cfg core (table f z) (out f z)
    0 ≤ s ∧ s ≤ 1 := by
  intro s
  refine ⟨?_,?_⟩ <;> dsimp only [s]
  · refine (const_mean (SHAKEMatrix.flat (F p)) 0).symm.trans_le ?_
    apply mean_mono (SHAKEMatrix.flat (F p)); intro f _
    exact (const_mean (SHAKEMatrix.flat (KeyTape p u cap)) 0).symm.trans_le
      (mean_mono (SHAKEMatrix.flat (KeyTape p u cap)) fun z _ => (scoreInit_bounds ..).1)
  · apply (mean_mono _ (fun f _ => (mean_mono _ (fun z _ => (scoreInit_bounds ..).2)).trans_eq (const_mean _ _))).trans_eq
    exact const_mean _ _

private theorem point_programmed_real (A : Strategy p Z u) (pr : Ietf.Primitives) (cfg : Config p u cap)
    (core : CoreTape p u cap) :
    |rawTapeScore A true pr cfg core-programmedScore A true pr cfg core| ≤
      if Function.Injective (finalAddress pr cfg.keys core) then 0 else 1 := by
  by_cases good : Function.Injective (finalAddress pr cfg.keys core)
  · simp only [rawTapeScore,programmedScore,fProgram,ite_true,dite_eq_left good,const_mean]
    have eq := conditional_program true pr cfg core ⟨finalAddress pr cfg.keys core,good⟩
      (A.play cfg.pubs) (Hist.empty : History p u cap)
      (uniformTable (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) (stateFor cfg A))
    rw [show (mean (SHAKEMatrix.flat (F p)) (fun f => scoreInit A true pr cfg core f (f ∘ finalAddress pr cfg.keys core))) =
        (mean (SHAKEMatrix.flat (F p)) fun f => mean (SHAKEMatrix.flat (KeyTape p u cap)) fun z =>
          scoreInit A true pr cfg core (QuantumJointProgramming.program ⟨_,good⟩ f z) z) from eq]
    simp only [sub_self,abs_zero,ite_eq_left good,le_refl]
  · rw [ite_eq_right good]
    have r := score_avg01 A pr cfg core (fun f _ => f) (fun f _ => f ∘ finalAddress pr cfg.keys core)
    have s := score_avg01 A pr cfg core (fun f z => fProgram pr cfg core f z true) (fun _ z => z)
    change _ ≤ (1:ℝ)
    apply abs_le.mpr
    change 0 ≤ rawTapeScore A true pr cfg core ∧ rawTapeScore A true pr cfg core ≤ 1 at r
    change 0 ≤ programmedScore A true pr cfg core ∧ programmedScore A true pr cfg core ≤ 1 at s
    constructor <;> linarith [r.1,r.2,s.1,s.2]

theorem framed_program_real (base : Ietf.Primitives) (A : Strategy p Z u) (cap : ℕ) :
    |issuedGame true base A cap true - programmedGame base A cap true| ≤ finalCollision (p:=p) base u cap := by
  rw [framed_eq_taped,tapedGame_setup]
  apply setupMean_abs base _ _ _
  intro pr cfg core
  have h := point_programmed_real A pr cfg core
  unfold Figure5ProspectiveCollision.bad
  by_cases good : Function.Injective (finalAddress pr cfg.keys core) <;> simpa [good] using h

theorem framed_program_random (base : Ietf.Primitives) (A : Strategy p Z u) (cap : ℕ) :
    issuedGame true base A cap false = programmedGame base A cap false := by
  rw [framed_eq_taped,tapedGame_setup]
  unfold programmedGame setupMean rawTapeScore programmedScore fProgram
  simp only [Bool.false_eq_true,ite_false]

theorem fProgram_off (pr : Ietf.Primitives) (cfg : Config p u cap) (core : CoreTape p u cap)
    (f : F p) (z : KeyTape p u cap) (real : Bool) (a : Final p) (off : ∀ i, finalAddress pr cfg.keys core i ≠ a) :
    fProgram pr cfg core f z real a=f a := by
  cases real
  · rfl
  · unfold fProgram
    simp only [ite_true]
    split
    · exact QuantumJointProgramming.program_off _ _ _ _ off
    · rfl

/-- Explicit birthday charge at the real prospective final-hash addresses.
The ciphertext body can depend on the entire tape; only the independent
salt/prekey projection is used to bound collisions. -/
theorem finalCollision_bound (base : Ietf.Primitives) (u cap : ℕ) :
    finalCollision (p:=p) base u cap ≤ Figure5ProspectiveCollision.tapeBudget p u cap := by
  unfold finalCollision setupMean
  let B := Figure5ProspectiveCollision.tapeBudget p u cap
  apply (mean_mono (SHAKEMatrix.flat (Fin u → KeyCoins p)) (g:=fun _ => B) ?_).trans_eq (const_mean _ _)
  intro coins _
  apply (mean_mono (tableLaw p) (g:=fun _ => B) ?_).trans_eq (const_mean _ _)
  intro T _
  apply (mean_mono (SHAKEMatrix.flat (G₁ p)) (g:=fun _ => B) ?_).trans_eq (const_mean _ _)
  intro g _
  let pr := primitives p base T
  let cfg := generate (cap:=cap) pr coins (fun _ _ => Figure5MeasuredMulti.zeroSlot p) g (fun _ => Vector.replicate p.secBytes 0)
  change Figure5ProspectiveCollision.collisionMass (SHAKEMatrix.flat (CoreTape p u cap))
    (fun t => finalAddress pr cfg.keys t) ≤ B
  exact Figure5ProspectiveCollision.final_bound p u cap (fun t j => (coreCipher pr cfg.keys t j).1)

/-- The adaptive classical interfaces and actual parallel query layers
remain unchanged in the source. The only further real-to-programmed loss
is the explicit simultaneous final-address birthday term. -/
theorem Parallel.source_cca_bound_by_programmed {W : Type} [Fintype W] {n : ℕ}
    (base : Ietf.Primitives) (A : Parallel.Strategy p W n u) (cap D Q d : ℕ)
    (ok : ∀ pk, Parallel.Fits (A.play pk) D Q d) (w : Parallel.Work p W n) :
    |Parallel.source base A cap true - Parallel.source base A cap false| ≤
      |programmedGame base (Parallel.compileStrategy A) cap true - programmedGame base (Parallel.compileStrategy A) cap false| +
      2 * QuantumDecapInstrument.MeasuredComparison.jointBranchLoss p u (2*Q+Q+u*cap) d +
      2 * ((u*cap:ℕ):ℝ) * issueCost p (2*Q+d+u*cap) +
      Figure5ProspectiveCollision.tapeBudget p u cap := by
  let S := Parallel.compileStrategy A
  have bridge := Parallel.source_cca_bound_by_issued base A cap D Q d ok w
  have real := (framed_program_real base S cap).trans (finalCollision_bound (p:=p) base u cap)
  have rand := framed_program_random base S cap
  change _ ≤ |issuedGame true base S cap true-issuedGame true base S cap false| + _ + _ at bridge
  rw [rand] at bridge
  have tri := abs_sub_le (issuedGame true base S cap true) (programmedGame base S cap true) (programmedGame base S cap false)
  change _ ≤ |programmedGame base S cap true-programmedGame base S cap false| + _ + _ + _
  linarith only [bridge,real,tri]

end ProgrammedGame

end
end Frodo.Security.Figure5MeasuredMulti
