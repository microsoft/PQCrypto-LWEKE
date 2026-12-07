import SecurityProofs.Quantum.AlignedDatabase
import SecurityProofs.Quantum.Figure5.MeasuredMultiProgrammed
import SecurityProofs.Quantum.Figure5.SimAddressClock
import SecurityProofs.Quantum.Figure5.BatchAddressClock
import SecurityProofs.Quantum.AddressEnumeration

/-! Mark-blind clock lowering for the finite adaptive Figure 5 controller.
This module does not import the concrete public batch or adaptive monitor.
Only the proof-side monitor takes the installed history and marked sets. -/
namespace Frodo.Security.Figure5MeasuredMulti.Parallel.FullClock
open Frodo Games Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QROM QuantumDecapInstrument.Sequence QuantumDecapInstrument.Aligned
open QuantumParallel.Shared
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] Figure5Profile.finitePub Figure5QuantumCPA.bodyFinite Figure5QuantumCPA.inputFinite
set_option linter.unusedSectionVars false
set_option maxRecDepth 8000
set_option synthInstance.maxSize 3400
set_option maxHeartbeats 650000

local instance (priority := 2100) clockDeriveEq (p : Profile) [o : LinearOrder (Derive p)] :
    DecidableEq (Derive p) := o.toDecidableEq
local instance (priority := 2000) clockDBFinite (D A : Type) [LinearOrder D] [Fintype D] [Fintype A] :
    Fintype (D → Option A) :=
  @Pi.instFintype D (fun _ => Option A) (fun a b => LinearOrder.toDecidableEq a b)
    inferInstance (fun _ => inferInstance)

abbrev Wire (p : Profile) (W : Type) (n : ℕ) := Figure5MeasuredCCA.Work p (Parallel.Work p W n)
abbrev Basis (p : Profile) (W : Type) (n : ℕ) := Wire p W n × DB (Derive p) (Pair p)

structure ClockInput (p : Profile) (u cap : ℕ) where
  pr : Ietf.Primitives
  cfg : Config p u cap
  ct : Slot u cap → Figure5MeasuredCCA.Cipher p
  out : KeyTape p u cap

/-- These are ordinary pre- and post-prepare operations, chosen independently
of the analysis tape. `prepare_eq` identifies the actual full-basis lift. -/
structure PublicOps (p : Profile) (W : Type) [Fintype W] [LinearOrder (Derive p)] (n : ℕ) where
  prepare : Layer p W n → Unitary (Basis p W n)
  prepare_eq : ∀ s, prepare s = liftWork (X:=Derive p) (Y:=Pair p) (Figure5MeasuredCCA.liftGate s.prepare)
  ordinary : Layer p W n → G₁ p → F p → Unitary (Basis p W n)

/-- No field of this proof-side input is needed to build the ordinary clock. -/
structure Analysis {p : Profile} {u cap : ℕ} (O : ClockInput p u cap) where
  mD : Finset (Derive p)
  mF : Finset (Final p)
  installed : Slot u cap → Derive p × Pair p
  installed_mark : ∀ i, (installed i).1 ∈ mD
  worlds : Bool → F p
  off : ∀ b a, a ∉ mF → worlds b a = O.cfg.f a

variable {p : Profile} {W : Type} [Fintype W] [LinearOrder (Derive p)] {n u cap : ℕ}
local notation "B" => Basis p W n
local notation "V" => IssuanceState p (Parallel.Work p W n)
local notation "L" => Wire p W n
open Figure5MeasuredCCA (liftGate visibleEvent request rawFinal)

def Analysis.marks {O : ClockInput p u cap} (a : Analysis O) : Finset (Addr p) :=
  Figure5BatchAddressClock.typedMarks a.mD a.mF

def Analysis.raw {O : ClockInput p u cap} (a : Analysis O) : Finset (List Bool) :=
  a.mF.image (fun x => serialized p (.inr (.inr x)))

def Analysis.frames {O : ClockInput p u cap} (a : Analysis O) (xs : List (Slot u cap)) :
    List (Derive p × Pair p) := xs.map a.installed

theorem Analysis.installed_covered {O : ClockInput p u cap} (a : Analysis O) (xs : List (Slot u cap)) :
    ∀ e ∈ a.frames xs, (Sum.inr (Sum.inl e.1) : Addr p) ∈ a.marks := by
  intro e mem
  obtain ⟨i,_,rfl⟩ := List.mem_map.mp mem
  exact (Figure5BatchAddressClock.mem_tagDeriv ..).mpr (a.installed_mark i)

theorem Analysis.raw_covered {O : ClockInput p u cap} (a : Analysis O) :
    a.raw ⊆ a.marks.image (serialized p) := by
  intro q mem
  obtain ⟨x,hx,rfl⟩ := Finset.mem_image.mp mem
  exact Finset.mem_image.mpr ⟨.inr (.inr x),(Figure5BatchAddressClock.mem_tagFinal ..).mpr hx,rfl⟩

theorem Analysis.offRaw {O : ClockInput p u cap} (a : Analysis O) (b : Bool) (x : List Bool) (h : x ∉ a.raw) :
    rawFinal p (a.worlds b) x = rawFinal p O.cfg.f x := by
  unfold rawFinal Function.extend
  split
  next hpre =>
    apply a.off b hpre.choose
    intro hmem
    exact h (Finset.mem_image.mpr ⟨hpre.choose,hmem,hpre.choose_spec⟩)
  next => rfl

def publicStage (ops : PublicOps p W n) (O : ClockInput p u cap) (s : Layer p W n) :
    AddressClock.Stage B (Addr p) :=
  Figure5BatchAddressClock.wireStage (ops.prepare s) (ops.ordinary s O.cfg.g O.cfg.f)
    s.active.toList (fun x : B => x.1)

/-- Only the public local monitor is abstracted. Both the ordinary outgoing
map and its marked mass factor at the same prepared state tested by the
clock. No global score identity is assumed. -/
structure BatchWitness (ops : PublicOps p W n) {O : ClockInput p u cap} (a : Analysis O) where
  node : Layer p W n → List (Slot u cap) → Transport.Local B
  index : ∀ s xs, Unit × Unit ≃ (node s xs).Out
  ordinary_eq : ∀ s xs v, (node s xs).ordinary v (index s xs ((),())) =
    ops.ordinary s O.cfg.g O.cfg.f (ops.prepare s v)
  marked : Layer p W n → List (Slot u cap) → Finset B
  mass_eq : ∀ s xs v, (node s xs).mass v = acceptMass (marked s xs) (ops.prepare s v)
  cover : ∀ s xs, marked s xs ⊆ AddressClock.unionMark a.marks ((publicStage ops O s).label ())

private def unitaryControl (U : Unitary B) : Control B where
  Outcome := Unit
  finite := inferInstance
  branch v _ := U v
  sub _ _ _ := U.map_sub ..
  total v := by simp

private def visibleControl (f : L → L) : Control B where
  Outcome := L
  finite := inferInstance
  branch := Measured.visible (X:=Derive p) (Y:=Pair p) (Z:=L) f
  sub := Measured.visible_sub (X:=Derive p) (Y:=Pair p) (Z:=L) f
  total := Measured.visible_total (X:=Derive p) (Y:=Pair p) (Z:=L) f

def decapStage (O : ClockInput p u cap) (j : Fin u) (ct : Figure5MeasuredCCA.Cipher p) :
    AddressClock.Stage B (Addr p) :=
  (SimFactor.AddressRecovery.simStage (Z:=L) O.pr (request (O.cfg.receiver j) ct) (rawFinal p O.cfg.f)).enumerate
    (spaceFinite (Derive p) (Pair p) L)

def decapLocal {O : ClockInput p u cap} (a : Analysis O) (xs : List (Slot u cap))
    (j : Fin u) (ct : Figure5MeasuredCCA.Cipher p) : Transport.Local B :=
  (SimFactor.decapLocal (Z:=L) (fun _ => a.frames xs) (a.frames xs) (fun _ _ mem => mem)
    O.pr (request (O.cfg.receiver j) ct) (fun b => rawFinal p (a.worlds b)) (rawFinal p O.cfg.f)
    a.raw a.offRaw).enumerate (spaceFinite (Derive p) (Pair p) L)

/-- No hidden tape, installed cells, or marked sets are inputs. Refusing a
same-user challenge ciphertext takes no physical address clock position. -/
def clockTree (ops : PublicOps p W n) (O : ClockInput p u cap) :
    Program p W n u → History p u cap → AddressClock.Tree B (Addr p)
  | .done E,_ => .done (visibleEvent E)
  | .abort,_ => .done ∅
  | .gate U k,h => .node (AddressClock.controlStage (unitaryControl
      (liftWork (X:=Derive p) (Y:=Pair p) (liftGate U)))) (fun _ => clockTree ops O k h)
  | .layer s k,h => .node (publicStage ops O s) (fun _ => clockTree ops O k h)
  | .observe f k,h => .node (AddressClock.controlStage (visibleControl (fun w : L => (none,f w.2))))
      (fun o => clockTree ops O (k o.2) h)
  | .challenge j k,h =>
    if room : (h.entries j).length < cap then
      let i : Slot u cap := (j,⟨(h.entries j).length,room⟩)
      clockTree ops O (k (O.ct i,O.out i)) (h.record j (O.ct i) room)
    else .done ∅
  | .decap j ct k,h =>
    if ct ∈ h.entries j then clockTree ops O (k none) h
    else .node (decapStage O j ct) (fun z => clockTree ops O (k (some z)) h)

/-- Proof-side monitor of the same finite source. Only proof-side issuance
tracks spent frames, and its simulator node is the genuine SimFactor node. -/
def monitorTree (ops : PublicOps p W n) {O : ClockInput p u cap} (a : Analysis O)
    (bt : BatchWitness ops a) : Program p W n u → History p u cap → List (Slot u cap) → Transport.Tree B
  | .done E,_,_ => .done (visibleEvent E)
  | .abort,_,_ => .done ∅
  | .gate U k,h,xs => .node (Transport.common
      (Transport.Instrument.ofUnitary (liftWork (X:=Derive p) (Y:=Pair p) (liftGate U)))
      (Transport.Instrument.ofUnitary_total _)) (fun _ => monitorTree ops a bt k h xs)
  | .layer s k,h,xs => .node (bt.node s xs) (fun _ => monitorTree ops a bt k h xs)
  | .observe f k,h,xs => .node (Transport.common
      (Transport.Instrument.ofControl (visibleControl (fun w : L => (none,f w.2))))
      (Transport.Instrument.ofControl_total _)) (fun o => monitorTree ops a bt (k o.2) h xs)
  | .challenge j k,h,xs =>
    if room : (h.entries j).length < cap then
      let i : Slot u cap := (j,⟨(h.entries j).length,room⟩)
      monitorTree ops a bt (k (O.ct i,O.out i)) (h.record j (O.ct i) room) (i::xs)
    else .done ∅
  | .decap j ct k,h,xs =>
    if ct ∈ h.entries j then monitorTree ops a bt (k none) h xs
    else .node (decapLocal (W:=W) (n:=n) a xs j ct) (fun z => monitorTree ops a bt (k (some z.2)) h xs)

private theorem clock_mono {I A : Type} [Fintype I] [Fintype A] (t : AddressClock.Tree I A) {q q' : ℕ}
    (fit : AddressClock.Fits t q) (h : q ≤ q') : AddressClock.Fits t q' := by
  induction t generalizing q q' with
  | done => trivial
  | node a t ih => exact fun x => ⟨(fit x).1.trans h,fun y => ih y ((fit x).2 y) (Nat.sub_le_sub_right h _)⟩

@[simp] theorem public_slots (ops : PublicOps p W n) (O : ClockInput p u cap) (s : Layer p W n) :
    (publicStage ops O s).slots () = 2*s.active.card := by
  have h := Figure5BatchAddressClock.batchStage_slots (ops.prepare s) (ops.ordinary s O.cfg.g O.cfg.f)
    s.active.toList (fun j (x : B) => Figure5BatchAddressClock.derivWire j x.1)
    (fun j (x : B) => Figure5BatchAddressClock.finalWire j x.1)
  exact h.trans (congrArg (2*·) (Finset.length_toList _))

/-- One G₂/F candidate pair per active lane and two reserved positions per
permitted decapsulation. Refused calls can only reduce actual clock use. -/
theorem clock_fits (ops : PublicOps p W n) (O : ClockInput p u cap) (P : Program p W n u)
    (D Q d : ℕ) (fit : Parallel.Fits P D Q d) (h : History p u cap) :
    AddressClock.Fits (clockTree ops O P h) (2*Q+2*d) := by
  induction P generalizing D Q d h with
  | done | abort => trivial
  | gate _ _ ih => exact fun _ => ⟨Nat.zero_le _,fun _ => ih D Q d fit h⟩
  | observe f k ih => exact fun _ => ⟨Nat.zero_le _,fun o => ih o.2 D Q d (fit _) h⟩
  | layer s k ih =>
    have q := fit.2.1
    simp only [clockTree,AddressClock.Fits]
    intro o
    cases o
    rw [public_slots]
    refine ⟨by omega,fun _ => ?_⟩
    rw [show 2*Q+2*d-2*s.active.card = 2*(Q-s.active.card)+2*d by omega]
    exact ih (D-1) (Q-s.active.card) d fit.2.2 h
  | challenge j k ih =>
    by_cases room : (h.entries j).length < cap
    · simp only [clockTree,dite_eq_left room]; exact ih _ D Q d (fit _) _
    · simp only [clockTree,dite_eq_right room,AddressClock.Fits]
  | decap j ct k ih =>
    have pos := fit.1
    by_cases no : ct ∈ h.entries j
    · simp only [clockTree,ite_eq_left no]
      exact clock_mono _ (ih none D Q (d-1) (fit.2 _) h) (by omega)
    · simp only [clockTree,ite_eq_right no,AddressClock.Fits]
      intro privateOut
      change 2 ≤ 2*Q+2*d ∧ ∀ k, AddressClock.Fits _ (2*Q+2*d-2)
      refine ⟨by omega,fun k => ?_⟩
      rw [show 2*Q+2*d-2 = 2*Q+2*(d-1) by omega]
      exact ih (some k) D Q (d-1) (fit.2 _) h

private def unitLeft (O : Type) : Unit × O ≃ O :=
  ⟨Prod.snd,fun x => ((),x),fun x => by cases x.1; rfl,fun _ => rfl⟩

/-- Node-by-node alignment on arbitrary incoming states. The ordinary
clock follows the same outcomes and covers the proof-side local marks. -/
theorem clock_covers (ops : PublicOps p W n) {O : ClockInput p u cap} (a : Analysis O) (bt : BatchWitness ops a)
    (P : Program p W n u) (h : History p u cap) (xs : List (Slot u cap)) :
    AddressClock.Covers a.marks (monitorTree ops a bt P h xs) (clockTree ops O P h) := by
  induction P generalizing h xs with
  | done => exact .done _ _
  | abort => exact .done _ _
  | gate U k ih =>
    exact .node (unitLeft Unit) (fun _ _ _ => rfl)
      (fun _ => Finset.sum_nonneg fun _ _ => acceptMass_nonneg ..) (fun _ _ => ih _ _)
  | observe f k ih =>
    exact .node (unitLeft L) (fun _ _ _ => rfl)
      (fun _ => Finset.sum_nonneg fun _ _ => acceptMass_nonneg ..) (fun _ o => ih o.2 _ _)
  | layer s k ih =>
    let stage := publicStage ops O s
    change AddressClock.Covers a.marks (.node (bt.node s xs) _) (.node stage _)
    refine .node (bt.index s xs) (fun v h z => ?_) (fun v => ?_) (fun _ _ => ih _ _)
    · cases h; cases z; exact bt.ordinary_eq s xs v
    · have eq : (bt.node s xs).mass v = ∑ i : Unit, acceptMass (bt.marked s xs) (stage.prep.branch v i) := by
        rw [Fintype.sum_unique]
        exact bt.mass_eq s xs v
      exact eq.le.trans (AddressClock.cover_mass a.marks stage _ (fun i => by cases i; exact bt.cover s xs) v)
  | challenge j k ih =>
    by_cases room : (h.entries j).length < cap
    · simp only [monitorTree,clockTree,dite_eq_left room]; exact ih _ _ _
    · simp only [monitorTree,clockTree,dite_eq_right room]; exact .done _ _
  | decap j ct k ih =>
    by_cases no : ct ∈ h.entries j
    · simp only [monitorTree,clockTree,ite_eq_left no]; exact ih none _ _
    · simp only [monitorTree,clockTree,ite_eq_right no]
      let r := request (O.cfg.receiver j) ct
      let stage := decapStage (W:=W) (n:=n) O j ct
      refine .node (Equiv.refl (Option (Derive p) × Field p)) (fun _ _ _ => rfl) (fun v => ?_) (fun _ z => ih (some z) _ _)
      change (∑ i : Option (Derive p), acceptMass (SimFactor.postMark (Z:=L) (a.frames xs) O.pr r a.raw i)
        (stage.prep.branch v i)) ≤ _
      apply AddressClock.cover_mass a.marks stage _ _ v
      intro t x mem
      have hm := SimFactor.AddressRecovery.postMark_subset (Z:=L) (a.frames xs) O.pr r a.raw a.marks
        (a.installed_covered xs) a.raw_covered t mem
      exact Finset.mem_filter.mpr ⟨Finset.mem_univ _,(Finset.mem_filter.mp hm).2⟩

/-- Exact generic-to-concrete clock consequence, with a single sampled stop. -/
theorem clock_recovery (ops : PublicOps p W n) {O : ClockInput p u cap} (a : Analysis O) (bt : BatchWitness ops a)
    (P : Program p W n u) (D Q d : ℕ) (fit : Parallel.Fits P D Q d) (h : History p u cap)
    (xs : List (Slot u cap)) (v : V) (unit : ‖v‖=1) (pos : 0<2*Q+2*d) :
    Transport.hit (monitorTree ops a bt P h xs) v / (4*((2*Q+2*d:ℕ):ℝ)) ≤
      ∑ x ∈ a.marks, (AddressClock.recover (clockTree ops O P h) v unit (2*Q+2*d)
        (clock_fits ops O P D Q d fit h) (some x)).toReal :=
  AddressClock.transport_recovery _ _ _ (clock_covers ops a bt P h xs) v unit _ _ pos

/-- A hidden tape can affect the mark family and all proof-side worlds, but
not the ordinary clock tree, its initial state, or the published tapes. -/
theorem family_hit_le {T : Type} [Fintype T] [Nonempty T] (ops : PublicOps p W n) (O : ClockInput p u cap)
    (a : T → Analysis O) (bt : ∀ t, BatchWitness ops (a t)) (P : Program p W n u)
    (D Q d : ℕ) (fit : Parallel.Fits P D Q d) (h : History p u cap) (xs : List (Slot u cap))
    (v : V) (unit : ‖v‖=1) (k den : ℕ) (den_pos : 0<den)
    {dcount : (x : Addr p) → DecidablePred (fun t : T => x ∈ (a t).marks)}
    (count : ∀ x, (@Finset.filter T (fun t : T => x ∈ (a t).marks) (dcount x) Finset.univ).card * den ≤
      k * Fintype.card T) :
    (∑ t, Transport.hit (monitorTree ops (a t) (bt t) P h xs) v)/(Fintype.card T:ℝ) ≤
      4*((2*Q+2*d:ℕ):ℝ)*k/den := by
  have all (x : Addr p) (dmem : DecidablePred (fun t : T => x ∈ (a t).marks)) :
      (@Finset.filter T (fun t : T => x ∈ (a t).marks) dmem Finset.univ).card * den ≤ k * Fintype.card T := by
    have e : @Finset.filter T (fun t : T => x ∈ (a t).marks) dmem Finset.univ =
        @Finset.filter T (fun t : T => x ∈ (a t).marks) (dcount x) Finset.univ := by
      ext t; simp only [Finset.mem_filter]
    rw [e]
    exact count x
  exact AddressClock.transport_family_hit_le (fun t => (a t).marks) (fun t => monitorTree ops (a t) (bt t) P h xs)
    (clockTree ops O P h) (fun t => clock_covers ops (a t) (bt t) P h xs)
    k den den_pos (fun x => all x _) v unit _ (clock_fits ops O P D Q d fit h)

end
end Frodo.Security.Figure5MeasuredMulti.Parallel.FullClock
