import SecurityProofs.Quantum.Tagged.Adaptive
import SecurityProofs.Quantum.Tagged.FinalQuery

/-! The joint miss comparison for the actual adaptive tagged CCA controller.
An honest decapsulation can inspect a marked untagged G row even if its
selected final address contains another user's public key. The reference
checks both addresses privately and continues with only a key. -/
namespace Frodo.Security.Tagged.Adaptive
open Games QROM QuantumPuncture QuantumParallel.Shared.Transport
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 7000
set_option maxHeartbeats 700000

variable {PK SK C M Salt R K W : Type} {u cap lanes w : ℕ}
variable [Fintype PK] [Fintype C] [Fintype M] [Fintype Salt] [Fintype W] [Fintype K]
variable [DecidableEq C] [DecidableEq Salt]
local notation "B" => Basis PK M C Salt W lanes w
local notation "V" => Space PK M C Salt W lanes w
local notation "T" => Program PK M C Salt K W u lanes w
local notation "H" => History C Salt u cap
local notation "AddrT" => Addr PK M C Salt
local notation "GT" => GAddr M Salt → R
local notation "FT" => FAddr PK M C Salt → K

/-- A cut covers the G address used by the secret decoder, as well as the
actual reference final address, including rejection. No address is disclosed. -/
def decapTouches (P : STU.Base PK SK C M R) (key : Key PK SK M) (ct : CT C Salt) (g : GT)
    (marks : Finset AddrT) : Prop :=
  (∃ m, P.dec key.sk ct.1 = some m ∧ (Sum.inl (m,ct.2) : AddrT) ∈ marks) ∨
  Sum.inr (decapAddr P g key ct) ∈ marks

theorem decap_off (P : STU.Base PK SK C M R) (key : Key PK SK M) (ct : CT C Salt) (g : GT) (f : FT)
    (G : Bool → GT) (F : Bool → FT) (marks : Finset AddrT)
    (offG : ∀ b a, Sum.inl a ∉ marks → G b a = g a)
    (offF : ∀ b a, Sum.inr a ∉ marks → F b a = f a) (b : Bool)
    (safe : ¬decapTouches P key ct g marks) :
    F b (decapAddr P (G b) key ct) = f (decapAddr P g key ct) := by
  rw [decapAddr_eq_of_decoded_G P (G b) g key ct (fun m dm =>
    offG b _ (fun hm => safe (Or.inl ⟨m,dm,hm⟩)))]
  exact offF b _ (fun hm => safe (Or.inr hm))

private def serviceMark (hit : Prop) : Finset Unit := if hit then {()} else ∅

private theorem serviceOff (P : STU.Base PK SK C M R) (key : Key PK SK M) (ct : CT C Salt) (g : GT) (f : FT)
    (G : Bool → GT) (F : Bool → FT) (marks : Finset AddrT)
    (offG : ∀ b a, Sum.inl a ∉ marks → G b a = g a)
    (offF : ∀ b a, Sum.inr a ∉ marks → F b a = f a) :
    ∀ b, () ∉ serviceMark (decapTouches P key ct g marks) →
      F b (decapAddr P (G b) key ct) = f (decapAddr P g key ct) := by
  intro b no
  exact decap_off P key ct g f G F marks offG offF b
    (fun yes => no (by simp [serviceMark,yes]))

private def serviceLocal (P : STU.Base PK SK C M R) (key : Key PK SK M) (ct : CT C Salt) (g : GT) (f : FT)
    (G : Bool → GT) (F : Bool → FT) (marks : Finset AddrT)
    (offG : ∀ b a, Sum.inl a ∉ marks → G b a = g a)
    (offF : ∀ b a, Sum.inr a ∉ marks → F b a = f a) : Local B :=
  QuantumTagged.finalQueryLocal (serviceMark (decapTouches P key ct g marks)) ()
    (fun _ => f (decapAddr P g key ct)) (fun b _ => F b (decapAddr P (G b) key ct))
    (serviceOff P key ct g f G F marks offG offF)

open private QuantumParallel.Controlled.branch_sub QuantumParallel.Controlled.branch_total
  from SecurityProofs.Quantum.JointMeasuredMonitor

private def measureLocal (L : B → B) : Local B :=
  let c : QuantumParallel.Shared.Control B := {
    Outcome := B, finite := inferInstance, branch := QuantumParallel.Controlled.branch L,
    sub := QuantumParallel.Controlled.branch_sub L, total := QuantumParallel.Controlled.branch_total L }
  common (Instrument.ofControl c) (Instrument.ofControl_total c)

private theorem oracle_off (e : Encoding R K w) (g : GT) (f : FT) (G : Bool → GT) (F : Bool → FT) (marks : Finset AddrT)
    (offG : ∀ b a, Sum.inl a ∉ marks → G b a = g a) (offF : ∀ b a, Sum.inr a ∉ marks → F b a = f a) (b : Bool) (a : AddrT) (no : a ∉ marks) : oracle e (G b) (F b) a = oracle e g f a := by
  cases a with
  | inl a => exact congrArg (fun x => e.g x) (offG b a no)
  | inr a => exact congrArg (fun x => e.f x) (offF b a no)

/-- The only public transport node is one complete batched layer. A refused
request consumes no monitored node; each other request uses the true decoder. -/
def jointMonitor (P : STU.Base PK SK C M R) (e : Encoding R K w) (keys : Fin u → Key PK SK M)
    (g : GT) (f : FT) (G : Bool → GT) (F : Bool → FT) (marks : Finset AddrT)
    (offG : ∀ b a, Sum.inl a ∉ marks → G b a = g a) (offF : ∀ b a, Sum.inr a ∉ marks → F b a = f a)
    (reply : Slot u cap → Reply C Salt K) : T → H → QuantumParallel.Shared.Transport.Tree B
  | .done E,_ => .done E
  | .abort,_ => .done ∅
  | .gate U t,h => .node (common (Instrument.ofUnitary U) (Instrument.ofUnitary_total U))
      (fun _ => jointMonitor P e keys g f G F marks offG offF reply t h)
  | .batch s t,h => .node (publicUnitary s.prepare
      (QuantumParallel.query s.active (oracle e g f))
      (fun b => QuantumParallel.query s.active (oracle e (G b) (F b)))
      (QuantumParallel.marked marks s.active)
      (fun b v => QuantumParallel.agree_on_miss marks s.active _ _ (oracle_off e g f G F marks offG offF b) v))
      (fun _ => jointMonitor P e keys g f G F marks offG offF reply t h)
  | .observe L t,h => .node (measureLocal L) (fun o => jointMonitor P e keys g f G F marks offG offF reply (t o) h)
  | .challenge j t,h =>
    if room : (h.entries j).length < cap then
      let a := reply (j,⟨(h.entries j).length,room⟩)
      jointMonitor P e keys g f G F marks offG offF reply (t a) (h.record j a.1 room)
    else .done ∅
  | .decap j ct t,h =>
    if ct ∈ h.entries j then jointMonitor P e keys g f G F marks offG offF reply (t none) h
    else .node (serviceLocal P (keys j) ct g f G F marks offG offF)
      (fun o => jointMonitor P e keys g f G F marks offG offF reply (t (some o.2)) h)

private theorem score_zero (b : Bool) {I : Type} [Fintype I] (t : QuantumParallel.Shared.Transport.Tree I) : score b t 0 = 0 := by
  rw [score_eq, show leaves (.world b) t (0 : State I) = 0 by
    apply norm_eq_zero.mp
    rw [world_norm,norm_zero]]
  simp [acceptMass]

/-- Exact equality: this comparison uses the genuine CCA acceptance score,
not an assumed common decapsulation simulator. -/
theorem jointMonitor_score (P : STU.Base PK SK C M R) (e : Encoding R K w) (keys : Fin u → Key PK SK M)
    (g : GT) (f : FT) (G : Bool → GT) (F : Bool → FT) (marks : Finset AddrT)
    (offG : ∀ b a, Sum.inl a ∉ marks → G b a = g a) (offF : ∀ b a, Sum.inr a ∉ marks → F b a = f a)
    (reply : Slot u cap → Reply C Salt K) (t : T) (h : H) (v : V) (b : Bool) :
    QuantumParallel.Shared.Transport.score b (jointMonitor P e keys g f G F marks offG offF reply t h) v =
      fixed P e keys (G b) (F b) reply t h v := by
  induction t generalizing h v with
  | done E => rfl
  | abort => simp only [jointMonitor,score,eval,acceptMass,Finset.sum_empty]
  | gate U t ih =>
    simp only [jointMonitor,score,common,Instrument.ofUnitary,Fintype.sum_unique,eval]
    exact ih h _
  | batch s t ih =>
    simp only [jointMonitor,score,eval,QuantumParallel.Controlled.step]
    let v' := QuantumParallel.query s.active (oracle e (G b) (F b)) (s.prepare v)
    change (∑ _o : Unit × Unit, score b (jointMonitor P e keys g f G F marks offG offF reply t h) v') = _
    rw [Fintype.sum_prod_type,Fintype.sum_unique,Fintype.sum_unique]
    exact ih h v'
  | observe L t ih =>
    simp only [jointMonitor,score,measureLocal,common,Instrument.ofControl,eval]
    exact Finset.sum_congr rfl (fun o _ => ih o h _)
  | challenge j t ih =>
    by_cases room : (h.entries j).length < cap
    · simp only [jointMonitor,eval,dite_eq_left room]; exact ih _ _ _
    · simp only [jointMonitor,eval,dite_eq_right room,score,acceptMass,Finset.sum_empty]
  | decap j ct t ih =>
    by_cases refused : ct ∈ h.entries j
    · simp only [jointMonitor,eval,permittedAddr,ite_eq_left refused,Option.map_none]
      exact ih none h v
    · simp only [jointMonitor,eval,permittedAddr,ite_eq_right refused,Option.map_some,score]
      let k := F b (decapAddr P (G b) (keys j) ct)
      change (∑ o : Unit × K, score b (jointMonitor P e keys g f G F marks offG offF reply (t (some o.2)) h)
        (if o.2 = k then v else 0)) = _
      rw [Fintype.sum_prod_type,Fintype.sum_unique,Finset.sum_eq_single k]
      · simp only [k]; exact ih _ h v
      · intro o _ no
        simp only [ite_eq_right no,score_zero]
      · simp

private theorem fits_mono {I : Type} [Fintype I] (t : QuantumParallel.Shared.Transport.Tree I) {D d D' d' : ℕ}
    (fit : QuantumParallel.Shared.Transport.Fits t D d) (hD : D≤D') (hd : d≤d') : QuantumParallel.Shared.Transport.Fits t D' d' := by
  induction t generalizing D d D' d' with
  | done => trivial
  | node l k ih => exact ⟨fit.1.trans hD,fit.2.1.trans hd,fun o => ih o (fit.2.2 o)
      (Nat.sub_le_sub_right hD _) (Nat.sub_le_sub_right hd _)⟩

theorem jointMonitor_fits (P : STU.Base PK SK C M R) (e : Encoding R K w) (keys : Fin u → Key PK SK M)
    (g : GT) (f : FT) (G : Bool → GT) (F : Bool → FT) (marks : Finset AddrT)
    (offG : ∀ b a, Sum.inl a ∉ marks → G b a = g a) (offF : ∀ b a, Sum.inr a ∉ marks → F b a = f a)
    (reply : Slot u cap → Reply C Salt K) (t : T) (h : H) (D Q d : ℕ) (fit : Frodo.Security.Tagged.Adaptive.Fits t D Q d) :
    QuantumParallel.Shared.Transport.Fits (jointMonitor P e keys g f G F marks offG offF reply t h) D d := by
  induction t generalizing h D Q d with
  | done | abort => trivial
  | gate U t ih => exact ⟨Nat.zero_le _,Nat.zero_le _,fun _ => ih _ _ _ _ fit⟩
  | batch s t ih => exact ⟨fit.1,Nat.zero_le _,fun _ => ih _ _ _ _ fit.2.2⟩
  | observe L t ih => exact ⟨Nat.zero_le _,Nat.zero_le _,fun o => ih o _ _ _ _ (fit o)⟩
  | challenge j t ih =>
    by_cases room : (h.entries j).length < cap
    · simp only [jointMonitor,dite_eq_left room]; exact ih _ _ _ _ _ (fit _)
    · simp only [jointMonitor,dite_eq_right room,QuantumParallel.Shared.Transport.Fits]
  | decap j ct t ih =>
    by_cases refused : ct ∈ h.entries j
    · simp only [jointMonitor,ite_eq_left refused]
      exact fits_mono _ (ih none _ D Q (d-1) (fit.2 none)) le_rfl (Nat.sub_le ..)
    · simp only [jointMonitor,ite_eq_right refused]
      exact ⟨Nat.zero_le _,fit.1,fun o => ih (some o.2) _ _ _ _ (fit.2 _)⟩

/-- Depth-sensitive comparison on the same honest, adaptively interleaved
controller. This deliberately stops short of replacing its secret decoder
with a CPA tester. -/
theorem adaptive_cca_gap_by_joint_hit (P : STU.Base PK SK C M R) (e : Encoding R K w) (keys : Fin u → Key PK SK M)
    (g : GT) (f : FT) (G : Bool → GT) (F : Bool → FT) (marks : Finset AddrT)
    (offG : ∀ b a, Sum.inl a ∉ marks → G b a = g a) (offF : ∀ b a, Sum.inr a ∉ marks → F b a = f a)
    (reply : Slot u cap → Reply C Salt K) (t : T) (h : H) (v : V) (unit : ‖v‖=1)
    (D Q d : ℕ) (fit : Frodo.Security.Tagged.Adaptive.Fits t D Q d) :
    |fixed P e keys (G true) (F true) reply t h v - fixed P e keys (G false) (F false) reply t h v| ≤
      2*Real.sqrt (((D:ℝ)+d)*hit (jointMonitor P e keys g f G F marks offG offF reply t h) v) := by
  rw [←jointMonitor_score P e keys g f G F marks offG offF reply t h v true,
      ←jointMonitor_score P e keys g f G F marks offG offF reply t h v false]
  exact compare_combined _ v unit D d (jointMonitor_fits P e keys g f G F marks offG offF reply t h D Q d fit)

end
end Frodo.Security.Tagged.Adaptive
