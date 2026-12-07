import SecurityProofs.Quantum.Tagged.Adaptive
import SecurityProofs.Figure5.FreshMatrixOracle

/-! Fresh adaptive issuance and the exact private-tape version of the source.
The oracle tables are independent of the challenger tape, and fixed throughout
both evaluations. No unread-ROM or no-early-decapsulation assumption is used. -/
namespace Frodo.Security.Tagged.Adaptive

open Games QROM QuantumPuncture Figure5MixtureSecurity
open SHAKEMatrix (flat)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 6000
set_option maxHeartbeats 850000

open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure
  from SecurityProofs.Quantum.Figure5.QuantumRecovery

variable {PK SK C M Salt R K W : Type} {u cap lanes w : ℕ}

abbrev GTable (M Salt R : Type) := GAddr M Salt → R
abbrev FTable (PK M C Salt K : Type) := FAddr PK M C Salt → K
abbrev MsgTape (M Salt : Type) (u cap : ℕ) := Slot u cap → GAddr M Salt
abbrev DeriveTape (R : Type) (u cap : ℕ) := Slot u cap → R
abbrev ReplyTape (K : Type) (u cap : ℕ) := Slot u cap → K
abbrev Coins (M Salt K : Type) := GAddr M Salt × K
abbrev FullTape (M Salt K : Type) (u cap : ℕ) := Slot u cap → Coins M Salt K

/-- Prospective final rows after committing the entire derivation tape. -/
def finalRows (P : STU.Base PK SK C M R) (keys : Fin u → Key PK SK M)
    (ms : MsgTape M Salt u cap) (r : DeriveTape R u cap) : Slot u cap → FAddr PK M C Salt :=
  fun i => finalAddr P (keys i.1).pk (ms i) (r i)

/-- Projecting the message and salt recovers the derivation coordinate.
No assumption on the honest public keys or encryption function is needed. -/
theorem finalRows_injective (P : STU.Base PK SK C M R) (keys : Fin u → Key PK SK M)
    (ms : MsgTape M Salt u cap) (r : DeriveTape R u cap) (distinct : Function.Injective ms) :
    Function.Injective (finalRows P keys ms r) := by
  intro i j same
  apply distinct
  exact congrArg (fun a : FAddr PK M C Salt => (a.2.1,a.2.2.2)) same

def issueReply (P : STU.Base PK SK C M R) (key : Key PK SK M)
    (x : GAddr M Salt) (r : R) (z : K) : Reply C Salt K :=
  (cipher P key.pk x r,z)

/-- The same ciphertext is issued in both hidden branches. `real = true`
returns F's actual output; otherwise only the public reply key is replaced. -/
def honestReply (P : STU.Base PK SK C M R) (key : Key PK SK M)
    (g : GTable M Salt R) (f : FTable PK M C Salt K) (real : Bool) (coin : Coins M Salt K) :
    Reply C Salt K :=
  issueReply P key coin.1 (g coin.1) (if real then f (finalAddr P key.pk coin.1 (g coin.1)) else coin.2)

private theorem mean_read {I Y : Type} [Fintype I] [DecidableEq I] [Fintype Y] [Nonempty Y]
    (x : I) (k : (I → Y) → Y → ℝ) :
    mean (flat (I → Y)) (fun t => k t (t x)) =
      mean (flat Y) (fun y => mean (flat (I → Y)) (fun t => k (Function.update t x y) y)) := by
  have h := congrArg (fun D : PMF ((I → Y) × Y) => mean D (fun o => k o.1 o.2))
    (Figure5FreshMatrixOracle.program x (fun t y => PMF.pure (t,y)))
  change mean ((flat (I → Y)).bind _) _ = mean ((flat Y).bind _) _ at h
  simpa only [Figure5QuantumCPA.mean_bind, Figure5QuantumCPA.mean_pure] using h

section Tape
variable [Fintype PK] [Fintype C] [Fintype M] [Fintype Salt] [Fintype W]
  [DecidableEq C] [DecidableEq Salt]
local notation "T" => Program PK M C Salt K W u lanes w
local notation "V" => Space PK M C Salt W lanes w
local notation "H" => History C Salt u cap

abbrev taped (P : STU.Base PK SK C M R) (e : Encoding R K w) (keys : Fin u → Key PK SK M)
    (g : GTable M Salt R) (f : FTable PK M C Salt K) (real : Bool) (t : FullTape M Salt K u cap) :
    T → H → V → ℝ := fixed P e keys g f (fun i => honestReply P (keys i.1) g f real (t i))

private theorem record_mono (h : H) (j i : Fin u) (ct : CT C Salt) (room) :
    (h.entries i).length ≤ ((h.record j ct room).entries i).length := by
  by_cases eq : i = j
  · subst i; simp
  · rw [Hist.record_other _ _ _ _ _ eq]

/-- The spent prefix is never read by an adaptive continuation. -/
theorem fixed_tail (P : STU.Base PK SK C M R) (e : Encoding R K w) (keys : Fin u → Key PK SK M)
    (g : GTable M Salt R) (f : FTable PK M C Salt K)
    (a b : Slot u cap → Reply C Salt K) (A : T) (h : H) (ψ : V)
    (agree : ∀ i, (h.entries i.1).length ≤ i.2.val → a i = b i) :
    fixed P e keys g f a A h ψ = fixed P e keys g f b A h ψ := by
  induction A generalizing h ψ with
  | done | abort => rfl
  | gate _ _ ih | batch _ _ ih => exact ih _ _ agree
  | observe _ _ ih => exact Finset.sum_congr rfl (fun o _ => ih o _ _ agree)
  | decap _ _ _ ih => exact ih _ _ _ agree
  | challenge j _ ih =>
    by_cases room : (h.entries j).length < cap
    · simp only [eval, dite_eq_left room]
      rw [agree (j,⟨(h.entries j).length,room⟩) (by exact le_rfl)]
      apply ih
      intro i later
      exact agree i ((record_mono h j i.1 _ room).trans later)
    · simp only [eval, dite_eq_right room]

variable [Fintype K] [Nonempty M] [Nonempty Salt] [Nonempty K]

/-- Independent coins are sampled only on a permitted issuance, with one
shared hidden `real` branch bit and no per-user change of branch. -/
def fresh (P : STU.Base PK SK C M R) (e : Encoding R K w) (keys : Fin u → Key PK SK M)
    (g : GTable M Salt R) (f : FTable PK M C Salt K) (real : Bool) : T → H → V → ℝ :=
  eval P e keys g f (fun i k => mean (flat (Coins M Salt K)) (fun coin =>
    k (honestReply P (keys i.1) g f real coin)))

/-- Exact lazy tape issue, even for adaptive selection of recipients and
number of requests, and at arbitrary fixed full ROM tables. -/
theorem mean_taped_eq_fresh (P : STU.Base PK SK C M R) (e : Encoding R K w)
    (keys : Fin u → Key PK SK M) (g : GTable M Salt R) (f : FTable PK M C Salt K)
    (real : Bool) (A : T) (h : H) (ψ : V) :
    mean (flat (FullTape M Salt K u cap)) (fun t => taped P e keys g f real t A h ψ) =
    fresh P e keys g f real A h ψ := by
  induction A generalizing h ψ with
  | done | abort => exact const_mean _ _
  | gate _ _ ih | batch _ _ ih => exact ih _ _
  | observe _ _ ih =>
    simp only [eval, fresh, mean_sum]
    exact Finset.sum_congr rfl (fun o _ => ih o _ _)
  | decap _ _ _ ih => exact ih _ _ _
  | challenge j next ih =>
    by_cases room : (h.entries j).length < cap
    · simp only [eval,fresh,dite_eq_left room]
      let i : Slot u cap := (j,⟨(h.entries j).length,room⟩)
      let a := honestReply P (keys j) g f real
      let L := fun (t : FullTape M Salt K u cap) c =>
        taped P e keys g f real t (next (a c)) (h.record j (a c).1 room) ψ
      change mean (flat (FullTape M Salt K u cap)) (fun t => L t (t i)) = _
      rw [mean_read i L]
      apply congrArg (mean (flat (Coins M Salt K)))
      funext c
      trans mean (flat (FullTape M Salt K u cap)) (fun t => L t c)
      · apply congrArg (mean (flat (FullTape M Salt K u cap)))
        funext t
        apply fixed_tail
        intro l later
        have ne : l ≠ i := by
          intro same
          subst l
          change ((h.record j (a c).1 room).entries j).length ≤ (h.entries j).length at later
          rw [Hist.record_self,List.length_cons] at later
          omega
        change honestReply P (keys l.1) g f real (Function.update t i c l) =
          honestReply P (keys l.1) g f real (t l)
        rw [Function.update_of_ne ne]
      · exact ih (a c) _ _
    · simp only [eval,fresh,dite_eq_right room,const_mean]

/-- Strategy evaluation with fixed tables and arbitrary private reply tape. -/
def start (P : STU.Base PK SK C M R) (e : Encoding R K w) (keys : Fin u → Key PK SK M)
    (g : GTable M Salt R) (f : FTable PK M C Salt K) (a : Slot u cap → Reply C Salt K)
    (A : Strategy PK M C Salt K W u lanes w) : ℝ :=
  let pub := fun j => (keys j).pk
  fixed P e keys g f a (A.play pub) (Hist.empty : H) (A.init pub)

theorem start_bounds (P : STU.Base PK SK C M R) (e : Encoding R K w) (keys : Fin u → Key PK SK M)
    (g : GTable M Salt R) (f : FTable PK M C Salt K) (a : Slot u cap → Reply C Salt K)
    (A : Strategy PK M C Salt K W u lanes w) : start P e keys g f a A ∈ Set.Icc (0:ℝ) 1 :=
  fixed_bounds _ _ _ _ _ _ _ _ _ (A.unit _)

variable [Fintype R] [Nonempty R]

/-- Genuine acceptance probability conditional on the complete hidden key
vector. Tables are ordinary independent full random functions. -/
def source (P : STU.Base PK SK C M R) (e : Encoding R K w) (keys : Fin u → Key PK SK M)
    (A : Strategy PK M C Salt K W u lanes w) (cap : ℕ) (real : Bool) : ℝ :=
  let pub := fun j => (keys j).pk
  mean (flat (GTable M Salt R)) fun g => mean (flat (FTable PK M C Salt K)) fun f =>
    fresh P e keys g f real (A.play pub) (Hist.empty : History C Salt u cap) (A.init pub)

end Tape
end
end Frodo.Security.Tagged.Adaptive
