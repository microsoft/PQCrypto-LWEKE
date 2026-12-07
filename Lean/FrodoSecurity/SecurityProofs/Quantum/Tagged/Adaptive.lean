import SecurityProofs.AppendixC.STU
import SecurityProofs.Quantum.JointMeasuredMonitor

/-! Adaptive QROM source for the Appendix C `uTagged` transform. The sum tag
separates G from F; it does not restrict F's public-key input. The same fixed
pure tables drive the public batched gate and the actual classical service. -/
namespace Frodo.Security.Tagged.Adaptive

open Games QROM QuantumPuncture
open QuantumParallel (Step)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 5000

abbrev CT (C Salt : Type) := C × Salt
abbrev GAddr (M Salt : Type) := M × Salt
abbrev FAddr (PK M C Salt : Type) := PK × M × CT C Salt
abbrev Addr (PK M C Salt : Type) := GAddr M Salt ⊕ FAddr PK M C Salt
abbrev Slot (u cap : ℕ) := Fin u × Fin cap
abbrev History (C Salt : Type) (u cap : ℕ) := Hist u cap (CT C Salt)

structure Key (PK SK M : Type) where
  pk : PK
  sk : SK
  fallback : M

structure Encoding (R K : Type) (w : ℕ) where
  g : R ↪ Word w
  f : K ↪ Word w

variable {PK SK C M Salt R K W : Type} {u cap lanes w : ℕ}

/-- Both public ports are available in superposition, including F at keys
that were never registered. Output encodings are padded into a common word. -/
def oracle (e : Encoding R K w) (g : GAddr M Salt → R) (f : FAddr PK M C Salt → K) :
    Addr PK M C Salt → Word w
  | .inl x => e.g (g x)
  | .inr x => e.f (f x)

/-- Ciphertext with explicit (message, salt) and derivation answer. -/
def cipher (P : STU.Base PK SK C M R) (pk : PK) (x : GAddr M Salt) (r : R) : CT C Salt :=
  (P.enc pk x.1 r, x.2)

def finalAddr (P : STU.Base PK SK C M R) (pk : PK) (x : GAddr M Salt) (r : R) : FAddr PK M C Salt :=
  (pk, x.1, cipher P pk x r)

/-- The address read by genuine decapsulation, including implicit rejection.
The only G read, if any, follows the base secret-key decode. -/
def decapAddr [DecidableEq C] (P : STU.Base PK SK C M R) (g : GAddr M Salt → R)
    (key : Key PK SK M) (ct : CT C Salt) : FAddr PK M C Salt :=
  (key.pk, (STU.checked P (fun m s => g (m,s)) key.pk key.sk ct).getD key.fallback, ct)

@[simp] theorem decapAddr_decode_none [DecidableEq C] (P : STU.Base PK SK C M R)
    (g : GAddr M Salt → R) (key : Key PK SK M) (ct : CT C Salt) (bad : P.dec key.sk ct.1 = none) :
    decapAddr P g key ct = (key.pk,key.fallback,ct) := by simp [decapAddr,STU.checked,bad]

@[simp] theorem decapAddr_reencrypt_ne [DecidableEq C] (P : STU.Base PK SK C M R)
    (g : GAddr M Salt → R) (key : Key PK SK M) (ct : CT C Salt) (m : M)
    (decoded : P.dec key.sk ct.1 = some m) (bad : ct.1 ≠ P.enc key.pk m (g (m,ct.2))) :
    decapAddr P g key ct = (key.pk,key.fallback,ct) := by simp [decapAddr,STU.checked,decoded,bad]

@[simp] theorem decapAddr_reencrypt_eq [DecidableEq C] (P : STU.Base PK SK C M R)
    (g : GAddr M Salt → R) (key : Key PK SK M) (ct : CT C Salt) (m : M)
    (decoded : P.dec key.sk ct.1 = some m) (ok : ct.1 = P.enc key.pk m (g (m,ct.2))) :
    decapAddr P g key ct = (key.pk,m,ct) := by simp [decapAddr,STU.checked,decoded,ite_eq_left ok]

def permittedAddr [DecidableEq C] [DecidableEq Salt] (P : STU.Base PK SK C M R)
    (keys : Fin u → Key PK SK M) (g : GAddr M Salt → R) (h : History C Salt u cap)
    (j : Fin u) (ct : CT C Salt) : Option (FAddr PK M C Salt) :=
  if ct ∈ h.entries j then none else some (decapAddr P g (keys j) ct)

/-- Both halves of the local no-replay statement. For the issuing receiver,
a matching F address implies a ciphertext that is refused. For anyone else,
the public-key tag alone suffices *if these two public keys differ*. Neither
argument excludes an earlier same-receiver request, nor a read of untagged G. -/
theorem no_replay [DecidableEq C] [DecidableEq Salt] (P : STU.Base PK SK C M R)
    (keys : Fin u → Key PK SK M) (g : GAddr M Salt → R) (h : History C Salt u cap)
    (i j : Fin u) (x : GAddr M Salt) (r : R) (ct : CT C Salt)
    (safe : (i = j ∧ cipher P (keys i).pk x r ∈ h.entries i) ∨ (keys j).pk ≠ (keys i).pk) :
    permittedAddr P keys g h j ct ≠ some (finalAddr P (keys i).pk x r) := by
  classical
  intro eq
  by_cases refused : ct ∈ h.entries j
  · simp [permittedAddr,refused] at eq
  · have a : decapAddr P g (keys j) ct = finalAddr P (keys i).pk x r :=
        Option.some.inj (by simpa only [permittedAddr,ite_eq_right refused] using eq)
    rcases safe with ⟨same,issued⟩ | diff
    · subst j
      have sameCt : ct = cipher P (keys i).pk x r := congrArg (fun z : FAddr PK M C Salt => z.2.2) a
      exact refused (by rw [sameCt]; exact issued)
    · exact diff (congrArg Prod.fst a)

/-- A convenient statement for any receiver after recording a challenge.
Distinctness is a premise of this lemma, not a condition of the game. -/
theorem no_replay_after_record [DecidableEq C] [DecidableEq Salt] (P : STU.Base PK SK C M R)
    (keys : Fin u → Key PK SK M) (g : GAddr M Salt → R) (h : History C Salt u cap)
    (distinct : Function.Injective (fun j => (keys j).pk))
    (i j : Fin u) (x : GAddr M Salt) (r : R) (ct : CT C Salt)
    (room : (h.entries i).length < cap) :
    permittedAddr P keys g (h.record i (cipher P (keys i).pk x r) room) j ct ≠
      some (finalAddr P (keys i).pk x r) := by
  apply no_replay
  by_cases eq : i = j
  · subst j; exact Or.inl ⟨rfl, by simp⟩
  · exact Or.inr (fun h => eq (distinct h.symm))

/-- Recording somebody else's ciphertext does not add a refusal at this
receiver, even when both receivers have the same public key. -/
theorem permittedAddr_record_other [DecidableEq C] [DecidableEq Salt]
    (P : STU.Base PK SK C M R) (keys : Fin u → Key PK SK M) (g : GAddr M Salt → R)
    (h : History C Salt u cap) (i j : Fin u) (other : j ≠ i) (issued ct : CT C Salt)
    (room : (h.entries i).length < cap) :
    permittedAddr P keys g (h.record i issued room) j ct = permittedAddr P keys g h j ct := by
  simp [permittedAddr, Hist.record_other _ _ _ _ _ other]

/-- A G change can affect decapsulation even at another receiver: it is
untagged. A sufficient pointwise agreement premise is agreement at the
actual decoded coordinate (if decoding succeeds). -/
theorem decapAddr_eq_of_decoded_G [DecidableEq C] (P : STU.Base PK SK C M R)
    (g g' : GAddr M Salt → R) (key : Key PK SK M) (ct : CT C Salt)
    (agree : ∀ m, P.dec key.sk ct.1 = some m → g (m,ct.2) = g' (m,ct.2)) :
    decapAddr P g key ct = decapAddr P g' key ct := by
  cases decoded : P.dec key.sk ct.1 with
  | none => simp [decapAddr,STU.checked,decoded]
  | some m => simp [decapAddr,STU.checked,decoded,agree m decoded]

section Quantum
variable [Fintype PK] [Fintype C] [Fintype M] [Fintype Salt] [Fintype W]

abbrev Basis (PK M C Salt W : Type) (lanes w : ℕ) := QuantumParallel.Basis (Addr PK M C Salt) W lanes w
abbrev Reply (C Salt K : Type) := CT C Salt × K

/-- Each service argument is classical, chosen by the branch so far. The
attacker can observe a coarse basis label without collapsing the full state. -/
inductive Program (PK M C Salt K W : Type) [Fintype PK] [Fintype C]
    [Fintype M] [Fintype Salt] [Fintype W] (u lanes w : ℕ) where
  | done (E : Finset (Basis PK M C Salt W lanes w))
  | abort
  | gate (U : Unitary (Basis PK M C Salt W lanes w)) (next : Program PK M C Salt K W u lanes w)
  | batch (s : Step (Addr PK M C Salt) W lanes w) (next : Program PK M C Salt K W u lanes w)
  | observe (label : Basis PK M C Salt W lanes w → Basis PK M C Salt W lanes w)
      (next : Basis PK M C Salt W lanes w → Program PK M C Salt K W u lanes w)
  | challenge (user : Fin u) (next : Reply C Salt K → Program PK M C Salt K W u lanes w)
  | decap (user : Fin u) (ct : CT C Salt) (next : Option K → Program PK M C Salt K W u lanes w)

abbrev Space (PK M C Salt W : Type) [Fintype PK] [Fintype C]
    [Fintype M] [Fintype Salt] [Fintype W] (lanes w : ℕ) := State (Basis PK M C Salt W lanes w)

structure Strategy (PK M C Salt K W : Type) [Fintype PK] [Fintype C]
    [Fintype M] [Fintype Salt] [Fintype W] (u lanes w : ℕ) where
  init : (Fin u → PK) → Space PK M C Salt W lanes w
  unit : ∀ pk, ‖init pk‖ = 1
  play : (Fin u → PK) → Program PK M C Salt K W u lanes w

variable [DecidableEq C] [DecidableEq Salt]
local notation "T" => Program PK M C Salt K W u lanes w
local notation "V" => Space PK M C Salt W lanes w
local notation "HistT" => History C Salt u cap
local notation "B" => Basis PK M C Salt W lanes w

/-- Source evaluator. `issue` is a continuation evaluator at the next usable
slot: point evaluation for fixed coins, or expectation for fresh coins. -/
def eval (P : STU.Base PK SK C M R) (e : Encoding R K w) (keys : Fin u → Key PK SK M)
    (g : GAddr M Salt → R) (f : FAddr PK M C Salt → K)
    (issue : Slot u cap → (Reply C Salt K → ℝ) → ℝ) : T → HistT → V → ℝ
  | .done E, _, ψ => acceptMass E ψ
  | .abort, _, _ => 0
  | .gate U t, h, ψ => eval P e keys g f issue t h (U ψ)
  | .batch s t, h, ψ => eval P e keys g f issue t h (QuantumParallel.Controlled.step (oracle e g f) none s ψ)
  | .observe L t, h, ψ => ∑ o, eval P e keys g f issue (t o) h (QuantumParallel.Controlled.branch L ψ o)
  | .challenge j t, h, ψ =>
    if room : (h.entries j).length < cap then
      issue (j,⟨(h.entries j).length,room⟩) (fun a => eval P e keys g f issue (t a) (h.record j a.1 room) ψ)
    else 0
  | .decap j ct t, h, ψ =>
    eval P e keys g f issue (t ((permittedAddr P keys g h j ct).map f)) h ψ

/-- Compiles a fixed-table, fixed-issuer source into `Controlled` without
making a quantum query or measurement for a classical service reply. This
compiler depends on both tables; it is not a common-tree hybrid proof. -/
def lower (P : STU.Base PK SK C M R) (keys : Fin u → Key PK SK M)
    (g : GAddr M Salt → R) (f : FAddr PK M C Salt → K) (reply : Slot u cap → Reply C Salt K) :
    T → HistT → QuantumParallel.Controlled.Tree (Addr PK M C Salt) W lanes w
  | .done E, _ => .done E
  | .abort, _ => .done ∅
  | .gate U t, h => .gate U (lower P keys g f reply t h)
  | .batch s t, h => .layer s (lower P keys g f reply t h)
  | .observe L t, h => .observe L (fun o => lower P keys g f reply (t o) h)
  | .challenge j t, h =>
    if room : (h.entries j).length < cap then
      let a := reply (j,⟨(h.entries j).length,room⟩)
      lower P keys g f reply (t a) (h.record j a.1 room)
    else .done ∅
  | .decap j ct t, h => lower P keys g f reply (t ((permittedAddr P keys g h j ct).map f)) h

abbrev fixed (P : STU.Base PK SK C M R) (e : Encoding R K w) (keys : Fin u → Key PK SK M)
    (g : GAddr M Salt → R) (f : FAddr PK M C Salt → K) (reply : Slot u cap → Reply C Salt K) :
    T → HistT → V → ℝ := eval P e keys g f (fun i k => k (reply i))

theorem score_lower (P : STU.Base PK SK C M R) (e : Encoding R K w) (keys : Fin u → Key PK SK M)
    (g : GAddr M Salt → R) (f : FAddr PK M C Salt → K) (reply : Slot u cap → Reply C Salt K)
    (A : T) (h : HistT) (ψ : V) :
    QuantumParallel.Controlled.score (oracle e g f) (lower P keys g f reply A h) ψ =
      fixed P e keys g f reply A h ψ := by
  induction A generalizing h ψ with
  | done => rfl
  | abort => simp [lower,eval,QuantumParallel.Controlled.score,acceptMass]
  | gate _ _ ih | batch _ _ ih => exact ih _ _
  | observe _ _ ih => exact Finset.sum_congr rfl (fun o _ => ih o _ _)
  | decap _ _ _ ih => exact ih _ _ _
  | challenge j _ ih =>
    by_cases room : (h.entries j).length < cap
    · simp only [lower,eval,dite_eq_left room]; exact ih _ _ _
    · simp [lower,eval,room,QuantumParallel.Controlled.score,acceptMass]

/-- Pathwise caps on public layers, active lanes, and classical decap
requests, including refused requests. Internal encapsulation/decap reads
are not charged as adversarial public lanes. -/
def Fits : T → ℕ → ℕ → ℕ → Prop
  | .done _, _, _, _ | .abort, _, _, _ => True
  | .gate _ t, D, Q, d => Fits t D Q d
  | .batch s t, D, Q, d => 0 < D ∧ s.active.card ≤ Q ∧ Fits t (D-1) (Q-s.active.card) d
  | .observe _ t, D, Q, d => ∀ o, Fits (t o) D Q d
  | .challenge _ t, D, Q, d => ∀ a, Fits (t a) D Q d
  | .decap _ _ t, D, Q, d => 0 < d ∧ ∀ a, Fits (t a) D Q (d-1)

theorem lower_fits (P : STU.Base PK SK C M R) (keys : Fin u → Key PK SK M)
    (g : GAddr M Salt → R) (f : FAddr PK M C Salt → K) (reply : Slot u cap → Reply C Salt K)
    (A : T) (h : HistT) (D Q d : ℕ) (fit : Fits A D Q d) :
    QuantumParallel.Controlled.Fits (lower P keys g f reply A h) D Q := by
  induction A generalizing h D Q d with
  | done | abort => trivial
  | gate _ _ ih => exact ih _ _ _ _ fit
  | batch _ _ ih => exact ⟨fit.1,fit.2.1,ih _ _ _ _ fit.2.2⟩
  | observe _ _ ih => exact fun o => ih o _ _ _ _ (fit o)
  | decap _ _ _ ih => exact ih _ _ _ _ _ (fit.2 _)
  | challenge j _ ih =>
    by_cases room : (h.entries j).length < cap
    · simp only [lower,dite_eq_left room]; exact ih _ _ _ _ _ (fit _)
    · simp [lower,room,QuantumParallel.Controlled.Fits]

open private QuantumParallel.Controlled.score_eq from SecurityProofs.Quantum.JointMeasuredMonitor

theorem fixed_bounds (P : STU.Base PK SK C M R) (e : Encoding R K w) (keys : Fin u → Key PK SK M)
    (g : GAddr M Salt → R) (f : FAddr PK M C Salt → K) (reply : Slot u cap → Reply C Salt K)
    (A : T) (h : HistT) (ψ : V) (unit : ‖ψ‖ = 1) :
    fixed P e keys g f reply A h ψ ∈ Set.Icc (0:ℝ) 1 := by
  rw [← score_lower, QuantumParallel.Controlled.score_eq]
  exact ⟨acceptMass_nonneg .., acceptMass_le_one _ _ (by rw [QuantumParallel.Controlled.leaves_norm, unit])⟩

end Quantum
end
end Frodo.Security.Tagged.Adaptive
