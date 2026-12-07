import SecurityProofs.Quantum.Figure5.MeasuredSource
import SecurityProofs.Quantum.Figure5.MeasuredGame

/-! Adaptive multi-user Figure 5, with one fixed key per receiver and one
shared ordinary G₂ function. The challenger's per-user tape is private; a
slot is used only after checking that the receiver still has room. Lowering
uses one reusable private answer register, not a challenge hybrid. -/
namespace Frodo.Security.Figure5MeasuredMulti
open Frodo Games Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QuantumDecapInstrument.Sequence QuantumDecapInstrument.FirstFailure Figure5Expansion
open Figure5MixtureSecurity SHAKEMatrix
open Figure5MeasuredCCA (Cipher Work Setup liftGate liftPort challengePort visibleEvent fresh)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option maxRecDepth 6500
set_option maxHeartbeats 1500000
set_option linter.unusedSectionVars false

inductive Program (p : Profile) (Z : Type) [Fintype Z] (u : ℕ) where
  | done (accept : Finset Z) : Program p Z u
  | abort : Program p Z u
  | gate (U : Unitary Z) (tail : Program p Z u) : Program p Z u
  | g1 (port : Port (Pub p) (Field p) Z) (tail : Program p Z u) : Program p Z u
  | g2 (port : Port (Derive p) (Pair p) Z) (tail : Program p Z u) : Program p Z u
  | finalHash (port : Port (Final p) (Field p) Z) (tail : Program p Z u) : Program p Z u
  | observe (label : Z → Z) (tail : Z → Program p Z u) : Program p Z u
  | challenge (user : Fin u) (tail : Cipher p × Field p → Program p Z u) : Program p Z u
  | decap (user : Fin u) (ct : Cipher p) (tail : Option (Field p) → Program p Z u) : Program p Z u

abbrev Key (p : Profile) := Figure5ChallengeFirstNoF.Keypair p
abbrev KeyCoins (p : Profile) := Seed p × Ietf.Bytes 16 × Field p
abbrev SlotCoins (p : Profile) := Field p × Salt p × Field p
abbrev Tape (p : Profile) (u cap : ℕ) := Fin u → Fin cap → SlotCoins p
abbrev History (p : Profile) (u cap : ℕ) := Hist u cap (Cipher p)
abbrev Tree (p : Profile) (Z : Type) [Fintype Z] := Measured.Tree p (Derive p) (Work p Z)

structure Config (p : Profile) (u cap : ℕ) where
  keys : Fin u → Key p
  tape : Tape p u cap
  g : G₁ p
  f : F p

structure Strategy (p : Profile) (Z : Type) [Fintype Z] (u : ℕ) where
  initial : (Fin u → Pub p) → State Z
  unit : ∀ keys, ‖initial keys‖ = 1
  play : (Fin u → Pub p) → Program p Z u

variable {p : Profile} {Z : Type} [Fintype Z] {u cap : ℕ}

private def zeroSlot (p : Profile) : SlotCoins p :=
  (Vector.replicate p.secBytes 0, Vector.replicate p.saltBytes 0, Vector.replicate p.secBytes 0)

private def forSlot (key : Key p) (g : G₁ p) (f : F p) (c : SlotCoins p) : Setup p :=
  ⟨key.1,key.2.1,key.2.2,g,f,c.1,c.2.1,c.2.2⟩

def Config.pubs (cfg : Config p u cap) : Fin u → Pub p := fun j => (cfg.keys j).1

/-- Only key, digest oracle and final hash fields of this record are read by
`request`; the constant padding is not a challenge coin and uses no slot. -/
def Config.receiver (cfg : Config p u cap) (j : Fin u) : Setup p :=
  forSlot (cfg.keys j) cfg.g cfg.f (zeroSlot p)

def Config.slot (cfg : Config p u cap) (j : Fin u) (i : Fin cap) : Setup p :=
  forSlot (cfg.keys j) cfg.g cfg.f (cfg.tape j i)

/-- Pre-sample key-generation coins, and generate every key exactly once from
its own coins under the common fixed ideal expansion. -/
def generate (pr : Ietf.Primitives) (coins : Fin u → KeyCoins p) (tape : Tape p u cap)
    (g : G₁ p) (f : F p) : Config p u cap :=
  let keys := fun j =>
    let c := coins j
    let row := Figure5MeasuredCCA.setup pr (c.1,c.2.1,c.2.2,zeroSlot p) g f
    (row.pk,row.sk,row.fallback)
  ⟨keys,tape,g,f⟩

private theorem honest_receiver (base : Ietf.Primitives) (T : Table p)
    (coins : Fin u → KeyCoins p) (tape : Tape p u cap) (g : G₁ p) (f : F p)
    (j : Fin u) (ct : Cipher p) :
    honestKey p base T ((AlgebraicIetf.ops p base).matrixSeed (coins j).2.1) (coins j).1
      (Figure5MeasuredCCA.request ((generate (primitives p base T) coins tape g f).receiver j) ct) :=
  Figure5MeasuredCCA.setup_honest base T ((coins j).1,(coins j).2.1,(coins j).2.2,zeroSlot p) g f

/-- The source runs actual Figure 5 encapsulation. The hidden branch `true`
returns that key; `false` returns the independent tape key with the same ciphertext. -/
def challengeReply (pr : Ietf.Primitives) (row : Setup p) (real : Bool) (h : G₂ p) :
    Cipher p × Field p :=
  let e := encaps p pr row.g h row.f row.pk row.message row.salt
  (e.1, if real then e.2 else row.dummy)

private theorem publication_eq (pr : Ietf.Primitives) (row : Setup p) (real : Bool) (h : G₂ p) :
    Figure5MeasuredCCA.publication pr row real (h (Figure5MeasuredCCA.targetAddress row)) =
      challengeReply pr row real h := by
  cases real <;> rfl

/-- Conditional source acceptance score, with the table and all private coins
fixed. Measurements still branch on the (unnormalized) source quantum state. -/
def direct (pr : Ietf.Primitives) (cfg : Config p u cap) (real : Bool) (h : G₂ p) :
    Program p Z u → History p u cap → State Z → ℝ
  | .done E,_,ψ => QROM.acceptMass E ψ
  | .abort,_,_ => 0
  | .gate U t,hist,ψ => direct pr cfg real h t hist (U ψ)
  | .g1 P t,hist,ψ => direct pr cfg real h t hist (fixedQuery P cfg.g ψ)
  | .g2 P t,hist,ψ => direct pr cfg real h t hist (fixedQuery P h ψ)
  | .finalHash P t,hist,ψ => direct pr cfg real h t hist (fixedQuery P cfg.f ψ)
  | .observe L t,hist,ψ => ∑ o, direct pr cfg real h (t o) hist (MeasNoRecord.project L ψ o)
  | .challenge j t,hist,ψ =>
    if room : (hist.entries j).length < cap then
      let e := challengeReply pr (cfg.slot j ⟨(hist.entries j).length,room⟩) real h
      direct pr cfg real h (t e) (hist.record j e.1 room) ψ
    else 0
  | .decap j ct t,hist,ψ =>
    if ct ∈ hist.entries j then direct pr cfg real h (t none) hist ψ
    else direct pr cfg real h
      (t (some (Figure5ChallengeFirstNoF.dec pr (cfg.keys j) cfg.g h cfg.f ct))) hist ψ

/-- Erase the known classical answer by swapping its basis label with the
blank label. The swap depends only on the branch, not on the oracle table. -/
private def resetGate (row : Setup p) (v : Pair p) : Unitary (Work p Z) :=
  fixedQuery (challengePort (Figure5MeasuredCCA.targetAddress row)) (fun _ => v)

/-- Refusals are receiver-local. A permitted challenge makes exactly one
ordinary G₂ read, observes the private answer and resets it before continuing. -/
def lower (pr : Ietf.Primitives) (cfg : Config p u cap) (real : Bool) (witness : Z) :
    Program p Z u → History p u cap → Tree p Z
  | .done E,_ => .done (visibleEvent E)
  | .abort,_ => .done ∅
  | .gate U t,hist => .gate (liftGate U) (lower pr cfg real witness t hist)
  | .g1 P t,hist => .gate (liftGate (fixedQuery P cfg.g)) (lower pr cfg real witness t hist)
  | .g2 P t,hist => .read (liftPort P) (lower pr cfg real witness t hist)
  | .finalHash P t,hist => .gate (liftGate (fixedQuery P cfg.f)) (lower pr cfg real witness t hist)
  | .observe L t,hist => .observe (fun w => (none,L w.2)) (fun o => lower pr cfg real witness (t o.2) hist)
  | .challenge j t,hist =>
    if room : (hist.entries j).length < cap then
      let row := cfg.slot j ⟨(hist.entries j).length,room⟩
      .read (challengePort (Figure5MeasuredCCA.targetAddress row)) (.observe (fun w => (w.1,witness))
        (fun w => match w.1 with
          | none => .done ∅
          | some v => let e := Figure5MeasuredCCA.publication pr row real v
                      .gate (resetGate row v) (lower pr cfg real witness (t e) (hist.record j e.1 room))))
    else .done ∅
  | .decap j ct t,hist =>
    if ct ∈ hist.entries j then lower pr cfg real witness (t none) hist
    else .decap (Figure5MeasuredCCA.request (cfg.receiver j) ct)
      (fun k => lower pr cfg real witness (t (some k)) hist)

open private Figure5MeasuredCCA.tagged Figure5MeasuredCCA.gate_tagged Figure5MeasuredCCA.read_tagged
  Figure5MeasuredCCA.observe_tagged Figure5MeasuredCCA.challenge_tagged Figure5MeasuredCCA.measure_challenge
  Figure5MeasuredCCA.done_tagged from SecurityProofs.Quantum.Figure5.MeasuredSource

private theorem reset_tagged (row : Setup p) (v : Pair p) (ψ : State Z) :
    resetGate row v (Figure5MeasuredCCA.tagged (some v) ψ) = Figure5MeasuredCCA.tagged none ψ := by
  ext ⟨i,z⟩
  change (if (Equiv.swap none (some v)).symm i = some v then ψ z else 0) = _
  have e : (Equiv.swap none (some v)).symm i = some v ↔ i = none := by
    rw [Equiv.symm_apply_eq]; simp
  by_cases hi : i = none
  · rw [if_pos (e.mpr hi)]; simp [Figure5MeasuredCCA.tagged,hi]
  · rw [if_neg (fun q => hi (e.mp q))]; simp [Figure5MeasuredCCA.tagged,hi]

variable [LinearOrder (Derive p)]

private theorem fixed_abort (pr : Ietf.Primitives) (h : G₂ p) (ψ : State (Work p Z)) :
    MeasNoRecord.fixed pr true h (.done ∅) ψ = 0 := by
  rw [MeasNoRecord.fixed_done]
  simp

private theorem fixed_lower_tagged (pr : Ietf.Primitives) (cfg : Config p u cap) (real : Bool) (witness : Z)
    (h : G₂ p) (P : Program p Z u) (hist : History p u cap) (ψ : State Z) :
    MeasNoRecord.fixed pr true h (lower pr cfg real witness P hist) (Figure5MeasuredCCA.tagged none ψ) =
      direct pr cfg real h P hist ψ := by
  induction P generalizing hist ψ with
  | done E => exact Figure5MeasuredCCA.done_tagged pr E h none ψ
  | abort => exact fixed_abort pr h _
  | gate U t ih | g1 U t ih | finalHash U t ih =>
    simp only [lower,direct,MeasNoRecord.fixed_gate,Figure5MeasuredCCA.gate_tagged]
    exact ih _ _
  | g2 P t ih =>
    rw [lower,direct,MeasNoRecord.fixed_read,Figure5MeasuredCCA.read_tagged]
    exact ih _ _
  | observe L t ih =>
    simp only [lower,direct,MeasNoRecord.fixed_observe,Fintype.sum_prod_type,Figure5MeasuredCCA.observe_tagged,
      apply_ite,MeasNoRecord.fixed_zero,Finset.sum_ite_eq',Finset.mem_univ,if_true]
    simp only [Finset.sum_ite_irrel,Finset.sum_const_zero,Finset.sum_ite_eq',Finset.mem_univ,if_true]
    apply Finset.sum_congr rfl; intro o _; exact ih o hist _
  | challenge j t ih =>
    by_cases room : (hist.entries j).length < cap
    · simp only [lower,direct,dif_pos room,MeasNoRecord.fixed_read,Figure5MeasuredCCA.challenge_tagged,
        MeasNoRecord.fixed_observe,Fintype.sum_prod_type,Figure5MeasuredCCA.measure_challenge,apply_ite,MeasNoRecord.fixed_zero]
      simp only [ite_and,Finset.sum_ite_irrel,Finset.sum_const_zero,Finset.sum_ite_eq',
        Finset.mem_univ,if_true]
      simp only [MeasNoRecord.fixed_gate,reset_tagged,publication_eq]
      exact ih _ _ _
    · simp only [lower,direct,dif_neg room,fixed_abort]
  | decap j ct t ih =>
    by_cases eq : ct ∈ hist.entries j
    · simp only [lower,direct,eq,if_true]; exact ih _ _ _
    · simp only [lower,direct,eq,if_false,MeasNoRecord.fixed_decap,Figure5MeasuredCCA.request_dec]
      exact ih _ _ _

/-- Pointwise in the table, before taking any average. The same `h` supplies
public coherent reads, adaptive challenge derivation, and real decapsulation. -/
theorem fixed_lower (pr : Ietf.Primitives) (cfg : Config p u cap) (real : Bool) (witness : Z)
    (h : G₂ p) (P : Program p Z u) (hist : History p u cap) (ψ : State Z) :
    MeasNoRecord.fixed pr true h (lower pr cfg real witness P hist) (fresh (p:=p) ψ) =
      direct pr cfg real h P hist ψ :=
  fixed_lower_tagged pr cfg real witness h P hist ψ

/-- The concrete starting ket is a tensor with one *shared* uniform table.
This equality covers the entire adaptive interaction, in either hidden branch. -/
theorem uniform_lower (pr : Ietf.Primitives) (cfg : Config p u cap) (real : Bool) (witness : Z)
    (P : Program p Z u) (hist : History p u cap) (ψ : State Z) :
    MeasNoRecord.run pr true (lower pr cfg real witness P hist) (uniformTable (fresh (p:=p) ψ)) =
      mean (PMF.uniformOfFintype (G₂ p)) (fun h => direct pr cfg real h P hist ψ) := by
  rw [MeasNoRecord.uniform_mean]; simp only [fixed_lower]
  congr 3 <;> apply Subsingleton.elim

/-- All request nodes, including those on zero-mass branches, satisfy `ok`. -/
def allRequests (ok : Request p (Derive p) → Prop) : Tree p Z → Prop
  | .done _ => True
  | .gate _ t | .read _ t => allRequests ok t
  | .observe _ t => ∀ o, allRequests ok (t o)
  | .decap r t => ok r ∧ ∀ k, allRequests ok (t k)

theorem lower_requests (pr : Ietf.Primitives) (cfg : Config p u cap) (real : Bool) (w : Z)
    (P : Program p Z u) (hist : History p u cap) (ok : Request p (Derive p) → Prop)
    (hon : ∀ j ct, ok (Figure5MeasuredCCA.request (cfg.receiver j) ct)) :
    allRequests ok (lower pr cfg real w P hist) := by
  induction P generalizing hist with
  | done | abort => trivial
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => exact ih hist
  | observe _ _ ih => exact fun o => ih o.2 hist
  | decap j ct t ih =>
    simp only [lower]
    split
    · exact ih none hist
    · exact ⟨hon j ct, fun k => ih (some k) hist⟩
  | challenge j t ih =>
    by_cases room : (hist.entries j).length < cap
    · simp only [lower,dif_pos room,allRequests]
      intro o
      cases e : o.1 with
      | none => simp only [e]; trivial
      | some v => simp only [e,allRequests]; apply ih
    · simp only [lower,dif_neg room,allRequests]

theorem lower_honest (base : Ietf.Primitives) (T : Table p)
    (coins : Fin u → KeyCoins p) (tape : Tape p u cap) (g : G₁ p) (f : F p)
    (real : Bool) (w : Z) (P : Program p Z u) (hist : History p u cap) :
    let pr := primitives p base T
    let cfg := generate pr coins tape g f
    allRequests (fun r => ∃ j : Fin u,
      honestKey p base T ((AlgebraicIetf.ops p base).matrixSeed (coins j).2.1) (coins j).1 r)
      (lower pr cfg real w P hist) := by
  apply lower_requests
  intro j ct
  exact ⟨j,honest_receiver base T coins tape g f j ct⟩

theorem lower_visible (pr : Ietf.Primitives) (cfg : Config p u cap) (real : Bool) (w : Z)
    (P : Program p Z u) (hist : History p u cap) : MeasNoRecord.visibleEnds (lower pr cfg real w P hist) := by
  induction P generalizing hist with
  | done E =>
    refine ⟨Finset.univ.filter (fun x : Work p Z => x.2 ∈ E),?_⟩
    ext x; simp [visibleEvent]
  | abort => exact ⟨∅, by simp⟩
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => exact ih hist
  | observe _ _ ih => exact fun o => ih o.2 hist
  | decap j ct t ih =>
    simp only [lower]
    split
    · exact ih none hist
    · exact fun k => ih (some k) hist
  | challenge j t ih =>
    by_cases room : (hist.entries j).length < cap
    · simp only [lower,dif_pos room,MeasNoRecord.visibleEnds]
      intro o
      cases e : o.1 with
      | none => simp only [e]; exact ⟨∅,by simp⟩
      | some v => simp only [e,MeasNoRecord.visibleEnds]; apply ih
    · simp only [lower,dif_neg room]
      exact ⟨∅,by simp⟩

/-- Certification with separate adversarial budgets for G₁/G₂, F, and
attempted decaps, and a fourth bound on issued challenges. Over-cap requests
abort and do not spend a slot; a refused decap *does* spend an attempted call. -/
def fits : Program p Z u → History p u cap → ℕ → ℕ → ℕ → ℕ → Prop
  | .done _,_,_,_,_,_ | .abort,_,_,_,_,_ => True
  | .gate _ t,hist,g,f,d,c => fits t hist g f d c
  | .g1 _ t,hist,g,f,d,c | .g2 _ t,hist,g,f,d,c => 0 < g ∧ fits t hist (g-1) f d c
  | .finalHash _ t,hist,g,f,d,c => 0 < f ∧ fits t hist g (f-1) d c
  | .observe _ t,hist,g,f,d,c => ∀ o, fits (t o) hist g f d c
  | .challenge j t,hist,g,f,d,c =>
    if room : (hist.entries j).length < cap then
      0 < c ∧ ∀ e, fits (t e) (hist.record j e.1 room) g f d (c-1)
    else True
  | .decap _ _ t,hist,g,f,d,c => 0 < d ∧ ∀ k, fits (t k) hist g f (d-1) c

/-- The measured `within` budget counts ordinary physical reads and real
instrument invocations separately. Public G₁/F queries cost no G₂ read.
Every issued challenge spends one physical read, regardless of its branch. -/
theorem lower_within (pr : Ietf.Primitives) (cfg : Config p u cap) (real : Bool) (w : Z)
    (P : Program p Z u) (hist : History p u cap) (g f d c G D : ℕ) (fit : fits P hist g f d c)
    (hg : g + c ≤ G) (hd : d ≤ D) : within (lower pr cfg real w P hist) G D := by
  induction P generalizing hist g f d c G D with
  | done | abort => trivial
  | gate _ _ ih => exact ih hist g f d c G D fit hg hd
  | g1 _ _ ih => exact ih hist (g-1) f d c G D fit.2 (by omega) hd
  | g2 _ _ ih =>
    obtain ⟨pos,tail⟩ := fit
    exact ⟨by omega,ih hist (g-1) f d c (G-1) D tail (by omega) hd⟩
  | finalHash _ _ ih => exact ih hist g (f-1) d c G D fit.2 hg hd
  | observe _ _ ih => exact fun o => ih o.2 hist g f d c G D (fit _) hg hd
  | decap j ct t ih =>
    obtain ⟨pos,tail⟩ := fit
    by_cases eq : ct ∈ hist.entries j
    · simp only [lower,if_pos eq]
      exact ih none hist g f (d-1) c G D (tail _) hg (by omega)
    · simp only [lower,if_neg eq,within]
      exact ⟨by omega,fun k => ih (some k) hist g f (d-1) c G (D-1) (tail _) hg (by omega)⟩
  | challenge j t ih =>
    by_cases room : (hist.entries j).length < cap
    · simp only [fits,dif_pos room] at fit
      obtain ⟨pos,tail⟩ := fit
      simp only [lower,dif_pos room,within]
      refine ⟨by omega,fun o => ?_⟩
      cases e : o.1 with
      | none => simp only [e]; trivial
      | some v =>
        simp only [e,within]
        exact ih _ _ g f d (c-1) (G-1) D (tail _) (by omega) hd
    · simp only [lower,dif_neg room,within]

/-- Source-only adversarial budgets; the challenger enforces the per-user
challenge cap itself. This simpler certificate works for any history. -/
def fitsPublic : Program p Z u → ℕ → ℕ → ℕ → Prop
  | .done _,_,_,_ | .abort,_,_,_ => True
  | .gate _ t,g,f,d => fitsPublic t g f d
  | .g1 _ t,g,f,d | .g2 _ t,g,f,d => 0 < g ∧ fitsPublic t (g-1) f d
  | .finalHash _ t,g,f,d => 0 < f ∧ fitsPublic t g (f-1) d
  | .observe _ t,g,f,d => ∀ o, fitsPublic (t o) g f d
  | .challenge _ t,g,f,d => ∀ e, fitsPublic (t e) g f d
  | .decap _ _ t,g,f,d => 0 < d ∧ ∀ k, fitsPublic (t k) g f (d-1)

def remaining (hist : History p u cap) : ℕ := ∑ j : Fin u, (cap - (hist.entries j).length)

@[simp] theorem remaining_empty : remaining (Hist.empty : History p u cap) = u * cap := by
  simp [remaining,Hist.empty]

theorem remaining_record (hist : History p u cap) (j : Fin u) (ct : Cipher p)
    (room : (hist.entries j).length < cap) : remaining hist = remaining (hist.record j ct room) + 1 := by
  have hj : j ∈ (Finset.univ : Finset (Fin u)) := Finset.mem_univ _
  unfold remaining
  rw [← Finset.sum_erase_add _ _ hj,
    ← Finset.sum_erase_add _ (fun i => cap - ((hist.record j ct room).entries i).length) hj]
  have same : (∑ i ∈ Finset.univ.erase j, (cap - ((hist.record j ct room).entries i).length)) =
      ∑ i ∈ Finset.univ.erase j, (cap - (hist.entries i).length) := by
    apply Finset.sum_congr rfl; intro i hi
    rw [Hist.record_other _ _ _ _ _ (Finset.mem_erase.mp hi).1]
  rw [same,Hist.record_self,List.length_cons]
  omega

theorem fits_of_public (P : Program p Z u) (hist : History p u cap) (g f d : ℕ)
    (h : fitsPublic P g f d) : fits P hist g f d (remaining hist) := by
  induction P generalizing hist g f d with
  | done | abort => trivial
  | gate _ _ ih => exact ih hist g f d h
  | g1 _ _ ih | g2 _ _ ih => exact ⟨h.1,ih hist (g-1) f d h.2⟩
  | finalHash _ _ ih => exact ⟨h.1,ih hist g (f-1) d h.2⟩
  | observe _ _ ih => exact fun o => ih o hist g f d (h o)
  | decap _ _ _ ih => exact ⟨h.1,fun k => ih k hist g f (d-1) (h.2 k)⟩
  | challenge j t ih =>
    by_cases room : (hist.entries j).length < cap
    · simp only [fits,dif_pos room]
      refine ⟨?_,fun e => ?_⟩
      · have hle : cap - (hist.entries j).length ≤ remaining hist :=
          Finset.single_le_sum (f := fun i : Fin u => cap - (hist.entries i).length)
            (fun _ _ => Nat.zero_le _) (Finset.mem_univ j)
        omega
      · rw [remaining_record hist j e.1 room, Nat.add_sub_cancel]
        exact ih e (hist.record j e.1 room) g f d (h e)
    · simp only [fits,dif_neg room]

/-- Fixed world: the public keys alone select both the initial state and the
program. The input state has an initially blank challenger register. -/
def treeFor (pr : Ietf.Primitives) (cfg : Config p u cap) (A : Strategy p Z u) (real : Bool) (w : Z) :
    Tree p Z := lower pr cfg real w (A.play cfg.pubs) Hist.empty

def stateFor (cfg : Config p u cap) (A : Strategy p Z u) : State (Work p Z) :=
  fresh (A.initial cfg.pubs)

theorem stateFor_norm (cfg : Config p u cap) (A : Strategy p Z u) : ‖stateFor cfg A‖ = 1 :=
  (Figure5MeasuredCCA.fresh_norm _).trans (A.unit cfg.pubs)

def boundedStrategy (A : Strategy p Z u) (b : QROM.Budget) : Prop :=
  ∀ pk, fitsPublic (A.play pk) b.q b.qF b.qD

/-- A sharper certificate may give any bound `c` on issued challenges.
Only public G₂ queries and the issued challenges spend the ordinary-read
budget; bounding public G₂ by the public total gives this stated cap. -/
theorem treeFor_within (pr : Ietf.Primitives) (cfg : Config p u cap) (A : Strategy p Z u)
    (real : Bool) (w : Z) (b : QROM.Budget) (c : ℕ)
    (fit : fits (A.play cfg.pubs) (Hist.empty : History p u cap) b.q b.qF b.qD c) :
    within (treeFor pr cfg A real w) (b.totalQueries + c) b.qD := by
  apply lower_within pr cfg real w _ Hist.empty b.q b.qF b.qD c _ _ fit
  · unfold QROM.Budget.totalQueries; omega
  · exact le_rfl

theorem treeFor_within_cap (pr : Ietf.Primitives) (cfg : Config p u cap) (A : Strategy p Z u)
    (real : Bool) (w : Z) (b : QROM.Budget) (fit : boundedStrategy A b) :
    within (treeFor pr cfg A real w) (b.totalQueries + u * cap) b.qD := by
  apply treeFor_within pr cfg A real w b
  simpa only [remaining_empty] using
    fits_of_public (A.play cfg.pubs) (Hist.empty : History p u cap) b.q b.qF b.qD (fit cfg.pubs)

theorem treeFor_queries (pr : Ietf.Primitives) (cfg : Config p u cap) (A : Strategy p Z u)
    (real : Bool) (w : Z) (b : QROM.Budget) (c : ℕ)
    (fit : fits (A.play cfg.pubs) (Hist.empty : History p u cap) b.q b.qF b.qD c) :
    MeasNoRecord.queries (treeFor pr cfg A real w) (b.totalQueries + c + b.qD) :=
  Figure5MeasuredCCA.queries_of_within _ _ _ (treeFor_within pr cfg A real w b c fit)

/-- Standalone honest multi-user source game. The uniform function tape has
independent entries over `(receiver, slot)`, each uniform over the product of
message, salt, and comparison key. It is independent of the keys and both
shared oracle sources. No claim about arbitrary `OracleComp` syntax is needed. -/
def sourceGame (base : Ietf.Primitives) (A : Strategy p Z u) (cap : ℕ) (real : Bool) : ℝ :=
  mean (flat (Fin u → KeyCoins p)) fun coins => mean (flat (Tape p u cap)) fun tape =>
    mean (tableLaw p) fun T => mean (flat (Raw p)) fun raw =>
      let pr := primitives p base T
      let v := restrictions p raw
      let cfg := generate pr coins tape v.1 v.2.2
      direct pr cfg real v.2.1 (A.play cfg.pubs) Hist.empty (A.initial cfg.pubs)

def loweredGame (base : Ietf.Primitives) (A : Strategy p Z u) (cap : ℕ) (real : Bool) (w : Z) : ℝ :=
  mean (flat (Fin u → KeyCoins p)) fun coins => mean (flat (Tape p u cap)) fun tape =>
    mean (tableLaw p) fun T => mean (flat (G₁ p)) fun g => mean (flat (F p)) fun f =>
      let pr := primitives p base T
      let cfg := generate pr coins tape g f
      MeasNoRecord.run pr true (treeFor pr cfg A real w) (uniformTable (stateFor cfg A))

/-- Exact equality of acceptance mass in either branch, over the same underlying
fixed key generation and ideal expansion law. Splitting the serialized ROM
only disintegrates its law; this is not a hybrid between challenge slots. -/
theorem source_law (base : Ietf.Primitives) (A : Strategy p Z u) (cap : ℕ) (real : Bool) (w : Z) :
    sourceGame base A cap real = loweredGame base A cap real w := by
  unfold sourceGame loweredGame
  apply congrArg (mean (flat (Fin u → KeyCoins p))); funext coins
  apply congrArg (mean (flat (Tape p u cap))); funext tape
  apply congrArg (mean (tableLaw p)); funext T
  let eval := fun (g : G₁ p) (h : G₂ p) (f : F p) =>
    let pr := primitives p base T
    let cfg := generate pr coins tape g f
    direct pr cfg real h (A.play cfg.pubs) Hist.empty (A.initial cfg.pubs)
  change (mean (flat (Raw p)) fun raw => let v := restrictions p raw; eval v.1 v.2.1 v.2.2) = _
  rw [Figure5MeasuredCCA.mean_xof eval]
  apply congrArg (mean (flat (G₁ p))); funext g
  apply congrArg (mean (flat (F p))); funext f
  let pr := primitives p base T
  let cfg := generate pr coins tape g f
  have eq := uniform_lower pr cfg real w (A.play cfg.pubs) Hist.empty (A.initial cfg.pubs)
  simpa only [eval,pr,cfg,treeFor,stateFor,SHAKEMatrix.flat] using eq.symm

end
end Frodo.Security.Figure5MeasuredMulti
