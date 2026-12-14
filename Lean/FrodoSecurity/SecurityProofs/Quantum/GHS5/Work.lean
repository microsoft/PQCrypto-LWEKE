import SecurityProofs.Quantum.GHS5.Theorem5

/-! Worst-case online work of both Theorem 5 strategies. A branch pays for
one continuation at each classical reply. Maxima include all replies, even
those of zero probability. Costs refer to the running strategy, with its
initial state and input keys supplied. Setup charges are explicit. -/
namespace Frodo.Security.GHS5.Work
open QuantumPuncture QuantumDecapInstrument.Sequence
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 400000

variable {PK M R C S K Z : Type} {u c : ℕ}
  [Fintype PK] [Fintype M] [Fintype R] [Fintype C] [Fintype S] [Fintype K] [Fintype Z]

/-- Prices for a single execution. A local challenge includes drawing G,
encrypting and producing a real or replacement key. Checking the exclusion
list and adding an issued triple have separate prices. A solver decryption
step reserves one comparison and a private classical key computation.
Terminal output is free except for a failure submission. -/
structure Rates (Z : Type) [Fintype Z] where
  gate : Unitary Z → ℕ
  measure : (Z → Z) → ℕ
  readG : ℕ
  readH : ℕ
  challenge : ℕ
  decap : ℕ
  insert : ℕ
  lookup : ℕ
  extract : ℕ
  readKey : ℕ
  localChallenge : ℕ
  decrypt : ℕ
  compare : ℕ
  privateKey : ℕ
  submit : ℕ

private theorem all {I : Type} [Fintype I] {f : I → ℕ} {n : ℕ}
    (h : ∀ i, f i ≤ n) : Finset.univ.sup f ≤ n :=
  Finset.sup_le fun i _ => h i

private theorem one {I : Type} [Fintype I] (f : I → ℕ) (i : I) : f i ≤ Finset.univ.sup f :=
  Finset.le_sup (Finset.mem_univ i)

def source (r : Rates Z) : Plan u c PK M R C S K Z → ℕ
  | .done _ => 0
  | .gate U t => r.gate U + source r t
  | .readG _ t => r.readG + source r t
  | .readH _ t => r.readH + source r t
  | .observe f t => r.measure f + Finset.univ.sup fun j => source r (t j)
  | .challenge _ t => r.challenge + Finset.univ.sup fun o => source r (t o)
  | .decap _ _ _ t => r.decap + Finset.univ.sup fun o => source r (t o)

/-- Exclusion checks happen on the original requests. A forbidden request
stops the compiled strategy before it emits an extraction. -/
def checks : Plan u c PK M R C S K Z → ℕ
  | .done _ => 0
  | .gate _ t | .readG _ t | .readH _ t => checks t
  | .observe _ t => Finset.univ.sup fun j => checks (t j)
  | .challenge _ t => Finset.univ.sup fun o => checks (t o)
  | .decap _ _ _ t => 1 + Finset.univ.sup fun o => checks (t o)

/-- Cost of the actual CPA syntax, including the read on a hit. -/
def cpa (r : Rates Z) : CPA u c PK M R C S K Z → ℕ
  | .done _ => 0
  | .gate U t => r.gate U + cpa r t
  | .readG _ t => r.readG + cpa r t
  | .readH _ t => r.readH + cpa r t
  | .observe f t => r.measure f + Finset.univ.sup fun j => cpa r (t j)
  | .challenge _ t => r.challenge + r.insert + Finset.univ.sup fun o => cpa r (t o)
  | .extract _ _ _ t => r.extract + Finset.univ.sup fun a => cpa r (t a)
  | .readKey _ t => r.readKey + Finset.univ.sup fun k => cpa r (t k)

/-- Direct G queries and challenge draws are separate. A simulated quantum
H query is a fixed-table gate in the actual solver syntax. -/
def ffp (r : Rates Z) : FFP.Program u PK M R C S Z → ℕ
  | .abort => 0
  | .submit .. => r.submit
  | .gate U t => r.gate U + ffp r t
  | .read _ t => r.readG + ffp r t
  | .observe f t => r.measure f + Finset.univ.sup fun j => ffp r (t j)
  | .draw _ t => r.localChallenge + r.insert + Finset.univ.sup fun y => ffp r (t y)
  | .extract _ _ _ t => r.extract + Finset.univ.sup fun a => ffp r (t a)
  | .decrypt _ _ _ t => r.decrypt + r.compare + r.privateKey + Finset.univ.sup fun m => ffp r (t m)

def Rates.extraB (r : Rates Z) := r.extract + r.readKey - r.decap

def Rates.extraC (r : Rates Z) :=
  r.extract + r.decrypt + r.compare + r.privateKey + r.submit - r.decap

def Rates.extraChallenge (r : Rates Z) := r.localChallenge + r.insert - r.challenge

theorem checks_le (A : Plan u c PK M R C S K Z) (slots : Finset (Slot u c)) (g h d : ℕ)
    (cap : A.Bounded slots g h d) : checks A ≤ d := by
  induction A generalizing slots g h d with
  | done => exact Nat.zero_le _
  | gate _ _ ih => exact ih _ _ _ _ cap
  | readG _ _ ih | readH _ _ ih => exact ih _ _ _ _ cap.2
  | observe _ _ ih => exact all fun j => ih j _ _ _ _ (cap j)
  | challenge _ _ ih => exact all fun o => ih o _ _ _ _ (cap.2 o)
  | decap _ _ _ _ ih =>
    obtain ⟨pos,rest⟩ := cap
    have bound := all fun o => ih o _ _ _ _ (rest o)
    rw [checks]
    omega

private theorem spend (n k : ℕ) (hn : 0 < n) : n*k = (n-1)*k+k := by
  rw [← Nat.succ_mul,show (n-1).succ = n by omega]

private theorem branch {I : Type} [Fintype I] {f : I → ℕ} {k n : ℕ}
    (room : k ≤ n) (h : ∀ i, k + f i ≤ n) : k + Finset.univ.sup f ≤ n := by
  suffices Finset.univ.sup f ≤ n-k by omega
  exact all fun i => by have := h i; omega

theorem cpa_bound (r : Rates Z) (pk : Fin u → PK) (A : Plan u c PK M R C S K Z)
    (l : History u C S) (slots : Finset (Slot u c)) (g h d : ℕ)
    (cap : A.Bounded slots g h d) :
    cpa r (A.toCPA pk l) ≤ source r A + slots.card*r.insert + d*r.extraB := by
  induction A generalizing l slots g h d with
  | done => exact Nat.zero_le _
  | gate _ _ ih =>
    rw [Plan.toCPA,cpa,source]
    exact (Nat.add_le_add_left (ih l _ _ _ _ cap) _).trans_eq (by omega)
  | readG _ _ ih | readH _ _ ih =>
    rw [Plan.toCPA,cpa,source]
    exact (Nat.add_le_add_left (ih l _ _ _ _ cap.2) _).trans_eq (by omega)
  | observe _ t ih =>
    rw [Plan.toCPA,cpa,source]
    refine branch (by omega) ?_
    intro j
    have next := ih j l _ _ _ _ (cap j)
    have prev := one (fun o => source r (t o)) j
    omega
  | challenge j t ih =>
    obtain ⟨mem,rest⟩ := cap
    have pos := Finset.card_pos.mpr ⟨j,mem⟩
    rw [Plan.toCPA,cpa,source,spend _ r.insert pos]
    refine branch (by omega) ?_
    intro o
    have next := ih o ((j.1,o.1,o.2.1)::l) _ _ _ _ (rest o)
    rw [Finset.card_erase_of_mem mem] at next
    have prev := one (fun a => source r (t a)) o
    omega
  | decap i ct s t ih =>
    obtain ⟨pos,rest⟩ := cap
    have fee : r.extract + r.readKey ≤ r.decap + r.extraB := by unfold Rates.extraB; omega
    rw [Plan.toCPA]
    split
    · exact Nat.zero_le _
    rw [cpa,source,spend _ r.extraB pos]
    refine branch (by omega) ?_
    rintro (_ | a)
    · dsimp only
      have next := ih none l _ _ _ _ (rest none)
      have prev := one (fun j => source r (t j)) none
      omega
    · rw [cpa,← add_assoc]
      refine branch (by omega) ?_
      intro k
      have next := ih (some k) l _ _ _ _ (rest (some k))
      have prev := one (fun j => source r (t j)) (some k)
      omega

theorem ffp_bound (r : Rates Z) (enc : PK → M → R → C) (pk : Fin u → PK)
    (z : R) (salt : Slot u c → S) (w : Tape u c PK M C S K) (b : Bool) (extraH : ℕ)
    (privateH : ∀ p : Port (PK × M × C × S) K Z, r.gate (fixedQuery p w.1) ≤ r.readH + extraH)
    (A : Plan u c PK M R C S K Z) (l : History u C S)
    (slots : Finset (Slot u c)) (g h d : ℕ) (cap : A.Bounded slots g h d) :
    ffp r (FFP.solver enc pk z salt w b A l) ≤
      source r A + h*extraH + slots.card*r.extraChallenge + d*r.extraC := by
  induction A generalizing l slots g h d with
  | done => exact Nat.zero_le _
  | gate _ _ ih =>
    rw [FFP.solver,ffp,source]
    exact (Nat.add_le_add_left (ih l _ _ _ _ cap) _).trans_eq (by omega)
  | readG _ _ ih =>
    rw [FFP.solver,ffp,source]
    exact (Nat.add_le_add_left (ih l _ _ _ _ cap.2) _).trans_eq (by omega)
  | readH p _ ih =>
    rw [FFP.solver,ffp,source,spend _ extraH cap.1]
    have next := ih l _ _ _ _ cap.2
    have fee := privateH p
    omega
  | observe _ t ih =>
    rw [FFP.solver,ffp,source]
    refine branch (by omega) ?_
    intro j
    have next := ih j l _ _ _ _ (cap j)
    have prev := one (fun o => source r (t o)) j
    omega
  | challenge j t ih =>
    obtain ⟨mem,rest⟩ := cap
    have pos := Finset.card_pos.mpr ⟨j,mem⟩
    have fee : r.localChallenge + r.insert ≤ r.challenge + r.extraChallenge := by
      unfold Rates.extraChallenge
      omega
    rw [FFP.solver,ffp,source,spend _ r.extraChallenge pos]
    refine branch (by omega) ?_
    intro y
    let msg := w.2.1 j
    let s := salt j
    let p := pk j.1
    let ct := enc p msg y
    let o := (ct,s,if b then w.1 (p,msg,ct,s) else w.2.2 j)
    have next := ih o ((j.1,ct,s)::l) _ _ _ _ (rest o)
    rw [Finset.card_erase_of_mem mem] at next
    have prev := one (fun a => source r (t a)) o
    dsimp only [o,ct,p,s,msg] at next prev ⊢
    omega
  | decap i ct s t ih =>
    obtain ⟨pos,rest⟩ := cap
    have fee : r.extract + r.decrypt + r.compare + r.privateKey + r.submit ≤ r.decap + r.extraC := by
      unfold Rates.extraC
      omega
    rw [FFP.solver]
    split
    · exact Nat.zero_le _
    rw [ffp,source,spend _ r.extraC pos]
    refine branch (by omega) ?_
    rintro (_ | a)
    · dsimp only
      have next := ih none l _ _ _ _ (rest none)
      have prev := one (fun o => source r (t o)) none
      omega
    · rw [ffp,← add_assoc]
      refine branch (by omega) ?_
      intro m
      split
      · let o := Plan.outcome w.1 (pk i) ct s (some a)
        have next := ih o l _ _ _ _ (rest o)
        have prev := one (fun q => source r (t q)) o
        dsimp only [o] at next prev
        omega
      · rw [ffp]
        omega

/-- A conservative online bill. Reserve each strategy's setup, the checks
on the original requests and the maximum over its actual compiled branches. -/
def timeB (r : Rates Z) (setup : ℕ) (A : Adversary u c PK M R C S K Z) (pk : Fin u → PK) :=
  setup + checks (A.plan pk)*r.lookup + cpa r (A.toCPA.plan pk)

def timeC (r : Rates Z) (setup : ℕ) (A : Adversary u c PK M R C S K Z)
    (enc : PK → M → R → C) (pk : Fin u → PK) (z : R) (salt : Slot u c → S)
    (w : Tape u c PK M C S K) (b : Bool) :=
  setup + checks (A.plan pk)*r.lookup + ffp r (FFP.solver enc pk z salt w b (A.plan pk) [])

/-- The bounds hold for every key vector and every tape, including all
choices of challenge bit and all private H tables with the stated gate price.
For list-based exclusion, lookup may be priced for a scan of u*c entries. -/
theorem worst_case (r : Rates Z) (setupB setupC : ℕ) (A : Adversary u c PK M R C S K Z)
    (g h d : ℕ) (cap : A.Bounded g h d)
    (enc : PK → M → R → C) (pk : Fin u → PK) (z : R) (salt : Slot u c → S)
    (w : Tape u c PK M C S K) (b : Bool) (extraH : ℕ)
    (privateH : ∀ p : Port (PK × M × C × S) K Z, r.gate (fixedQuery p w.1) ≤ r.readH + extraH) :
    timeB r setupB A pk ≤ source r (A.plan pk) + setupB + u*c*r.insert + d*(r.lookup+r.extraB) ∧
    timeC r setupC A enc pk z salt w b ≤ source r (A.plan pk) + setupC +
      h*extraH + u*c*r.extraChallenge + d*(r.lookup+r.extraC) := by
  have count := Nat.mul_le_mul_right r.lookup (checks_le _ _ _ _ _ (cap pk))
  have cpuB := cpa_bound r pk _ [] _ _ _ _ (cap pk)
  have cpuC := ffp_bound r enc pk z salt w b extraH privateH _ [] _ _ _ _ (cap pk)
  have slots : (Finset.univ : Finset (Slot u c)).card = u*c := by
    simp only [Finset.card_univ,Slot,Fintype.card_prod,Fintype.card_fin]
  rw [slots] at cpuB cpuC
  simp only [timeB,timeC,Adversary.toCPA,Nat.mul_add]
  constructor <;> omega

/-- In the per-user game compare against the same source time. Charge
the public-key collision test separately in setupB and setupC. -/
theorem screen_le (r : Rates Z) (A : Adversary u c PK M R C S K Z) (pk : Fin u → PK) :
    source r (A.screen.plan pk) ≤ source r (A.plan pk) := by
  simp only [Adversary.screen]
  split
  · exact le_rfl
  · exact Nat.zero_le _

/-- Unit service model. One challenge step in either strategy includes
generating or requesting a challenge and recording the reply. The table,
tapes and initial state are supplied. A coherent private H evaluation is a
single gate. All terminal output is free. -/
def ideal (Z : Type) [Fintype Z] : Rates Z where
  gate _ := 1
  measure _ := 1
  readG := 1
  readH := 1
  challenge := 1
  decap := 1
  insert := 0
  lookup := 1
  extract := 1
  readKey := 1
  localChallenge := 1
  decrypt := 1
  compare := 1
  privateKey := 1
  submit := 0

/-- The additive O(d) running-time statement at unit service prices. -/
theorem paper (A : Adversary u c PK M R C S K Z) (g h d : ℕ) (cap : A.Bounded g h d)
    (enc : PK → M → R → C) (pk : Fin u → PK) (z : R) (salt : Slot u c → S)
    (w : Tape u c PK M C S K) (b : Bool) :
    timeB (ideal Z) 0 A pk ≤ source (ideal Z) (A.plan pk) + 2*d ∧
    timeC (ideal Z) 0 A enc pk z salt w b ≤ source (ideal Z) (A.plan pk) + 4*d := by
  have bounds := worst_case (ideal Z) 0 0 A g h d cap enc pk z salt w b 0 (fun _ => le_rfl)
  simpa [Rates.extraB,Rates.extraC,Rates.extraChallenge,ideal,Nat.mul_comm] using bounds

/-- Count the solver's classical G call, encryption, and private key
computation separately. Charge one insertion per new record. The lookup
price can depend on the number of issued triples. -/
def splitRates (Z : Type) [Fintype Z] (gate : Unitary Z → ℕ) (encCost keyCost lookup : ℕ) :
    Rates Z :=
  { ideal Z with
    gate := gate
    insert := 1
    lookup := lookup
    localChallenge := 1 + encCost + keyCost
    privateKey := keyCost }

/-- Seeded solver setup at one step per field element, message, salt,
replacement key and challenge bit. This matches the sampler in seeded_eq. -/
def seedSetup (h n d : ℕ) := (2*h+n+d) + 3*n + 1

theorem separate_costs (A : Adversary u c PK M R C S K Z) (g h d : ℕ)
    (cap : A.Bounded g h d) (enc : PK → M → R → C) (pk : Fin u → PK) (z : R)
    (salt : Slot u c → S) (w : Tape u c PK M C S K) (b : Bool)
    (gate : Unitary Z → ℕ) (encCost keyCost lookup extraH : ℕ)
    (privateH : ∀ p : Port (PK × M × C × S) K Z, gate (fixedQuery p w.1) ≤ 1 + extraH) :
    let r := splitRates Z gate encCost keyCost lookup
    timeB r 0 A pk ≤ source r (A.plan pk) + u*c + d*(lookup+1) ∧
    timeC r (seedSetup h (u*c) d) A enc pk z salt w b ≤ source r (A.plan pk) +
      seedSetup h (u*c) d + h*extraH + u*c*(encCost+keyCost+1) + d*(lookup+2+keyCost) := by
  intro r
  have bound := worst_case r 0 (seedSetup h (u*c) d) A g h d cap enc pk z salt w b extraH privateH
  have bfee : r.extraB = 1 := rfl
  have cfee : r.lookup + r.extraC = lookup + 2 + keyCost := by
    change lookup + (1 + 1 + 1 + keyCost + 0 - 1) = _
    omega
  have draw : r.extraChallenge = encCost + keyCost + 1 := by
    change 1 + encCost + keyCost + 1 - 1 = _
    omega
  rw [cfee,draw,bfee,show r.insert = 1 from rfl,Nat.mul_one,Nat.add_zero] at bound
  exact bound

/-- Even with zero decapsulations, one local challenge can cost more
than a forwarded challenge under the separate operation prices. -/
theorem one_challenge (enc : PK → M → R → C) (pk : Fin u → PK) (z : R)
    (salt : Slot u c → S) (w : Tape u c PK M C S K) (b : Bool) (j : Slot u c) :
    let A : Plan u c PK M R C S K Z := .challenge j fun _ => .done ∅
    let r := splitRates Z (fun _ => 1) 1 1 1
    A.Bounded Finset.univ 0 0 0 ∧ source r A = 1 ∧
      ffp r (FFP.solver enc pk z salt w b A []) = 4 := by
  intro A r
  have zero (I : Type) [Fintype I] : Finset.univ.sup (fun _ : I => (0 : ℕ)) = 0 :=
    Nat.le_antisymm (all fun _ => le_rfl) (Nat.zero_le _)
  refine ⟨⟨Finset.mem_univ j,fun _ => trivial⟩,?_,?_⟩
  · simp [A,r,source,splitRates,ideal,zero]
  · simp [A,r,FFP.solver,ffp,splitRates,ideal,zero]

end
end Frodo.Security.GHS5.Work
