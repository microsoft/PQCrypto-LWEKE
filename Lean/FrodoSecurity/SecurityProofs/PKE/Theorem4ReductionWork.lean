import SecurityProofs.PKE.PivotInverse
import SecurityProofs.PKE.Theorem4Work

/-! A counted implementation of the uniform-secret distinguisher. Binary and
modular operations have independent weights, so the bounds apply to each
arithmetic operation separately. Materialization, memory access and indexing
are outside this arithmetic model. -/
namespace Frodo.Security.NormalForm.PivotWork
open Matrix NormalGame PivotAlgorithm PivotInverse
open scoped Matrix BigOperators
open private tabulate tabulate_eq view store view_store from SecurityProofs.PKE.Theorem4Work
open private PivotAlgorithm.scan PivotAlgorithm.scan_spec from SecurityProofs.PKE.PivotAlgorithm
open private PivotInverse.history_length from SecurityProofs.PKE.PivotInverse
set_option maxHeartbeats 800000

structure Prices where
  binary : Weights
  modular : Weights
  zeroCheck : ℕ
  parityRead : ℕ
  bitLift : ℕ

private def visit (w : Weights) (n : ℕ) := 2*n*(w.mul+w.sub)

private def elim (w : Weights) : List (Witness n) → Vec n → Vec n → (Vec n × Vec n) × ℕ
  | [],x,c => ((x,c),0)
  | b::bs,x,c =>
    let ((z,v),k) := elim w bs x c
    let a := z b.step.column
    ((storeRow (z-a • b.step.row),storeRow (v-a • b.coeff)),k+visit w n)

private theorem elim_spec (w : Weights) (s : List (Witness n)) (x c : Vec n) :
    elim w s x c = (eliminate s x c,s.length*visit w n) := by
  induction s with
  | nil => simp [elim,eliminate]
  | cons b l ih => simp only [elim,ih,eliminate,List.length_cons,Nat.succ_mul]

private def history (w : Prices) (A : Sq n F) : List (Fin n) → List (Witness n) × ℕ
  | [] => ([],0)
  | i::is =>
    let (old,c₀) := history w A is
    let ((v,c),c₁) := elim w.binary old (A i) (Pi.single i 1)
    let (j,tests) := PivotAlgorithm.scan v (List.finRange n)
    let steps := match j with | none => old | some a => ⟨⟨i,a,v⟩,c⟩ :: old
    (steps,c₀+c₁+tests*w.zeroCheck)

private def historyUnit (w : Prices) (n : ℕ) := n*(visit w.binary n+w.zeroCheck)

private theorem history_spec (w : Prices) (A : Sq n F) (l : List (Fin n)) :
    (history w A l).1 = prepare A l ∧ (history w A l).2 ≤ l.length*historyUnit w n := by
  induction l with
  | nil => simp [history,prepare]
  | cons i is ih =>
    let x := (eliminate (prepare A is) (A i) (Pi.single i 1)).1
    have h := PivotAlgorithm.scan_spec x (List.finRange n)
    have b₁ := Nat.mul_le_mul_right (visit w.binary n) (PivotInverse.history_length A is)
    have b₂ := Nat.mul_le_mul_right w.zeroCheck (h.2.trans_eq (List.length_finRange))
    constructor
    · simp only [history,ih.1,elim_spec,prepare,firstOne]
      change (match (PivotAlgorithm.scan x (List.finRange n)).1 with | none => _ | some _ => _) = _
      rw [h.1]
      rfl
    · simp only [history,ih.1,elim_spec,List.length_cons,Nat.succ_mul]
      change (history w A is).2 + (prepare A is).length * visit w.binary n +
        (PivotAlgorithm.scan x (List.finRange n)).2 * w.zeroCheck ≤ _
      exact (Nat.add_le_add (Nat.add_le_add ih.2 b₁) b₂).trans_eq (by unfold historyUnit; ring)

private def binCost (w : Prices) (n : ℕ) : ℕ :=
  n*historyUnit w n + n*(n*visit w.binary n + n*w.binary.neg)

private def binary (w : Prices) (A : Sq n F) : Sq n F × ℕ :=
  let (h,c₀) := history w A (List.finRange n)
  let (out,c₁) := tabulate n fun i =>
    let ((_,a),c) := elim w.binary h (Pi.single i 1) 0
    let (vs,d) := tabulate n fun j => (-a j,w.binary.neg)
    (vs,c+d)
  (view out,c₀+c₁)

private theorem binary_spec (w : Prices) (A : Sq n F) :
    (binary w A).1 = binaryInverse A ∧ (binary w A).2 ≤ binCost w n := by
  let l := List.finRange n
  have hs := history_spec w A l
  have hl : l.length=n := List.length_finRange
  rw [hl] at hs
  simp only [binary,elim_spec,tabulate_eq,show history w A (List.finRange n) = (prepare A l,(history w A l).2)
    from Prod.ext hs.1 rfl]
  constructor
  · ext i j
    simp [view,binaryInverse,storeMatrix,l]
  · unfold binCost
    have cost := Nat.mul_le_mul_right (visit w.binary n) (PivotInverse.history_length A l)
    exact Nat.add_le_add hs.2 (Nat.mul_le_mul_left n (Nat.add_le_add_right cost _))

private def finish (w : Prices) (d : ℕ) (P : Sq n (RingQ d)) (b : Col (RingQ d) n)
    (z : Mtx (RingQ d) m n × Col (RingQ d) m) (test : Mtx (RingQ d) m n × Col (RingQ d) m → X) :
    X × ℕ :=
  let (V,c₀) := binary w (view (store (P.map (parity d))))
  let (H,c₁) := liftSteps w.modular P (PivotInverse.bitLift d V) (Nat.clog 2 (d+1))
  let (out,c₂) := transform w.modular H b z
  (test out,c₀+c₁+c₂+n*n*(w.parityRead+w.bitLift)+w.modular.test)

def finishBudget (w : Prices) (d n m : ℕ) : ℕ :=
  binCost w n + Nat.clog 2 (d+1)*stepCost w.modular n + transformCost w.modular m n +
    n*n*(w.parityRead+w.bitLift) + w.modular.test

private theorem finish_spec (w : Prices) (d : ℕ) (P : Sq n (RingQ d)) (b : Col (RingQ d) n)
    (z : Mtx (RingQ d) m n × Col (RingQ d) m) (test : Mtx (RingQ d) m n × Col (RingQ d) m → X) :
    (finish w d P b z test).1 = test (-(z.1*invert d P), z.2-(z.1*invert d P) *ᵥ b) ∧
    (finish w d P b z test).2 ≤ finishBudget w d n m := by
  have h := binary_spec w (P.map (parity d))
  have hi : invert d P = iterate P (PivotInverse.bitLift d (binaryInverse (P.map (parity d)))) (Nat.clog 2 (d+1)) := by
    simp only [invert,liftInverse,liftDense_eq,read_freeze]
  simp only [finish,view_store,liftSteps_eq,transform_eq,h.1,hi,finishBudget,true_and]
  omega

private def takeRows (reject : X) (d : ℕ) (Y : Mtx (RingQ d) t n) (b : Col (RingQ d) t)
    (z : Mtx (RingQ d) m n × Col (RingQ d) m) (test : Mtx (RingQ d) m n × Col (RingQ d) m → X)
    (w : Prices) (rows : List (Step n t)) : X × ℕ :=
  if h : rows.length = n then
    let pick := fun i : Fin n => (rows.get (Fin.cast h.symm i)).index
    finish w d (view (store (Y.submatrix pick id))) (b ∘ pick) z test
  else (reject,0)

private def preCost (w : Prices) (t n ops checks : ℕ) :=
  t*n*w.parityRead + ops*n*(w.binary.mul+w.binary.sub) + checks*w.zeroCheck

/-- A single traversal constructs the selected indices and caches the input
parities. A failed prefix returns immediately. A successful prefix performs
binary inversion, Newton lifting, sample transformation and one target call. -/
def runWith (reject : X) (w : Prices) (d : ℕ) (test : Mtx (RingQ d) m n × Col (RingQ d) m → X)
    (Y : Mtx (RingQ d) t n) (b : Col (RingQ d) t) (z : Mtx (RingQ d) m n × Col (RingQ d) m) :
    X × ℕ :=
  let c := runCounted (view (store (Y.map (parity d)))) (List.finRange t)
  let (value,k) := takeRows reject d Y b z test w c.rows
  (value,preCost w t n c.rowOps c.bitTests+k)

/-- The PMF interpretation has the same abort output as NormalGame.reduce. -/
noncomputable abbrev run (w : Prices) (d : ℕ) (test : Mtx (RingQ d) m n × Col (RingQ d) m → PMF Bool)
    (Y : Mtx (RingQ d) t n) (b : Col (RingQ d) t) (z : Mtx (RingQ d) m n × Col (RingQ d) m) :=
  runWith (PMF.pure false) w d test Y b z

theorem run_eq (w : Prices) (d : ℕ) (test : Mtx (RingQ d) m n × Col (RingQ d) m → PMF Bool)
    (Y : Mtx (RingQ d) t n) (b : Col (RingQ d) t) (z : Mtx (RingQ d) m n × Col (RingQ d) m) :
    (run w d test Y b z).1 = NormalGame.reduce (PivotInverse.select d n t) test Y b z := by
  have h := operation_bound (Y.map (parity d))
  simp only [run,runWith,view_store,h.1]
  simp only [takeRows,NormalGame.reduce,PivotInverse.select]
  split
  · rename_i yes
    simp only [view_store,storeMatrix_eq,NormalGame.runPivot]
    exact (finish_spec ..).1
  · rfl

/-- Weighted bound on all arithmetic in one invocation, with an arbitrary
separate price for calling the downstream decision procedure. -/
def budget (w : Prices) (d n t m : ℕ) : ℕ :=
  preCost w t n (t*n) (t*n) + finishBudget w d n m

theorem run_le (w : Prices) (d : ℕ) (test : Mtx (RingQ d) m n × Col (RingQ d) m → PMF Bool)
    (Y : Mtx (RingQ d) t n) (b : Col (RingQ d) t) (z : Mtx (RingQ d) m n × Col (RingQ d) m) :
    (run w d test Y b z).2 ≤ budget w d n t m := by
  obtain ⟨eq,ro,bt,_⟩ := operation_bound (Y.map (parity d))
  simp only [run,runWith,view_store,budget]
  apply Nat.add_le_add
  · unfold preCost
    exact Nat.add_le_add (Nat.add_le_add_left
      (Nat.mul_le_mul_right _ (Nat.mul_le_mul_right n ro)) _) (Nat.mul_le_mul_right _ bt)
  · unfold takeRows
    split
    · exact (finish_spec ..).2
    · exact Nat.zero_le _

/-- The very same uniform-secret source distributions used in Theorem 4
can call this measured implementation for either retained sample size. -/
theorem source_games (w : Prices) (d n k m : ℕ) (χ : PMF (RingQ d))
    (test : Mtx (RingQ d) m n × Col (RingQ d) m → PMF Bool) :
    let counted := fun (Y : Mtx (RingQ d) (n+k) n) b z => (run w d test Y b z).1
    let original := NormalGame.reduce (PivotInverse.select d n (n+k)) test
    NormalGame.sourceReal χ counted = NormalGame.sourceReal χ original ∧
      NormalGame.sourceIdeal counted = NormalGame.sourceIdeal original := by
  simp only [run_eq, and_self]

/-- Expanded scalar bound. The binary phase consists of selection,
elimination-history preparation and n unit-row solves. The modular phase
has ceil(log₂(d+1)) lifting steps and m retained rows to transform. -/
theorem budget_formula (w : Prices) (d n t m : ℕ) :
    budget w d n t m =
      (t*n*n+4*n^3)*(w.binary.mul+w.binary.sub) +
      (t*n+n^2)*(w.zeroCheck+w.parityRead) + n^2*(w.binary.neg+w.bitLift) +
      Nat.clog 2 (d+1)*(2*n^3*(w.modular.mul+w.modular.add) + n^2*(w.modular.sub+w.modular.add)) +
      (m*n^2+m*n)*(w.modular.mul+w.modular.add) + m*n*w.modular.neg + m*w.modular.sub + w.modular.test := by
  unfold budget preCost finishBudget binCost historyUnit visit stepCost transformCost
  ring

/-- The measured reduction attains the Theorem 4 advantage bound and
satisfies the arithmetic budget on every input, for every price vector. -/
theorem counted_theorem4 (w : Prices) (d n k m : ℕ) (χ : PMF (RingQ d))
    (test : Mtx (RingQ d) m n × Col (RingQ d) m → PMF Bool) :
    let B := fun (Y : Mtx (RingQ d) (n+k) n) b z => (run w d test Y b z).1
    (|Hybrid.win (normalReal χ test) - Hybrid.win (normalIdeal test)| ≤
      |Hybrid.win (sourceReal χ B) - Hybrid.win (sourceIdeal B)| + 1/(2:ℝ)^k) ∧
    (∀ (Y : Mtx (RingQ d) (n+k) n) b z, (run w d test Y b z).2 ≤ budget w d n (n+k) m) := by
  constructor
  · simpa only [run_eq] using PivotInverse.theorem4 (m:=m) (n:=n) d k χ test
  · exact fun _ _ _ => run_le .. 

end Frodo.Security.NormalForm.PivotWork
