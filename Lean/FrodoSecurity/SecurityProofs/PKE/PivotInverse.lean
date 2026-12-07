import SecurityProofs.PKE.PivotAlgorithm
import Mathlib.Data.Nat.Log
import Mathlib.Tactic.NoncommRing

/-! Executable inversion of an odd-determinant square minor by tracking binary
elimination coefficients and lifting the inverse to the power-of-two modulus. -/
namespace Frodo.Security.NormalForm.PivotInverse
open Matrix PivotAlgorithm
open scoped Matrix

abbrev Sq (n : Nat) (R : Type) := Matrix (Fin n) (Fin n) R

/-- Cache all matrix entries between products. -/
def storeMatrix (A : Sq n R) : Sq n R :=
  let entries := Vector.ofFn fun i => Vector.ofFn (A i)
  Matrix.of fun i j => (entries[i.val])[j.val]

@[simp] theorem storeMatrix_eq (A : Sq n R) : storeMatrix A = A := by
  ext i j
  simp [storeMatrix]

/-- One Newton–Schulz iteration, with the two matrix products separately materialized. -/
def newton [Ring R] (A H : Sq n R) : Sq n R :=
  let inner := storeMatrix (H*A)
  storeMatrix ((1 + (1 - inner)) * H)

def iterate [Ring R] (A H : Sq n R) : Nat → Sq n R
  | 0 => H
  | k+1 => newton A (iterate A H k)

theorem iterate_error [Ring R] (A H : Sq n R) (k : Nat) :
    1 - iterate A H k * A = (1 - H*A)^(2^k) := by
  induction k with
  | zero => simp [iterate]
  | succ k ih =>
    rw [Nat.pow_succ, pow_mul, ← ih]
    simp only [iterate,newton,storeMatrix_eq]
    noncomm_ring

def bitLift (d : Nat) (H : Sq n (ZMod 2)) : Sq n (RingQ d) :=
  storeMatrix (H.map (fun x => (x.val : RingQ d)))

private theorem parity_lift (d : Nat) (H : Sq n (ZMod 2)) :
    (bitLift d H).map (parity d) = H := by
  ext i j
  simp [bitLift,parity]

private theorem even_value (z : RingQ d) (h : parity d z = 0) :
    z = 2 * ((z.val / 2 : Nat) : RingQ d) := by
  have hz : ((z.val : Nat) : ZMod 2) = 0 := by
    rwa [← map_natCast (parity d), ZMod.natCast_zmod_val]
  have hd := (ZMod.natCast_eq_zero_iff _ _).mp hz
  have heq : z.val = 2 * (z.val/2) := by omega
  calc z = (z.val : RingQ d) := (ZMod.natCast_zmod_val z).symm
       _ = _ := by exact_mod_cast congrArg (fun m : Nat => (m : RingQ d)) heq

private theorem nilpotent (E : Sq n (RingQ d)) (h : E.map (parity d) = 0) :
    E^(d+1) = 0 := by
  let K : Sq n (RingQ d) := Matrix.of (fun i j => ((E i j).val / 2 : Nat))
  have fac : E = (2 : RingQ d) • K := by
    ext i j
    exact even_value _ (congrFun (congrFun h i) j)
  have modulus : (2 : RingQ d)^(d+1) = 0 := by
    exact_mod_cast (ZMod.natCast_self (2^(d+1)))
  rw [fac, smul_pow, modulus, zero_smul]

/-- Dense arrays make intermediate results values independently of how often
the mathematical matrix function will later be indexed. -/
abbrev Dense (n : Nat) (R : Type) := Vector (Vector R n) n

def freeze (A : Sq n R) : Dense n R := Vector.ofFn fun i => Vector.ofFn (A i)
def readDense (a : Dense n R) : Sq n R := Matrix.of fun i j => a[i.val][j.val]

@[simp] theorem read_freeze (A : Sq n R) : readDense (freeze A) = A := by
  ext i j
  simp [readDense,freeze]

def liftDense [Ring R] (A H : Dense n R) : Nat → Dense n R
  | 0 => H
  | k+1 =>
    let previous := liftDense A H k
    let product := freeze (readDense previous * readDense A)
    freeze ((1 + (1 - readDense product)) * readDense previous)

theorem liftDense_eq [Ring R] (A H : Dense n R) (k : Nat) :
    readDense (liftDense A H k) = iterate (readDense A) (readDense H) k := by
  induction k with
  | zero => rfl
  | succ k ih => simp [liftDense,iterate,newton,ih]

/-- The iteration count depends solely on the public modulus width. -/
def liftInverse (d : Nat) (A : Sq n (RingQ d)) (B : Sq n (ZMod 2)) : Sq n (RingQ d) :=
  readDense (liftDense (freeze A) (freeze (bitLift d B)) (Nat.clog 2 (d+1)))

theorem liftInverse_spec (A : Sq n (RingQ d)) (B : Sq n (ZMod 2))
    (h : B * A.map (parity d) = 1) :
    liftInverse d A B * A = 1 ∧ A * liftInverse d A B = 1 := by
  let f : Sq n (RingQ d) →+* Sq n (ZMod 2) := (parity d).mapMatrix
  have hzero : (1 - bitLift d B * A).map (parity d) = 0 := by
    change f (1 - bitLift d B * A) = 0
    rw [map_sub,map_mul,map_one]
    change 1 - (bitLift d B).map (parity d) * A.map (parity d) = 0
    rw [parity_lift,h,sub_self]
  have hz := pow_eq_zero_of_le (Nat.le_pow_clog (by decide : 1 < 2) (d+1))
    (nilpotent _ hzero)
  have defect := iterate_error A (bitLift d B) (Nat.clog 2 (d+1))
  rw [hz] at defect
  have left : liftInverse d A B * A = 1 := by
    simpa only [liftInverse,liftDense_eq,read_freeze] using (sub_eq_zero.mp defect).symm
  exact ⟨left, mul_eq_one_comm.mp left⟩

/-- Alongside each reduced row keep coefficients expressing it in the original rows. -/
structure Witness (n : Nat) where
  step : Step n n
  coeff : Vec n

def eliminate : List (Witness n) → Vec n → Vec n → Vec n × Vec n
  | [],x,c => (x,c)
  | b::bs,x,c =>
    let res := eliminate bs x c
    let a := res.1 b.step.column
    (storeRow (res.1 - a • b.step.row), storeRow (res.2 - a • b.coeff))

private theorem elim_fst (s : List (Witness n)) (x c : Vec n) :
    (eliminate s x c).1 = residual (s.map Witness.step) x := by
  induction s with
  | nil => rfl
  | cons b bs ih => simp [eliminate,PivotAlgorithm.residual,ih]

private def consistent (A : Sq n F) (s : List (Witness n)) : Prop :=
  ∀ b ∈ s, b.coeff ᵥ* A = b.step.row

private theorem conservation (A : Sq n F) (s : List (Witness n)) (h : consistent A s) (x a : Vec n) :
    (eliminate s x a).1 - (eliminate s x a).2 ᵥ* A = x - a ᵥ* A := by
  induction s with
  | nil => rfl
  | cons b bs ih =>
    have hc : b.coeff ᵥ* A = b.step.row := h b (by simp)
    have hi := ih (fun e he => h e (List.mem_cons_of_mem _ he))
    dsimp only [eliminate]
    simp only [storeRow_eq, Matrix.sub_vecMul, Matrix.smul_vecMul, hc]
    rw [← hi]
    abel

def prepare (A : Sq n F) : List (Fin n) → List (Witness n)
  | [] => []
  | i::is =>
    let s := prepare A is
    let (v,c) := eliminate s (A i) (Pi.single i 1)
    match firstOne v with
    | none => s
    | some j => ⟨⟨i,j,v⟩,c⟩ :: s

private theorem prepare_spec (A : Sq n F) (l : List (Fin n)) :
    (prepare A l).map Witness.step = run A l ∧ consistent A (prepare A l) := by
  induction l with
  | nil => exact ⟨rfl,by intro e he; simp [prepare] at he⟩
  | cons i is ih =>
    obtain ⟨hm,hc⟩ := ih
    have hc' := conservation A (prepare A is) hc (A i) (Pi.single i 1)
    have hsi : Pi.single i (1 : F) ᵥ* A = A i := by
      funext j; simp [Matrix.vecMul, dotProduct, Pi.single_apply]
    rw [hsi, sub_self, sub_eq_zero] at hc'
    have eqv := elim_fst (prepare A is) (A i) (Pi.single i 1)
    rw [hm] at eqv
    simp only [prepare,run,extend,eqv]
    split
    · rename_i he
      simpa only [he] using And.intro hm hc
    · rename_i j he
      refine ⟨by simp [hm,he],?_⟩
      intro e he
      rcases List.mem_cons.mp he with rfl | he
      · exact hc'.symm.trans eqv
      · exact hc e he

/-- Solve every unit row against the binary matrix using the same elimination history. -/
def binaryInverse (A : Sq n F) : Sq n F :=
  let history := prepare A (List.finRange n)
  storeMatrix (Matrix.of fun i => -(eliminate history (Pi.single i 1) 0).2)

theorem binaryInverse_spec (A : Sq n F) (hu : IsUnit A) : binaryInverse A * A = 1 := by
  obtain ⟨hm,hc⟩ := prepare_spec A (List.finRange n)
  ext i j
  rw [Matrix.mul_apply_eq_vecMul]
  simp only [binaryInverse,storeMatrix_eq,of_apply,Matrix.neg_vecMul]
  have hzero := elim_fst (prepare A (List.finRange n)) (Pi.single i 1) 0
  rw [hm,← selected,residual_zero_of_unit _ hu] at hzero
  have eqn := conservation A (prepare A (List.finRange n)) hc (Pi.single i 1) 0
  simp only [hzero,Matrix.zero_vecMul,sub_zero,zero_sub] at eqn
  change (-(eliminate (prepare A (List.finRange n)) (Pi.single i 1) 0).2 ᵥ* A) j = _
  rw [Matrix.neg_vecMul,congrFun eqn j]
  simp [Pi.single_apply, Matrix.one_apply,eq_comm]

/-- A full executable inverse of the selected lifted minor. -/
def invert (d : Nat) (Y : Sq n (RingQ d)) : Sq n (RingQ d) :=
  liftInverse d Y (binaryInverse (Y.map (parity d)))

theorem invert_spec (Y : Sq n (RingQ d)) (h : IsUnit (Y.map (parity d))) :
    invert d Y * Y = 1 ∧ Y * invert d Y = 1 :=
  liftInverse_spec Y _ (binaryInverse_spec _ h)

/-- Source for Theorem 4's pivot, including both executable inversions. -/
def select (d n t : Nat) : NormalGame.Selector (RingQ d) n t := fun Y =>
  if h : (selected (Y.map (parity d))).length = n then
    let pick := indices (Y.map (parity d)) h
    let P := storeMatrix (Y.submatrix pick id)
    have cert : IsUnit (P.map (parity d)) := by
      simpa only [P, storeMatrix_eq, Matrix.submatrix_map] using binary_unit (Y.map (parity d)) h
    let H := invert d P
    have inv := invert_spec P cert
    some ⟨pick,H,by simpa only [H,P,storeMatrix_eq] using inv.1,
      by simpa only [H,P,storeMatrix_eq] using inv.2⟩
  else none

theorem select_abort (d n k : Nat) : NormalGame.abort (select d n (n+k)) ≤ 1/(2:ℝ)^k := by
  have same : NormalGame.bad (select d n (n+k)) =
      NormalGame.bad (PivotAlgorithm.gameSelector d n (n+k)) := by
    ext A
    by_cases h : (selected (A.map (parity d))).length = n <;>
      simp [NormalGame.bad,select,PivotAlgorithm.gameSelector,h]
  simpa only [NormalGame.abort,same] using PivotAlgorithm.algorithm_abort d n k

/-- Distributional statement with the executable selection and two-sided inversion. -/
theorem theorem4 {m n : Nat} (d k : Nat) (χ : PMF (RingQ d))
    (test : NormalGame.Mtx (RingQ d) m n × NormalGame.Col (RingQ d) m → PMF Bool) :
    let B := NormalGame.reduce (select d n (n+k)) test
    |Hybrid.win (NormalGame.normalReal χ test) - Hybrid.win (NormalGame.normalIdeal test)| ≤
      |Hybrid.win (NormalGame.sourceReal χ B) - Hybrid.win (NormalGame.sourceIdeal B)| + 1/(2:ℝ)^k :=
  (NormalGame.reduction_bound χ (select d n (n+k)) test).trans
    (add_le_add le_rfl (select_abort d n k))

/-- One visit to a witness updates two binary rows: the residual and its coefficients.
This recursion counts witness visits made while building the binary inverse's history. -/
def prepareVisits (A : Sq n F) : List (Fin n) → Nat
  | [] => 0
  | _ :: is => prepareVisits A is + (prepare A is).length

private theorem history_length (A : Sq n F) (l : List (Fin n)) : (prepare A l).length ≤ n := by
  have eqn := congrArg List.length (prepare_spec A l).1
  simp only [List.length_map] at eqn
  exact eqn.le.trans (run_length_le A l)

theorem prepareVisits_le (A : Sq n F) (l : List (Fin n)) : prepareVisits A l ≤ l.length*n := by
  induction l with
  | nil => simp [prepareVisits]
  | cons i is ih =>
    simp only [prepareVisits,List.length_cons,Nat.succ_mul]
    exact Nat.add_le_add ih (history_length A is)

/-- The preparation and n unit-row solves together use at most 4n² binary
row multiply-subtractions, including both residual and coefficient vectors. -/
theorem binary_row_budget (A : Sq n F) :
    let l := List.finRange n
    2*(prepareVisits A l + n*(prepare A l).length) ≤ 4*n*n := by
  intro l
  have hl : l.length = n := List.length_finRange
  have prep := prepareVisits_le A l
  rw [hl] at prep
  have solves := Nat.mul_le_mul_left n (history_length A l)
  nlinarith

/-- The two products in each Newton step are charged separately. -/
def iterateCounted [Ring R] (A H : Sq n R) : Nat → Sq n R × Nat
  | 0 => (H,0)
  | i+1 => let (h,k) := iterateCounted A H i; (newton A h,k+2)

theorem lift_cost [Ring R] (A H : Sq n R) (k : Nat) :
    iterateCounted A H k = (iterate A H k,2*k) := by
  induction k with
  | zero => rfl
  | succ k ih => simp [iterateCounted,iterate,ih,Nat.mul_succ]

theorem frodo_lift_products :
    2*Nat.clog 2 15 = 8 ∧ 2*Nat.clog 2 16 = 8 := by
  have lo : 3 < Nat.clog 2 15 := (Nat.lt_clog_iff_pow_lt (by decide : 1 < 2)).mpr (by decide)
  have hi : Nat.clog 2 15 ≤ 4 := (Nat.clog_le_iff_le_pow (by decide : 1 < 2)).mpr (by decide)
  have eq16 : Nat.clog 2 16 = 4 := Nat.clog_pow 2 4 (by decide)
  omega

end Frodo.Security.NormalForm.PivotInverse
