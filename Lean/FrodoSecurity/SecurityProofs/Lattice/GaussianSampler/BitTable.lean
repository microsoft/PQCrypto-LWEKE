import SecurityProofs.Lattice.GaussianSampler.Binary

/-! Compose the bit kernels into the entire lookup-table builder. The same
instruction sequence is interpreted both as ordinary word arithmetic and
as ripple-carry, shift-and-add, and restoring binary arithmetic. -/
namespace Frodo.Security.Lattice.BDDFiniteGaussian.WordSampler.Binary
open Finset Figure5FiniteGaussian
set_option maxHeartbeats 650000
inductive Op | add | mul | monus | div deriving DecidableEq

def word (o : Op) (x y : Word W) : Word W :=
  match o with
  | .add => x+y | .mul => x*y | .monus => ((x.val-y.val:ℕ):Word W)
  | .div => ((x.val/y.val:ℕ):Word W)

def bitRun (o : Op) (x y : Word W) : Word W × ℕ :=
  match o with
  | .add => let (z,c) := addBits W x.val y.val 0; ((z:Word W),c+W+1)
  | .mul => let (z,c) := mulBits W x.val W y.val; ((z:Word W),c+2*W+1)
  | .monus => let (ok,v,c) := subtract W x.val y.val; (if ok then (v:Word W) else 0,c+W+1)
  | .div => if y.val=0 then (0,W+1) else
            let (v,_,c) := divBits W y.val W x.val; ((v:Word W),c+W+1)

def bitPrice (W : ℕ) := 32*(W+1)^2

theorem bit_value (o : Op) (x y : Word W) : (bitRun o x y).1=word o x y := by
  cases o with
  | add => simp [bitRun,word,add_value W x.val y.val 0 x.val_lt y.val_lt (by decide)]
  | mul => simp [bitRun,word,mul_value W x.val W y.val x.val_lt le_rfl y.val_lt]
  | monus =>
    have h := sub_value W x.val y.val x.val_lt y.val_lt
    by_cases hy : y.val≤x.val
    · simp [bitRun,word,h.1,h.2 hy,hy]
    · simp [bitRun,word,h.1,hy,Nat.sub_eq_zero_of_le (Nat.le_of_not_ge hy)]
  | div =>
    by_cases h : y.val=0
    · simp [bitRun,word,h]
    · simp [bitRun,word,h,div_value W y.val W x.val (Nat.pos_of_ne_zero h) y.val_lt x.val_lt]

theorem bit_cost (o : Op) (x y : Word W) : (bitRun o x y).2 ≤ bitPrice W := by
  cases o with
  | add => simp [bitRun,bitPrice,add_cost];nlinarith
  | mul => simp only [bitRun];dsimp [bitPrice];nlinarith [mul_cost W x.val W y.val]
  | monus => simp [bitRun,bitPrice,sub_cost];nlinarith
  | div => simp only [bitRun];split <;> simp only [div_cost,bitPrice] <;> nlinarith

/-- A word instruction list, with its continuation allowed to use the output. -/
inductive Prog (W : ℕ) (α : Type)
  | ret : α → Prog W α
  | call : Op → Word W → Word W → (Word W → Prog W α) → Prog W α

def Prog.bind (p : Prog W α) (f : α → Prog W β) : Prog W β :=
  match p with | .ret x => f x | .call op x y next => .call op x y fun z => (next z).bind f

instance : Monad (Prog W) where pure := Prog.ret; bind := Prog.bind

def run (soft : Bool) (p : Prog W α) : α × ℕ :=
  match p with
  | .ret a => (a,0)
  | .call o x y next =>
    let (v,c) := if soft then bitRun o x y else (word o x y,1)
    let (z,k) := run soft (next v)
    (z,c+k)

theorem simulate (p : Prog W α) :
    (run true p).1=(run false p).1 ∧ (run true p).2≤(run false p).2*bitPrice W := by
  induction p with
  | ret a => simp [run]
  | call o x y next ih =>
    simp only [run,if_true,Bool.false_eq_true,if_false,bit_value]
    have h := ih (word o x y)
    refine ⟨h.1,?_⟩
    rw [Nat.add_mul,one_mul]
    exact Nat.add_le_add (bit_cost o x y) h.2

@[simp] theorem r_pure (a : α) : run s (pure a : Prog W α) = (a,0) := rfl

theorem run_bind (p : Prog W α) (f : α→Prog W β) :
    run false (p >>= f) = ((run false (f (run false p).1)).1,(run false p).2+(run false (f (run false p).1)).2) := by
  induction p with
  | ret a => simp [Bind.bind,Prog.bind,run]
  | call o x y next ih =>
    change run false (.call o x y (fun z => next z >>= f)) = _
    simp only [run,Bool.false_eq_true,if_false,ih,Nat.add_assoc]

def instr (o : Op) (x y : Word W) := Prog.call o x y Prog.ret

@[simp] theorem run_instr (o : Op) (x y : Word W) : run false (instr o x y) = (word o x y,1) := rfl

def powProg (x : Word W) : ℕ → Prog W (Word W)
  | 0 => pure 1
  | k+1 => do let y ← powProg x k; instr .mul y x

@[simp] theorem run_pow (x : Word W) (k : ℕ) : run false (powProg x k) = (x^k,k) := by
  induction k with
  | zero => simp [powProg]
  | succ k h => simp [powProg,run_bind,h,word,pow_succ]

def factProg (W : ℕ) : ℕ → Prog W (Word W)
  | 0 => pure 1
  | k+1 => do let y ← factProg W k; instr .mul y (k+1:ℕ)

@[simp] theorem run_fact (W k : ℕ) : run false (factProg W k) = ((k.factorial:Word W),k) := by
  induction k with
  | zero => simp [factProg]
  | succ k h => simp [factProg,run_bind,h,word,Nat.factorial_succ,mul_comm]

def piProg (d : Word W) : ℕ → Prog W (Word W)
  | 0 => pure 0
  | k+1 => do
    let a ← piProg d k
    let s ← powProg (-1:Word W) k
    let u ← instr .div d (2*k+1:ℕ)
    let v ← instr .mul s u
    instr .add a v

theorem run_pi (d : Word W) (k : ℕ) (hk : 2*k≤2^W) :
    (run false (piProg d k)).1=(piLoop d k).1 ∧
    (run false (piProg d k)).2≤(piLoop d k).2 := by
  induction k with
  | zero => simp [piProg,piLoop]
  | succ k ih =>
    have h := ih (by omega)
    simp only [piProg,run_bind,run_pow,run_instr,piLoop,powLoop_value,powLoop_work,word,h.1]
    rw [ZMod.val_natCast_of_lt (by omega : 2*k+1<2^W)]
    exact ⟨rfl,by omega⟩

def prepProg (W H p N : ℕ) : Prog W (Word W × Word W) := do
  let d ← factProg W (4*p+1)
  let x ← piProg d (2*p+1)
  let P ← instr .mul 4 x
  let a ← instr .mul d H
  let v ← instr .mul a H
  let D ← instr .mul v (N+1:ℕ)
  pure (P,D)

theorem run_prep (W H p N : ℕ) (hk : 2*(2*p+1)≤2^W) :
    (run false (prepProg W H p N)).1=((prepare W H p N).1,(prepare W H p N).2.1) ∧
    (run false (prepProg W H p N)).2≤(prepare W H p N).2.2 := by
  have h := run_pi (((4*p+1).factorial:ℕ):Word W) (2*p+1) hk
  simp only [prepProg,run_bind,run_fact,run_instr,r_pure,word,prepare,factLoop_value,h.1,factLoop_work]
  exact ⟨True.intro,by omega⟩

def cellProg (P D : Word W) (H N b e : ℕ) : Prog W ℕ := do
  let a ← instr .mul P e
  let a ← instr .mul a e
  let v ← instr .monus D a
  let u ← powProg v (N+1)
  let l ← powProg D (N+1)
  let t ← powProg (2:Word W) b
  let top ← instr .mul t u
  let bot ← instr .mul H l
  let z ← instr .div top bot
  pure z.val

theorem run_cell (P D : Word W) (H N b e : ℕ) :
    (run false (cellProg P D H N b e)).1=(cell P D H N b e).1 ∧
    (run false (cellProg P D H N b e)).2≤(cell P D H N b e).2 := by
  simp only [cellProg,run_bind,run_pow,run_instr,r_pure,word,cell,powLoop_value,powLoop_work]
  rw [ZMod.val_natCast_of_lt ((Nat.div_le_self _ _).trans_lt (ZMod.val_lt _))]
  exact ⟨rfl,by omega⟩

/-- Prepare the shared constants once, then execute every bin calculation
using the verified binary kernels. Materializing one entry costs six word
charges, including copies, its public index and its signed center. -/
def bitTable (H p N b r : ℕ) : List (ℤ × ℕ) × ℕ :=
  let W := operandBits H p N b r
  let (c,t) := run true (prepProg W H p N)
  let row := fun i : Fin (2*r+1) => run true (cellProg c.1 c.2 H N b (endpoint (centers r i)))
  (Figure5FiniteLookup.entries (centers r) (fun i => (row i).1),t+∑ i,((row i).2+6*bitPrice W))

theorem table_refines (H p N b r : ℕ) :
    (bitTable H p N b r).1=(tableRun H p N b r).1 ∧
    (bitTable H p N b r).2 ≤ (tableRun H p N b r).2*bitPrice (operandBits H p N b r) := by
  let W := operandBits H p N b r
  have hw : 2*(2*p+1) ≤ 2^W := by
    apply le_trans _ (@Nat.lt_two_pow_self W).le
    dsimp [W,operandBits,baseBits];nlinarith
  let prep := prepProg W H p N
  let fst := prepare W H p N
  have feas := run_prep W H p N hw
  have sim := simulate prep
  have cv : (run true prep).1 = (fst.1,fst.2.1) := sim.1.trans feas.1
  have cost : (run true prep).2 ≤ fst.2.2*bitPrice W :=
    sim.2.trans (Nat.mul_le_mul_right _ feas.2)
  let c := fun i : Fin (2*r+1) => cellProg fst.1 fst.2.1 H N b (endpoint (centers r i))
  let row := fun i : Fin (2*r+1) => cell fst.1 fst.2.1 H N b (endpoint (centers r i))
  have rv (i) : (run true (c i)).1=(row i).1 := (simulate (c i)).1.trans (run_cell ..).1
  have rc (i) : (run true (c i)).2 ≤ (row i).2*bitPrice W :=
    (simulate (c i)).2.trans (Nat.mul_le_mul_right _ (run_cell ..).2)
  dsimp only [bitTable,tableRun]
  change (Figure5FiniteLookup.entries (centers r) (fun i => (run true (cellProg (run true prep).1.1
    (run true prep).1.2 H N b (endpoint (centers r i)))).1) = Figure5FiniteLookup.entries (centers r) (fun i => (row i).1)) ∧ _
  rw [cv]
  constructor
  · exact congrArg (Figure5FiniteLookup.entries (centers r)) (funext rv)
  · change (run true prep).2 + ∑ i, ((run true (c i)).2+6*bitPrice W) ≤ (fst.2.2+∑ i,((row i).2+6))*bitPrice W
    rw [Nat.add_mul,Finset.sum_mul]
    exact Nat.add_le_add cost (sum_le_sum fun i _ => by rw [Nat.add_mul];exact Nat.add_le_add_right (rc i) _)

/-- An actual bounded-word table may be generated entirely by digit
operations, with an explicit polynomial bit-step bound under the public tuning. -/
theorem tuned_binary_table (K q : ℕ) (s : ℚ) (hK : 1≤K) :
    let T := settings K q s
    let result := bitTable T.bins T.piSteps T.order T.coinBits T.radius
    result.1 = table T.coinBits T.radius (lower T.bins T.piSteps T.order) ∧
    result.2 ≤ 32*setupPolynomial K := by
  intro T result
  have h := table_refines T.bins T.piSteps T.order T.coinBits T.radius
  have pos : 0<T.bins := pow_pos (pow_pos (by omega : 0<K) _) _
  refine ⟨h.1.trans (tableRun_correct _ _ _ _ _ pos), h.2.trans ?_⟩
  calc
    _ = 32*tableBitCost T.bins T.piSteps T.order T.coinBits T.radius := by dsimp [bitPrice,tableBitCost];ring
    _ ≤ _ := Nat.mul_le_mul_left _ (tuned_table_bit_work K q s hK)

end Frodo.Security.Lattice.BDDFiniteGaussian.WordSampler.Binary
