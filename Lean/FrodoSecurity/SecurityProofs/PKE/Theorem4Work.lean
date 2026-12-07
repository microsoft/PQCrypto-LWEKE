import SecurityProofs.PKE.PivotInverse
import SecurityProofs.PKE.LWEBridge

/-! Arithmetic work for the uniform-secret distinguisher in Theorem 4.
Its retained design, transformed design and labels are dense vectors.
An intermediate matrix is evaluated once and shared by both outputs. -/
namespace Frodo.Security.NormalForm.PivotWork
open Matrix NormalGame
open scoped BigOperators Matrix
variable {R : Type} [Ring R]

/-- Assign arbitrary natural weights to the scalar primitives and to one
invocation of the supplied normal-form test. A unit weight selects the
corresponding operation count. -/
structure Weights where
  mul : ℕ
  add : ℕ
  neg : ℕ
  sub : ℕ
  test : ℕ

/-- Eager tabulation. Each entry computation is evaluated once and its
cost is added before the next vector is returned. -/
private def tabulate : (n : ℕ) → (Fin n → α × ℕ) → Vector α n × ℕ
  | 0,_ => (#v[],0)
  | n+1,f =>
    let (xs,c) := tabulate n (fun i => f i.castSucc)
    let (x,d) := f (Fin.last n)
    (xs.push x,c+d)

private theorem tabulate_eq (n : ℕ) (v : Fin n → α) (c : ℕ) :
    tabulate n (fun i => (v i,c)) = (Vector.ofFn v,n*c) := by
  induction n with
  | zero => simp [tabulate, ← Vector.toArray_inj]
  | succ n ih =>
    simp only [tabulate,ih,Nat.succ_mul]
    congr 1
    apply Vector.toArray_inj.mp
    exact (Array.ofFn_succ (f:=v)).symm

private def dot (w : Weights) : (n : ℕ) → (Fin n → R) → (Fin n → R) → R × ℕ
  | 0,_,_ => (0,0)
  | n+1,x,y =>
    let (a,c) := dot w n (fun j => x j.castSucc) (fun j => y j.castSucc)
    (a + x (Fin.last n) * y (Fin.last n), c+(w.mul+w.add))

private theorem dot_eq (w : Weights) (n : ℕ) (x y : Fin n → R) :
    dot w n x y = (∑ i, x i*y i,n*(w.mul+w.add)) := by
  induction n with
  | zero => simp [dot]
  | succ n ih => rw [Fin.sum_univ_castSucc]; simp only [dot,ih,Nat.succ_mul]

private abbrev Dense (R : Type) (r c : ℕ) := Vector (Vector R c) r

private def view (x : Dense R r c) : Mtx R r c := Matrix.of fun i j => x[i.val][j.val]

private def product (w : Weights) (A : Mtx R r n) (B : Mtx R n c) : Dense R r c × ℕ :=
  tabulate r fun i => tabulate c fun j => dot w n (A i) (fun l => B l j)

private def store (A : Mtx R r c) : Dense R r c := Vector.ofFn fun i => Vector.ofFn (A i)

omit [Ring R] in
@[simp] private theorem view_store (A : Mtx R r c) : view (store A) = A := by
  ext i j
  simp [view,store]

private theorem product_eq (w : Weights) (A : Mtx R r n) (B : Mtx R n c) :
    product w A B = (store (A*B),r*c*n*(w.mul+w.add)) := by
  simp only [product,dot_eq,tabulate_eq,Matrix.mul_apply,store,Nat.mul_assoc]
  rfl

/-- Transform the retained sample using the selected inverse. The dense
product T = XH supplies both -T and b-Tb₀. -/
def transform (w : Weights) (H : Mtx R n n) (b₀ : Col R n)
    (z : Mtx R m n × Col R m) : (Mtx R m n × Col R m) × ℕ :=
  let (T,c₁) := product w z.1 H
  let (A,c₂) := tabulate m fun i => tabulate n fun j => (-(view T i j),w.neg)
  let (b,c₃) := tabulate m fun i =>
    let (v,c) := dot w n (view T i) b₀
    (z.2 i-v,c+w.sub)
  ((view A, fun i => b[i.val]),c₁+c₂+c₃)

def transformCost (w : Weights) (m n : ℕ) : ℕ :=
  (m*n*n+m*n)*(w.mul+w.add) + m*n*w.neg + m*w.sub

theorem transform_eq (w : Weights) (H : Mtx R n n) (b₀ : Col R n) (z : Mtx R m n × Col R m) :
    transform w H b₀ z =
      ((-(z.1*H), z.2 - (z.1*H) *ᵥ b₀),transformCost w m n) := by
  simp only [transform,product_eq,view_store,dot_eq,tabulate_eq]
  apply Prod.ext
  · apply Prod.ext
    · ext i j
      simp [view]
    · funext i
      simp [Matrix.mulVec,dotProduct]
  · dsimp only
    unfold transformCost
    ring

/-- One dense Newton lift evaluates both matrix products and the correction
matrix. The previous inverse and the correction are materialized. -/
private def step (w : Weights) (A H : Mtx R n n) : Mtx R n n × ℕ :=
  let (P,a) := product w H A
  let (C,b) := tabulate n fun i => tabulate n fun j =>
    ((1 + (1 - view P) : Mtx R n n) i j,w.sub+w.add)
  let (V,c) := product w (view C) H
  (view V,a+b+c)

def stepCost (w : Weights) (n : ℕ) : ℕ :=
  2*n*n*n*(w.mul+w.add) + n*n*(w.sub+w.add)

private theorem step_eq (w : Weights) (A H : Mtx R n n) :
    step w A H = (PivotInverse.newton A H,stepCost w n) := by
  simp only [step,product_eq,tabulate_eq,view_store]
  rw [show (Vector.ofFn fun i => Vector.ofFn fun j => (1 + (1-H*A) : Mtx R n n) i j) = store (1+(1-H*A)) from rfl, view_store]
  apply Prod.ext
  · simp only [PivotInverse.newton,PivotInverse.storeMatrix_eq]
  · dsimp only; unfold stepCost; ring

def liftSteps (w : Weights) (A H : Mtx R n n) : ℕ → Mtx R n n × ℕ
  | 0 => (H,0)
  | k+1 =>
    let (V,c) := liftSteps w A H k
    let (W,d) := step w A V
    (W,c+d)

theorem liftSteps_eq (w : Weights) (A H : Mtx R n n) (k : ℕ) :
    liftSteps w A H k = (PivotInverse.iterate A H k,k*stepCost w n) := by
  induction k with
  | zero => simp [liftSteps,PivotInverse.iterate]
  | succ k ih => simp only [liftSteps,ih,step_eq,PivotInverse.iterate,Nat.succ_mul]


end Frodo.Security.NormalForm.PivotWork
