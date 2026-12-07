import SecurityProofs.PKE.Theorem4BitPower

/-! The complete preprocessing circuit for Theorem 4, followed by one
conditional invocation of the given normal-form distinguisher. The input
consists of n+m encoded samples. The flag and both transformed sample
arrays are produced with no data-dependent wire addresses. -/
namespace Frodo.Security.NormalForm.BitCircuit
open Matrix NormalGame
open scoped Matrix BigOperators
set_option maxHeartbeats 500000
set_option maxRecDepth 6000
set_option linter.unusedSectionVars false

abbrev Batch (r n w : ℕ) := WireMatrix r n w ⊕ WireMatrix r 1 w
abbrev Raw (n m w : ℕ) := Batch n n w ⊕ Batch m n w

def colMat (v : Col R r) : Mtx R r 1 := Matrix.of fun i _ => v i

def packet (A : Mtx (Ring w) r n) (b : Col (Ring w) r) : Batch r n w → Bool :=
  Sum.elim (matrix A) (matrix (colMat b))

private def leftDesign (n m w : ℕ) : Net (Raw n m w) (WireMatrix n n w) := route (Sum.inl ∘ Sum.inl)
private def leftLabels (n m w : ℕ) : Net (Raw n m w) (WireMatrix n 1 w) := route (Sum.inl ∘ Sum.inr)
private def rightDesign (n m w : ℕ) : Net (Raw n m w) (WireMatrix m n w) := route (Sum.inr ∘ Sum.inl)
private def rightLabels (n m w : ℕ) : Net (Raw n m w) (WireMatrix m 1 w) := route (Sum.inr ∘ Sum.inr)

private def H (n m d : ℕ) := (leftDesign n m (d+1)).seq (inverseNet n d)
private def T (n m d : ℕ) := (.fork (rightDesign n m (d+1)) (H n m d) : Net _ _).seq (product m n n (d+1))
private def valid (n m d : ℕ) :=
  ((H n m d).fork (leftDesign n m (d+1))).seq ((product n n n (d+1)).seq (identityCheck n (d+1)))
private def dataA (n m d : ℕ) := (T n m d).seq (mapWord m n (d+1) (neg (d+1)))
private def datab (n m d : ℕ) :=
  let w := d+1
  let a := ((T n m d).fork (leftLabels n m w)).seq (product m n 1 w)
  ((rightLabels n m w).fork a).seq (zipWord m 1 w (sub w))

def preprocess (n m d : ℕ) : Net (Raw n m (d+1)) (Unit ⊕ Batch m n (d+1)) :=
  (valid n m d).fork ((dataA n m d).fork (datab n m d))

private theorem seq_eval (a : Net I J) (b : Net J O) (x : I → Bool) : (a.seq b).eval x=b.eval (a.eval x) := rfl
private theorem fork_eval (a : Net I J) (b : Net I O) (x : I → Bool) :
    (a.fork b).eval x=Sum.elim (a.eval x) (b.eval x) := rfl

/-- The netlist emits both arrays even on a rejected input. Its flag
certifies the two-sided inverse, so only the accepted arrays reach the test. -/
theorem preprocess_spec (Y : Mtx (RingQ d) n n) (b₀ : Col (RingQ d) n)
    (A : Mtx (RingQ d) m n) (b : Col (RingQ d) m) :
    let inv := BitSquare.inverse d n Y
    let t := A*inv
    let out := (preprocess n m d).eval (Sum.elim (packet Y b₀) (packet A b))
    (out (.inl ())=true ↔ inv*Y=1 ∧ Y*inv=1) ∧
      (∀ v, out (.inr v)=packet (-t) (b-t *ᵥ b₀) v) := by
  intro inv t out
  let x := Sum.elim (packet Y b₀) (packet A b)
  have hH : (H n m d).eval x=matrix inv := inverse_eval .. 
  have hA : (rightDesign n m (d+1)).eval x=matrix A := rfl
  have hY : (leftDesign n m (d+1)).eval x=matrix Y := rfl
  have hb : (rightLabels n m (d+1)).eval x=matrix (colMat b) := rfl
  have hb₀ : (leftLabels n m (d+1)).eval x=matrix (colMat b₀) := rfl
  have hT : (T n m d).eval x=matrix t := by
    simp only [T,seq_eval,fork_eval,hA,hH,product_eval,t]
  constructor
  · change (valid n m d).eval x ()=true ↔ _
    rw [valid,seq_eval,seq_eval,fork_eval,hH,hY,product_eval,check_eval]
    exact ⟨fun h => ⟨h,mul_eq_one_comm.mp h⟩,And.left⟩
  · intro v; cases v with
    | inl j =>
      change (dataA n m d).eval x j=_
      rw [dataA,seq_eval,hT,mapWord_eval _ _ Neg.neg (fun a => (neg_eval (word a)).trans (congrArg wires (word_neg a).symm))]
      rfl
    | inr j =>
      change (datab n m d).eval x j=_
      rw [datab,seq_eval,fork_eval,hb,seq_eval,fork_eval,hT,hb₀,product_eval,
        zipWord_eval _ _ _ (fun a b => a-b) (fun a b => (sub_eval (word a) (word b)).trans (congrArg wires (word_sub a b).symm))]
      rfl

/-- Explicit polynomial LUT3 bound, exclusive of the supplied test. -/
def preprocessBudget (n m d : ℕ) :=
  let w := d+1
  let h := (n*n+d)*(2*(n*n*n*termSize w))
  let t := h+m*n*n*termSize w
  (h+n*n*n*termSize w+n*n*w)+(t+m*n*(w+w*w))+
    (t+m*n*termSize w+m*((w+w*w)+w*w))

theorem preprocess_size (n m d : ℕ) : (preprocess n m d).size ≤ preprocessBudget n m d := by
  let w := d+1
  have hi := power_size n w (n*n+d) (BitSquare.exponent d n-1)
  change (inverseNet n d).size≤_ at hi
  have p₁ := product_size n n n w
  have p₂ := product_size m n n w
  have p₃ := product_size m n 1 w
  have cn := Nat.mul_le_mul_left (m*n) (neg_size w)
  have cs := Nat.mul_le_mul_left m (sub_size w)
  simp only [w,Nat.mul_one] at *
  unfold preprocess preprocessBudget valid dataA datab T H leftDesign leftLabels rightDesign rightLabels
  simp only [Net.size,route_size,zero_add,add_zero,mapWord_size,zipWord_size,check_size,Nat.mul_one]
  omega

/-- Decode the canonical words to call a mathematical tester specified on residues. -/
def unpack (s : Batch m n w → Bool) : Mtx (Ring w) m n × Col (Ring w) m :=
  (Matrix.of (fun i j => decode (fun a => s (.inl ((i,j),a)))),fun i => decode (fun a => s (.inr ((i,0),a))))

theorem unpack_packet (A : Mtx (Ring w) m n) (b : Col (Ring w) m) : unpack (packet A b)=(A,b) := by
  apply Prod.ext
  · ext i j; exact decode_encode _
  · funext i; exact decode_encode _

noncomputable def invoke (d n m : ℕ) (test : Mtx (RingQ d) m n × Col (RingQ d) m → PMF Bool)
    (out : Unit ⊕ Batch m n (d+1) → Bool) : PMF Bool :=
  if out (.inl ()) then test (unpack (fun j => out (.inr j))) else PMF.pure false

theorem invoke_eq (Y : Mtx (RingQ d) n n) (b₀ : Col (RingQ d) n) (z : Mtx (RingQ d) m n × Col (RingQ d) m)
    (test : Mtx (RingQ d) m n × Col (RingQ d) m → PMF Bool) :
    invoke d n m test ((preprocess n m d).eval (Sum.elim (packet Y b₀) (packet z.1 z.2))) =
    reduce (BitSquare.select d n) test Y b₀ z := by
  obtain ⟨flag,words⟩ := preprocess_spec Y b₀ z.1 z.2
  unfold invoke reduce BitSquare.select
  dsimp only
  by_cases h : BitSquare.inverse d n Y*Y=1 ∧ Y*BitSquare.inverse d n Y=1
  · rw [if_pos (flag.mpr h),dif_pos h,funext words,unpack_packet]; rfl
  · rw [if_neg (fun b => h (flag.mp b)),dif_neg h]

/-- A single explicit uniform family of circuits preprocesses n+m samples.
The same gate-bounded netlist appears in both challenge distributions.
The target is evaluated once when the flag is set. -/
theorem circuit_theorem4 (d n m : ℕ) (χ : PMF (RingQ d)) (test : Mtx (RingQ d) m n × Col (RingQ d) m → PMF Bool) :
    let C := preprocess n m d
    let B := fun Y b₀ (z : Mtx (RingQ d) m n × Col (RingQ d) m) =>
      invoke d n m test (C.eval (Sum.elim (packet Y b₀) (packet z.1 z.2)))
    C.size ≤ preprocessBudget n m d ∧
      |Hybrid.win (normalReal χ test)-Hybrid.win (normalIdeal test)| ≤
        4*|Hybrid.win (sourceReal χ B)-Hybrid.win (sourceIdeal B)| := by
  refine ⟨preprocess_size ..,?_⟩
  exact (show (fun Y b₀ z => invoke d n m test ((preprocess n m d).eval
    (Sum.elim (packet Y b₀) (packet z.1 z.2)))) = reduce (BitSquare.select d n) test
    from funext fun Y => funext fun b₀ => funext fun z => invoke_eq Y b₀ z test) ▸ BitSquare.advantage d n m χ test

end Frodo.Security.NormalForm.BitCircuit
