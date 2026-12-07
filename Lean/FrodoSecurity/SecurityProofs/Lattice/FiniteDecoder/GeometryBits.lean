import SecurityProofs.Lattice.FiniteDecoder.Resources
import SecurityProofs.Lattice.GaussianSampler.ExprBits

/-! Bit execution of all signed-coordinate and halving steps. The previous
coordinate is read once and receives one small offset. Bounds are additive
over arbitrarily many adaptive state updates. -/
namespace Frodo.Security.Lattice.BDDApprox
open BDDBasisMetric BDDDescent BDDLocalization BDDWalk
open BDDFiniteGaussian.WordSampler.Binary
open RatBits (Raw Arith)
open RowBits (Expr intLit)
set_option maxRecDepth 4000
set_option maxHeartbeats 550000
attribute [local irreducible] RatBits.calculate Expr.run

/-- Scan levels from the lowest to the highest, remembering the last
marked one. No rational comparisons are needed. -/
def lastMark : (N : ℕ) → (Fin N→Bool) → ℕ
  | 0,_ => 0
  | k+1,f => if f (Fin.last k) then k else lastMark k (fun i => f i.castSucc)

private theorem mark_bound (N : ℕ) (f : Fin N→Bool) : lastMark N f ≤ N-1 := by
  induction N with
  | zero => simp [lastMark]
  | succ k ih => simp only [lastMark];split <;> have := ih (fun i => f i.castSucc) <;> omega

private theorem mark_above (N : ℕ) (f : Fin N→Bool) (j : Fin N) (yes : f j=true) : j.val≤lastMark N f := by
  induction N with
  | zero => exact j.elim0
  | succ k ih =>
    simp only [lastMark];split
    · exact Nat.le_of_lt_succ j.isLt
    · next h =>
      have small : j.val<k := by
        by_contra! big
        have e : j=Fin.last k := Fin.ext (by have := j.isLt;change j.val=k;omega)
        exact h (e ▸ yes)
      exact ih (fun i => f i.castSucc) ⟨j.val,small⟩ yes

private theorem mark_present (N : ℕ) (f : Fin N→Bool) :
    lastMark N f=0 ∨ ∃ i, f i=true ∧ i.val=lastMark N f := by
  induction N with
  | zero => exact Or.inl rfl
  | succ k ih =>
    simp only [lastMark];split
    · next h => exact Or.inr ⟨Fin.last k,h,rfl⟩
    · rcases ih (fun i => f i.castSucc) with h|⟨i,hi,eq⟩
      · exact Or.inl h
      · exact Or.inr ⟨i.castSucc,hi,eq⟩

def winning (n : ℕ) (f : Fin (8*n+1) → Bool) : Fin (8*n+1) :=
  ⟨lastMark _ f,by have := mark_bound (8*n+1) f;omega⟩

theorem winning_level (n : ℕ) (R : ℚ) (hr : 0≤R) (f : Fin (8*n+1)→Bool) :
    Finset.univ.sup' Finset.univ_nonempty (fun j => if f j then levelQ n R j else -R) =
      levelQ n R (winning n f) := by
  have mono {a b : Fin (8*n+1)} (h : a.val≤b.val) : levelQ n R a≤levelQ n R b := by
    unfold levelQ;gcongr
  have bot (b : Fin (8*n+1)) : -R≤levelQ n R b := by unfold levelQ;exact le_add_of_nonneg_right (by positivity)
  apply le_antisymm
  · apply Finset.sup'_le; intro i _;split
    · next yes => exact mono (mark_above _ f i yes)
    · exact bot _
  · rcases mark_present (8*n+1) f with h|⟨j,yes,eq⟩
    · have b := Finset.le_sup' (fun j => if f j then levelQ n R j else -R) (Finset.mem_univ (0:Fin (8*n+1)))
      have w : levelQ n R (winning n f) = -R := by simp [levelQ,winning,h]
      rw [w]
      have z0 : (if f (0 : Fin (8*n+1)) then levelQ n R 0 else -R) = -R := by
        split <;> simp [levelQ]
      rw [z0] at b
      exact b
    · have e : winning n f=j := Fin.ext eq.symm
      rw [e];exact (show levelQ n R j=(if f j then levelQ n R j else -R) by simp [yes]).le.trans
        (Finset.le_sup' (fun m => if f m then levelQ n R m else -R) (Finset.mem_univ j))

inductive Motion (n : ℕ)
  | seed (i : Option (Axis n))
  | probe (i : Axis n) (b : Bool)
  | move (i : Option (Axis n))
  | grid (j : ℕ) (i : Index n) (b : Bool)
  | refine (j : ℕ) (f : Index n→Bool)

private def negate (e : Expr) := RowBits.sub (intLit 0) e
private def dyad (d : Raw) (j : ℕ) := RowBits.div (RowBits.div (.lit d) (intLit 6)) (intLit ((2:ℤ)^j))
private def gridLevel (n : ℕ) (R : Expr) (i : Fin (8*n+1)) :=
  RowBits.add (negate R) (RowBits.mul (intLit i.val) (RowBits.div R (intLit (4*n))))
private def axisDelta (i : Option (Axis n)) (k : Fin n) (u : Expr) : Expr :=
  match i with
  | none => intLit 0
  | some a => if k=a.1 then if a.2 then u else negate u else intLit 0

def deltaExpr (d : Raw) (motion : Motion n) (k : Fin n) : Expr :=
  match motion with
  | .seed i => axisDelta i k (RowBits.div (.lit d) (intLit (2*n)))
  | .probe i b => if b then axisDelta (some i) k (RowBits.mul (intLit 2) (RowBits.div (.lit d) (intLit (gain n)))) else intLit 0
  | .move i => axisDelta i k (RowBits.div (.lit d) (intLit (gain n)))
  | .grid j i b =>
      let R := dyad d j
      if k=i.1 then RowBits.sub (RowBits.mul (intLit (if b then -4 else 4)) R) (gridLevel n R i.2) else intLit 0
  | .refine j f => negate (gridLevel n (dyad d j) (winning n (fun v => f (k,v))))

def targetStep (x : RationalPoint n) (d : ℚ) : Motion n→RationalPoint n
  | .seed i => seedQ x d i
  | .probe i b => pairQ x d i b
  | .move none => x
  | .move (some i) => shiftQ x (d/gain n) i
  | .grid j i b => probesQ x (radiusQ (d/6) j) i b
  | .refine j f => refineQ x (radiusQ (d/6) j) f

private theorem delta_val (d : Raw) (hd : 0≤d.value) (motion : Motion n) (x : RationalPoint n) (k : Fin n) :
    x k + (deltaExpr d motion k).val = targetStep x d.value motion k := by
  have tt (j : ℕ) : (dyad d j).val=radiusQ (d.value/6) j := by
    simp [dyad,RowBits.div,Expr.val,Arith.value,radiusQ]
  have level (r : Expr) (i : Fin (8*n+1)) : (gridLevel n r i).val=levelQ n r.val i := by
    simp [gridLevel,negate,RowBits.add,RowBits.sub,RowBits.mul,RowBits.div,Expr.val,Arith.value,levelQ]
  cases motion with
  | seed i =>
    cases i with
    | none => simp [deltaExpr,axisDelta,targetStep,seedQ]
    | some a =>
      by_cases h : k=a.1 <;> cases b : a.2 <;> simp [deltaExpr,axisDelta,targetStep,seedQ,h,b,negate,
        RowBits.div,RowBits.sub,Expr.val,Arith.value,shiftQ]
  | probe i b =>
    by_cases h : k=i.1 <;> cases b <;> cases t : i.2 <;> simp [deltaExpr,axisDelta,targetStep,pairQ,h,t,
      negate,RowBits.div,RowBits.sub,RowBits.mul,Expr.val,Arith.value,shiftQ]
  | move i =>
    cases i with
    | none => simp [deltaExpr,axisDelta,targetStep]
    | some a =>
      by_cases h : k=a.1 <;> cases b : a.2 <;> simp [deltaExpr,axisDelta,targetStep,h,b,negate,
        RowBits.div,RowBits.sub,Expr.val,Arith.value,shiftQ]
  | grid j i b =>
    by_cases h : k=i.1 <;> cases b <;> simp [deltaExpr,targetStep,h,probesQ,RowBits.sub,RowBits.mul,Expr.val,Arith.value,level,tt]
  | refine j f =>
    have pos : 0≤radiusQ (d.value/6) j := by unfold radiusQ;positivity
    simp [deltaExpr,negate,RowBits.sub,Expr.val,Arith.value,level,tt,targetStep,refineQ,estimateQ,winning_level n _ pos,sub_eq_add_neg]

private theorem axis_nodes (i : Option (Axis n)) (k : Fin n) (u : Expr) : (axisDelta i k u).nodes≤u.nodes+2 := by
  cases i with
  | none => simp [axisDelta,intLit,Expr.nodes]
  | some a => by_cases h : k=a.1 <;> cases e : a.2 <;> simp [axisDelta,h,e,negate,RowBits.sub,Expr.nodes,intLit];omega

theorem delta_nodes (d : Raw) (motion : Motion n) (k : Fin n) : (deltaExpr d motion k).nodes≤32 := by
  cases motion with
  | seed i => exact (axis_nodes i k _).trans (by change 5≤32;decide)
  | move i => exact (axis_nodes i k _).trans (by change 5≤32;decide)
  | probe i b =>
    cases b
    · change 1≤32;decide
    · exact (axis_nodes (some i) k _).trans (by change 7≤32;decide)
  | grid j i b => by_cases h : k=i.1 <;> simp [deltaExpr,h,gridLevel,dyad,negate,
      RowBits.div,RowBits.sub,RowBits.mul,RowBits.add,intLit,Expr.nodes]
  | refine j f => simp [deltaExpr,gridLevel,dyad,negate,RowBits.div,RowBits.sub,RowBits.mul,RowBits.add,intLit,Expr.nodes]

def depth : Motion n→ℕ
  | .grid j _ _ | .refine j _ => j
  | _ => 0

private theorem delta_good (w : ℕ) (d : Raw) (hd : d.Fits w) (motion : Motion n) (k : Fin n)
    (nw : 8*n+6≤w) (gw : gain n≤w) (jw : depth motion ≤ w) : (deltaExpr d motion k).good w := by
  have nat (c : ℕ) (cw : c≤w) : (intLit (c:ℤ)).good w := RowBits.int_good (by simpa using cw.trans Nat.lt_two_pow_self.le)
  have z : (intLit 0).good w := nat 0 (by omega)
  have six : (intLit 6).good w := nat 6 (by omega)
  have four : (intLit 4).good w := nat 4 (by omega)
  have neg (e : Expr) (h : e.good w) : (negate e).good w := ⟨z,h⟩
  have dy (j : ℕ) (h : j≤w) : (dyad d j).good w := ⟨⟨hd,six⟩,RowBits.int_good (by
    rw [Int.natAbs_pow];exact Nat.pow_le_pow_right (by decide) h)⟩
  have lev (r : Expr) (h : r.good w) (i : Fin (8*n+1)) : (gridLevel n r i).good w :=
    ⟨neg _ h,nat i.val (by have := i.isLt;omega),h,by
      simpa using nat (4*n) (by omega)⟩
  have ax (i : Option (Axis n)) (e : Expr) (h : e.good w) : (axisDelta i k e).good w := by
    cases i with
    | none => exact z
    | some a => by_cases eq : k=a.1 <;> cases b : a.2 <;> simp [axisDelta,eq,b,h,neg,z]
  cases motion with
  | seed i => exact ax i _ ⟨hd,by simpa using nat (2*n) (by omega)⟩
  | move i => exact ax i _ ⟨hd,nat _ gw⟩
  | probe i b =>
    cases b
    · exact z
    · apply ax (some i) (RowBits.mul (intLit 2) (RowBits.div (.lit d) (intLit (gain n))))
      exact ⟨nat 2 (by omega),hd,nat _ gw⟩
  | grid j i b =>
    have dfit := dy j jw
    by_cases h : k=i.1
    · simp only [deltaExpr,h,if_true]
      refine ⟨⟨?_,dfit⟩,lev _ dfit _⟩
      cases b <;> exact four
    · simpa only [deltaExpr,h,if_false] using z
  | refine j f => exact neg _ (lev _ (dy j jw) _)

abbrev RawPoint (n : ℕ) := Fin n→Raw
def rawVal (x : RawPoint n) : RationalPoint n := fun i => (x i).value

/-- x is a stored numerator/denominator pair. Only its local update
expression is evaluated afresh before the one final binary addition. -/
def moveCell (p w : ℕ) (x : Raw) (e : Expr) : Raw × ℕ :=
  let (δ,t) := e.run w
  let (v,c) := RatBits.calculate p (e.width w) .add x δ
  (v,t+c)

def rawStep (p w : ℕ) (x : RawPoint n) (d : Raw) (motion : Motion n) : RawPoint n × ℕ :=
  let cells := fun k => moveCell p w (x k) (deltaExpr d motion k)
  (fun k => (cells k).1, ∑ k,(cells k).2)

def stepPrice (n p w : ℕ) := n*(RowBits.exprBudget w 32+160*(p+32*(w+1)+4)^2)

theorem step_correct (p w : ℕ) (x : RawPoint n) (d : Raw) (motion : Motion n)
    (hx : ∀ i,(x i).Fits p) (hd : d.Fits w) (pos : 0≤d.value)
    (nw : 8*n+6≤w) (gw : gain n≤w) (jw : depth motion ≤ w) :
    let z := rawStep p w x d motion
    rawVal z.1=targetStep (rawVal x) d.value motion ∧
    (∀ i,(z.1 i).Fits (p+32*(w+1)+1)) ∧ z.2≤stepPrice n p w := by
  intro z
  let e := fun i => deltaExpr d motion i
  have eval (i) := Expr.correct w (e i) (delta_good w d hd motion i nw gw jw)
  have node (i) : (e i).nodes≤32 := delta_nodes d motion i
  have ww (i) : (e i).width w ≤ 32*(w+1) := Nat.mul_le_mul_right _ (node i)
  have r (i) := RatBits.calc_correct p ((e i).width w) .add (x i) ((e i).run w).1 (hx i) (eval i).2
  refine ⟨?_,?_,?_⟩
  · funext i
    exact (r i).1.trans ((congrArg ((x i).value+·) (eval i).1).trans (delta_val d pos motion (rawVal x) i))
  · intro i
    have h := (r i).2
    have a : p+(e i).width w+1≤p+32*(w+1)+1 := by have := ww i;omega
    exact ⟨h.1,h.2.1.trans (Nat.pow_le_pow_right (by decide) a),h.2.2.trans (Nat.pow_le_pow_right (by decide) a)⟩
  · change (∑ i,(((e i).run w).2+(RatBits.calculate p ((e i).width w) .add (x i) ((e i).run w).1).2)) ≤ _
    have one (i) : ((e i).run w).2 ≤ RowBits.exprBudget w 32 :=
      (Expr.cost w (e i)).trans (by unfold RowBits.exprBudget;gcongr <;> exact node i)
    apply (Finset.sum_le_sum (fun i _ => Nat.add_le_add (one i) ((RatBits.calc_cost p ((e i).width w) .add (x i) ((e i).run w).1).trans
      (Nat.mul_le_mul_left _ (Nat.pow_le_pow_left (Nat.add_le_add_right (Nat.add_le_add_left (ww i) p) 4) 2))))).trans
    simp [stepPrice]

end Frodo.Security.Lattice.BDDApprox
