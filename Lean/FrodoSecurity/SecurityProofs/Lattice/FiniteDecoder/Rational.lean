import SecurityProofs.Lattice.FiniteDecoder.Arithmetic
import SecurityProofs.Lattice.FiniteDecoder.Finite

/-! Rational public geometry, integer decoding, and exact finite-tape
row rendering for rational bases, targets and noise scales. -/
namespace Frodo.Security.Lattice.BDDApprox
open BDDBasisMetric BDDGridBudget BDDDescent BDDLocalization BDDWalk BDDFullRadius BDDFiniteGaussian
open scoped InnerProductSpace

def seedQ (target : RationalPoint n) (d : ℚ) : Seeds n → RationalPoint n
  | none => target
  | some i => shiftQ target (d/(2*n)) i

theorem seedQ_correct (target : RationalPoint n) (d : ℚ) (i : Seeds n) :
    point (seedQ target d i) = seedPoint (point target) (d:ℝ) i := by
  cases i <;> simp [seedQ,seedPoint,shiftQ_correct,jump]

def moveQ (x : RationalPoint n) (d : ℚ) (reply : Axis n → Bool) : RationalPoint n :=
  match (ordered (Axis n)).find? reply with
  | none => x
  | some i => shiftQ x (d/gain n) i

theorem moveQ_correct (x : RationalPoint n) (d : ℚ) (reply : Axis n → Bool) :
    point (moveQ x d reply) = move (point x) (d:ℝ) reply := by
  cases e : (ordered (Axis n)).find? reply <;> simp [moveQ,move,e,shiftQ_correct,h]

def estimateQ (n : ℕ) (R : ℚ) (reply : Index n → Bool) : RationalPoint n := fun i =>
  Finset.univ.sup' Finset.univ_nonempty (fun j : Fin (8*n+1) => if reply (i,j) then levelQ n R j else -R)

theorem cast_sup {I : Type*} [Fintype I] [Nonempty I] (f : I → ℚ) :
    ((Finset.univ.sup' Finset.univ_nonempty f:ℚ):ℝ) = Finset.univ.sup' Finset.univ_nonempty (fun i => (f i:ℝ)) := by
  apply le_antisymm
  · obtain ⟨i,_,hi⟩ := Finset.exists_mem_eq_sup' Finset.univ_nonempty f
    rw [hi]; exact Finset.le_sup' (fun i => (f i:ℝ)) (Finset.mem_univ i)
  · apply Finset.sup'_le; intro i _
    exact_mod_cast Finset.le_sup' f (Finset.mem_univ i)

theorem estimateQ_correct (R : ℚ) (reply : Index n → Bool) :
    point (estimateQ n R reply) = estimate n (R:ℝ) reply := by
  ext i
  change ((Finset.univ.sup' Finset.univ_nonempty _:ℚ):ℝ) = _
  rw [cast_sup]
  change _ = Finset.univ.sup' Finset.univ_nonempty (fun j : Fin (8*n+1) => if reply (i,j) then level n (R:ℝ) j else -(R:ℝ))
  congr 1; funext j; cases e : reply (i,j) <;> simp [e,levelQ,level,BDDGrid.times,spacing]

def refineQ (x : RationalPoint n) (R : ℚ) (reply : Index n → Bool) := x-estimateQ n R reply

theorem refineQ_correct (x : RationalPoint n) (R : ℚ) (reply : Index n → Bool) :
    point (refineQ x R reply) = point x-estimate n (R:ℝ) reply := by
  rw [←estimateQ_correct]; ext i; change (((x i - estimateQ n R reply i):ℚ):ℝ)=_
  rw [Rat.cast_sub]; rfl

abbrev MatQ (n : ℕ) := Fin n → Fin n → ℚ

structure Bases (n : ℕ) where
  dgs : MatQ n
  primal : MatQ n

def mulQ (M : MatQ n) (x : RationalPoint n) : RationalPoint n := fun i => ∑ j,M i j*x j
def vecQ (k : IVec n) : RationalPoint n := fun i => (k i:ℚ)

structure Represents (M : Bases n) (D : E n ≃L[ℝ] E n) : Prop where
  dgs : ∀ k, point (mulQ M.dgs (vecQ k)) = D (ints k)
  primal : ∀ k, point (mulQ M.primal (vecQ k)) = freq D k
  transpose : ∀ x, point (mulQ (fun i j => M.dgs j i) x) = D.toContinuousLinearMap.adjoint (point x)

def decodeQ (M : Bases n) (x : RationalPoint n) : IVec n :=
  fun i => round (mulQ (fun i j => M.dgs j i) x i)

theorem decodeQ_correct (M : Bases n) {D : E n ≃L[ℝ] E n} (ok : Represents M D) (x : RationalPoint n) :
    decodeQ M x = decode D (point x) := by
  funext i; unfold decode; rw [←ok.transpose]; exact (Rat.round_cast (α:=ℝ) _).symm

def checkQ (M : Bases n) (target : RationalPoint n) (d : ℚ) (k : IVec n) : Bool :=
  decide ((∑ i,(target i-mulQ M.primal (vecQ k) i)^2) ≤ d^2)

theorem checkQ_correct (M : Bases n) {D : E n ≃L[ℝ] E n} (ok : Represents M D)
    (target : RationalPoint n) {d : ℚ} (hd : 0≤d) (k : IVec n) :
    checkQ M target d k = decide (‖point target-freq D k‖ ≤ (d:ℝ)) := by
  apply decide_eq_decide.mpr
  have x : ((∑ i,(target i-mulQ M.primal (vecQ k) i)^2:ℚ):ℝ) = ‖point target-freq D k‖^2 := by
    rw [←ok.primal,PiLp.norm_sq_eq_of_L2]; push_cast
    simp only [Real.norm_eq_abs,sq_abs]; rfl
  have h : 0 ≤ (d:ℝ) := by exact_mod_cast hd
  rw [←sq_le_sq₀ (norm_nonneg _) h,←x]; norm_cast

def answerQ (M : Bases n) (target : RationalPoint n) (d : ℚ) (ys : Seeds n → RationalPoint n) : IVec n :=
  let choices := fun i => decodeQ M (ys i)
  (((ordered (Seeds n)).find? (fun i => checkQ M target d (choices i))).map choices).getD 0

theorem answerQ_correct (M : Bases n) {D : E n ≃L[ℝ] E n} (ok : Represents M D)
    (target : RationalPoint n) {d : ℚ} (hd : 0≤d) (ys : Seeds n → RationalPoint n) :
    answerQ M target d ys = answer D (point target) (d:ℝ) (point ∘ ys) := by
  simp only [answerQ,answer,firstValid,checkQ_correct M ok target hd,decodeQ_correct M ok,Function.comp_apply]

def rowOffsetQ (q : ℕ) (M : Bases n) (y : RationalPoint n) (mask : BDDActualRows.Row q n) (k : IVec n) :=
  let a := mulQ M.dgs (vecQ k)
  let w := mulQ M.primal (vecQ (fun j => ((mask j).val : ℤ)))
  (∑ j,(y j+w j)*a j)/(q:ℚ)

theorem offsetQ_correct (q : ℕ) (M : Bases n) {D : E n ≃L[ℝ] E n} (ok : Represents M D)
    (y : RationalPoint n) (mask : BDDActualRows.Row q n) (k : IVec n) :
    (rowOffsetQ q M y mask k:ℝ) = BDDRoundingPrecision.offset q D (point y) mask k := by
  unfold BDDRoundingPrecision.offset rowOffsetQ; rw [←ok.primal,←ok.dgs,PiLp.inner_apply]
  simp only [RCLike.inner_apply,star_trivial]; push_cast; rfl

def renderQ (q G : ℕ) (M : Bases n) (y : RationalPoint n) (s : ℚ) (t : IntTapes q n m) : Input q n m (ZMod q) :=
  (fun i j => ((t.2 i).1 j:ZMod q), fun i => ((round ((q:ℚ)*(rowOffsetQ q M y t.1 (t.2 i).1+s*(t.2 i).2/G)) : ℤ): ZMod q))

theorem renderQ_correct (q G : ℕ) (M : Bases n) {D : E n ≃L[ℝ] E n} (ok : Represents M D)
    (y : RationalPoint n) (s : ℚ) (t : IntTapes q n m) :
    renderQ q G M y s t = BDDFiniteGaussian.outputs q G D (point y) (s:ℝ) t := by
  apply Prod.ext
  · rfl
  funext i
  unfold renderQ BDDFiniteGaussian.outputs discretize
  simp only [←offsetQ_correct q M ok]
  congr 1
  rw [←Rat.round_cast (α:=ℝ)];push_cast;rfl

end Frodo.Security.Lattice.BDDApprox
