import SecurityProofs.Lattice.GaussianSampler.RowBits

/-! The row program accepts the unreduced numerators and denominators directly. -/
namespace Frodo.Security.Lattice.BDDFiniteGaussian.WordSampler.Binary.RowBits
open BDDApprox RatBits BDDBasisMetric
set_option maxHeartbeats 700000
set_option maxRecDepth 4000
def rawRowExpr (q G : ℕ) (M : Bases n) (y : Fin n → Raw) (s : ℚ) (mask : BDDActualRows.Row q n) (k : IVec n) (z : ℤ) :=
  let a := matrix M.dgs (fun i => intLit (k i))
  let b := matrix M.primal (fun i => intLit ((mask i).val:ℤ))
  let p := sum n fun i => mul (add (.lit (y i)) (b i)) (a i)
  mul (intLit q) (add (div p (intLit q)) (div (mul (literal s) (intLit z)) (intLit G)))

theorem raw_row_val (q G : ℕ) (M : Bases n) (y : Fin n → Raw) (s : ℚ) (mask : BDDActualRows.Row q n)
    (k : IVec n) (z : ℤ) : (rawRowExpr q G M y s mask k z).val=
      (q:ℚ)*(rowOffsetQ q M (fun j => (y j).value) mask k +s*z/G) := by
  simp [rawRowExpr,rowOffsetQ,sum_val,matrix_val,add,div,mul,Expr.val,Arith.value,vecQ]
  left;congr 3

theorem raw_row_nodes (q G : ℕ) (M : Bases n) (y : Fin n → Raw) (s : ℚ) (mask : BDDActualRows.Row q n)
    (k : IVec n) (z : ℤ) : (rawRowExpr q G M y s mask k z).nodes≤rowNodes n := by
  let a := matrix M.dgs (fun i => intLit (k i))
  let b := matrix M.primal (fun i => intLit ((mask i).val:ℤ))
  let f := fun i => mul (add (.lit (y i)) (b i)) (a i)
  have p (i) : (f i).nodes≤2*(1+n*4)+3 := by
    have l := matrix_nodes M.dgs (fun i => intLit (k i)) (fun _ => le_rfl) i
    have r := matrix_nodes M.primal (fun i => intLit ((mask i).val:ℤ)) (fun _ => le_rfl) i
    change 1+(b i).nodes+1+(a i).nodes+1≤_
    dsimp [a,b];omega
  have total := sum_nodes n _ f p
  change 1+((sum n f).nodes+1+1+(1+1+1+1+1)+1)+1≤_
  dsimp [rowNodes]
  nlinarith only [total]

theorem raw_row_good (W q G : ℕ) [NeZero q] (M : Bases n) (y : Fin n → Raw) (s : ℚ) (mask : BDDActualRows.Row q n)
    (k : IVec n) (z : ℤ) (hq : q≤2^W) (hG : G≤2^W) (hm : MatFits W M.dgs) (hb : MatFits W M.primal)
    (hy : ∀ i, (y i).Fits W) (hs : BDDApprox.Fits W s) (hk : ∀ i,(k i).natAbs≤2^W) (hz : z.natAbs≤2^W) :
    (rawRowExpr q G M y s mask k z).good W := by
  have a := matrix_good W M.dgs hm (fun i => intLit (k i)) (fun i => int_good (hk i))
  have b := matrix_good W M.primal hb (fun i => intLit ((mask i).val:ℤ))
    (fun i => int_good (by change (mask i).val≤2^W;exact (mask i).val_lt.le.trans hq))
  have p := sum_good n W (fun i => mul (add (.lit (y i)) (matrix M.primal (fun j => intLit ((mask j).val:ℤ)) i))
    (matrix M.dgs (fun j => intLit (k j)) i)) (fun i => ⟨⟨hy i,b i⟩,a i⟩)
  exact ⟨int_good (by simpa using hq),⟨⟨p,int_good (by simpa using hq)⟩,⟨⟨lit_good hs,int_good hz⟩,int_good (by simpa using hG)⟩⟩⟩

def rawBinaryRow (W q G : ℕ) (M : Bases n) (x : Fin n → Raw) (s : ℚ) (mask : BDDActualRows.Row q n)
    (k : IVec n) (z : ℤ) : BDDActualRows.Row q n × ZMod q × ℕ :=
  let design := fun i => residue (W+1) q (k i)
  let (c,v) := outputWord W q (rawRowExpr q G M x s mask k z)
  (fun i => (design i).1,c,v+∑ i,(design i).2)

theorem raw_binary_row (W q G : ℕ) [NeZero q] (M : Bases n) (y : Fin n → Raw) (s : ℚ)
    (t : IntTapes q n m) (i : Fin m) (hq : q≤2^W) (hG : G≤2^W) (hm : MatFits W M.dgs) (hb : MatFits W M.primal)
    (hy : ∀ j,(y j).Fits W) (hs : BDDApprox.Fits W s) (hk : ∀ j,((t.2 i).1 j).natAbs≤2^W)
    (hz : (t.2 i).2.natAbs≤2^W) :
    let out := rawBinaryRow W q G M y s t.1 (t.2 i).1 (t.2 i).2
    out.1=(renderQ q G M (fun j => (y j).value) s t).1 i ∧ out.2.1=(renderQ q G M (fun j => (y j).value) s t).2 i ∧ out.2.2≤rowBudget n W := by
  intro out
  let e := rawRowExpr q G M y s t.1 (t.2 i).1 (t.2 i).2
  have h := raw_row_good W q G M y s t.1 (t.2 i).1 (t.2 i).2 hq hG hm hb hy hs hk hz
  have nodes := raw_row_nodes q G M y s t.1 (t.2 i).1 (t.2 i).2
  have up : 2^W<2^(W+1) := pow_lt_pow_right₀ (by decide) (by omega)
  dsimp only [out,rawBinaryRow,renderQ,rowBudget]
  refine ⟨funext (fun j => residue_value (W+1) q ((t.2 i).1 j) (hq.trans_lt up) ((hk j).trans_lt up)),?_,?_⟩
  · rw [output_correct W q _ h hq,raw_row_val]
  · apply Nat.add_le_add (output_cost W q _ e nodes)
    calc _ ≤ ∑ _ : Fin n, 64*(W+3)^2 := Finset.sum_le_sum (fun j _ => residue_cost (W+1) q ((t.2 i).1 j))
         _ = _ := by simp

end Frodo.Security.Lattice.BDDFiniteGaussian.WordSampler.Binary.RowBits
