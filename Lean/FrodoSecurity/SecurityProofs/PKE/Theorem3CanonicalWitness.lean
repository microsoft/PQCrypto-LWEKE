import SecurityProofs.PKE.Theorem3

/-! A parameterized example inside the ordinary algebraic FrodoPKE game
that separates its normalized advantage from the two canonical eight-step
win-bit distinguishers. Its noise distribution is identically zero. -/
namespace Frodo.Security.Theorem3CanonicalWitness
open Frodo.Algebraic PKE Hybrid
noncomputable section

private theorem inds_const {S : Type} (k : ℕ) (v : S) :
    inds k (fun _ => PMF.pure v) = PMF.pure (fun _ => v) := by
  induction k with
  | zero => rw [inds]; exact congrArg PMF.pure (funext (fun i => i.elim0))
  | succ k ih =>
    simp only [inds,PMF.pure_bind,ih,PMF.pure_map]
    exact congrArg PMF.pure (funext (fun i => by refine Fin.cases ?_ (fun j => ?_) i <;> rfl))

private theorem dot_zero {d n : ℕ} (v : Vec d n) : dot (fun _ => 0) v = 0 := by
  have keep {α : Type} (n : ℕ) (x : α) : Fin.foldl n (fun z _ => z) x = x := by
    induction n with
    | zero => rfl
    | succ n ih => simpa only [Fin.foldl_succ] using ih
  simp only [dot,zero_mul,add_zero,keep]

private theorem zero_row {d n : ℕ} (X : Design d n) :
    lweRow (PMF.pure (0:Residue d)) X = PMF.pure ((fun _ => 0), fun _ => 0) := by
  simp only [lweRow,noiseVec,inds_const,PMF.pure_bind,PMF.pure_map,rowFrom,dot_zero,add_zero]

def readBit (n : ℕ) : Adversary 1 n Bool Unit where
  choose _ _ := PMF.pure (false,true,())
  guess _ c := PMF.pure (decide (c.C 0 0 = 1))

def encode (b : Bool) : Mat 1 8 8 := fun _ _ => if b then 1 else 0

private theorem scored (X : Design 1 n) :
    columnTest (PMF.pure 0) (readBit n) encode X.1 X.2 = PMF.pure true := by
  simp only [columnTest,zero_row,inds_const,PMF.pure_bind,judge,readBit,PMF.pure_map]
  trans coin.bind (fun _ => PMF.pure true)
  swap
  · exact PMF.bind_const _ _
  apply congrArg coin.bind
  funext b
  cases b <;> rfl

/-- The original two distinguishers have advantages zero and one sixteenth,
while the normalized chosen-message advantage is one. This witnesses the
factor needed by these specific distinguishers, for this coefficient law. -/
theorem canonical (n : ℕ) :
    let χ := PMF.pure (0:Residue 1)
    let A := readBit n
    2*|win (indCpaGame χ A encode)-1/2| = 1 ∧
    colAdv χ (columnDistinguisher χ A encode) = 0 ∧
    rowAdv χ (rowDistinguisher χ A encode) = 1/16 := by
  let χ := PMF.pure (0:Residue 1)
  let A := readBit n
  have const (a : Mat 1 n n) (cs : Cols 1 n) : columnTest χ A encode a cs = PMF.pure true := scored (a,cs)
  have cf : columnTest χ A encode = fun _ _ => PMF.pure true := funext fun a => funext (const a)
  have realWin : win (realGame χ A encode) = 1 := by simp only [realGame,game,cf,PMF.bind_const,win,PMF.pure_apply]; norm_num
  have midWin : win (game 8 (drawA 1 n) (flatCol 1 n) (columnTest χ A encode)) = 1 := by
    simp only [game,cf,PMF.bind_const,win,PMF.pure_apply]; norm_num
  have c := random_reduction 8 (drawA 1 n) (lweCol χ) (flatCol 1 n) (columnTest χ A encode)
  change win (realGame χ A encode) - _ = (8:ℝ)*_ at c
  rw [realWin,midWin] at c
  let C := win (single (drawA 1 n) (lweCol χ) (columnDistinguisher χ A encode)) -
    win (single (drawA 1 n) (flatCol 1 n) (columnDistinguisher χ A encode))
  let R := win (single (drawDesign 1 n) (lweRow χ) (rowDistinguisher χ A encode)) -
    win (single (drawDesign 1 n) (flatRow 1 n) (rowDistinguisher χ A encode))
  have cs : C = 0 := by change 1-1 = 8*C at c; linarith
  have id := signed_hybrid_identity χ A encode
  change win (realGame χ A encode)-1/2 = 8*C+8*R at id
  rw [realWin,cs] at id
  have rs : R = 1/16 := by linarith
  change 2*|win (indCpaGame χ A encode)-1/2| = 1 ∧ |C| = 0 ∧ |R| = 1/16
  rw [←real_eq_indCpaGame,realWin,cs,rs]
  norm_num [abs_of_nonneg]

end
end Frodo.Security.Theorem3CanonicalWitness
