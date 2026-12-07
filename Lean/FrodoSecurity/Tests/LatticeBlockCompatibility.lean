import SecurityProofs.Lattice.FiniteDecoder.Mask
import SecurityProofs.Lattice.FiniteDecoder.Final

namespace Frodo.Security.Lattice
open BDDRandomRows BDDFairCoins BDDApprox
set_option maxHeartbeats 800000
noncomputable section

def old_rank (q n b : ℕ) [NeZero q] : Rows q n b ≃ Fin (capacity q n b) :=
  let row := (Equiv.piCongrRight (fun _ : Fin n => (ZMod.finEquiv q).symm.toEquiv)).trans finFunctionFinEquiv
  (Equiv.piCongrRight (fun _ : Fin b => row)).trans finFunctionFinEquiv

def old_blocks (q n b : ℕ) [NeZero q] : Rows q n b ≃
    ((Fin (capacity q n b/size b) × Bits b) ⊕ Fin (capacity q n b%size b)) :=
  let M := capacity q n b
  let B := size b
  let e : M = M/B*B+M%B := by rw [Nat.mul_comm (M/B) B,Nat.div_add_mod]
  (old_rank q n b).trans ((finCongr e).trans (finSumFinEquiv.symm.trans
    ((finProdFinEquiv.symm.trans (Equiv.prodCongr (Equiv.refl _) (bitsEquiv b).symm)).sumCongr (Equiv.refl _))))

private def old_ok {A F Z : Type*} (S : Set F) : (A × F) ⊕ Z → Prop
  | .inl (_,f) => f ∈ S
  | .inr _ => False

def old_event (q n b : ℕ) [NeZero q] {X : Type} (T : Set (Bits b × X)) : Set (Rows q n b × X) :=
  {u | old_ok {a | (a,u.2) ∈ T} (old_blocks q n b u.1)}

def old_tester (q n m b : ℕ) [NeZero q] (accept : Set (Bits b × Input q n m (ZMod q))) :=
  split q n m b ⁻¹' old_event q n b accept

def old_runTest (q n m b : ℕ) [NeZero q] (dec : BDDFairCoins.Bits b × Input q n m (ZMod q) → Bool)
    (u : Input q n (m+b) (ZMod q)) : Bool :=
  let parts := BDDRandomRows.split q n m b u
  match old_blocks q n b parts.1 with
  | .inl (_,bits) => dec (bits,parts.2)
  | .inr _ => false

def old_maskRank (q n : ℕ) [NeZero q] : Mask q n ≃ Fin (q^n) :=
  (Equiv.piCongrRight (fun _ : Fin n => (ZMod.finEquiv q).symm.toEquiv)).trans finFunctionFinEquiv

def old_splitMask (q n w : ℕ) [NeZero q] : Fin (2^w) ≃
    ((Fin ((2^w)/(q^n)) × Mask q n) ⊕ Fin ((2^w)%(q^n))) :=
  let N := 2^w
  let M := q^n
  let e : N = N/M*M+N%M := by rw [Nat.mul_comm (N/M) M,Nat.div_add_mod]
  (finCongr e).trans (finSumFinEquiv.symm.trans ((finProdFinEquiv.symm.trans
    (Equiv.prodCongr (Equiv.refl _) (old_maskRank q n).symm)).sumCongr (Equiv.refl _)))

def old_drawMask (q n w : ℕ) [NeZero q] (v : Fin (2^w)) : Option (Mask q n) :=
  match old_splitMask q n w v with
  | .inl (_,mask) => some mask
  | .inr _ => none
example (q n b : ℕ) [NeZero q] : BDDFairCoins.rank q n b = old_rank q n b := rfl
example (q n b : ℕ) [NeZero q] : BDDFairCoins.blocks q n b = old_blocks q n b := rfl
example (q n b : ℕ) [NeZero q] {X : Type} (T : Set (Bits b × X)) :
    BDDFairCoins.event q n b T = old_event q n b T := rfl
example (q n m b : ℕ) [NeZero q] (T : Set (Bits b × Input q n m (ZMod q))) :
    BDDFairCoins.tester q n m b T = old_tester q n m b T := rfl
example (q n : ℕ) [NeZero q] : maskRank q n = old_maskRank q n := rfl
example (q n w : ℕ) [NeZero q] : splitMask q n w = old_splitMask q n w := rfl
example (q n w : ℕ) [NeZero q] : drawMask q n w = old_drawMask q n w := rfl
example (q n m b : ℕ) [NeZero q] (dec : Bits b × Input q n m (ZMod q) → Bool) :
    runTest q n m b dec = old_runTest q n m b dec := rfl

end
end Frodo.Security.Lattice
