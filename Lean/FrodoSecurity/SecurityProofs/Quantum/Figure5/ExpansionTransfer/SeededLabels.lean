import SecurityProofs.Quantum.Figure5.ExpansionTransfer.SharedRows
import SecurityProofs.Quantum.Figure5.MultiParallelCPA
import SecurityProofs.Classical.Figure5.FreshMatrixRows

/-! Exact passage from an independently sampled Frodo raw row to rectangular
LWE labels. No uniform-matrix assumption is made in these coordinate laws. -/
namespace Frodo.Security.Figure5SharedRows
open Frodo Figure5Profile Figure5QuantumCPA AdaptiveNoise SampleBudget
open PKE.Rectangular
open Figure5MultiParallelCPA (designToPub bodyToAlg encodeZ)
open Figure5FreshMatrix (colCoins rowCoins block_map)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
set_option maxHeartbeats 1000000
set_option maxRecDepth 5500
open private Theorem3MultiUser.keyCoins Theorem3MultiUser.encCoins
  Theorem3MultiUser.sample_cols' Theorem3MultiUser.sample_rows' from SecurityProofs.PKE.Theorem3MultiUser
local instance (d : ℕ) : CommRing (Algebraic.Residue d) := Fin.instCommRing (2 ^ d)

variable {q n : ℕ} [NeZero q]

private theorem key_atom (χ : PMF (ZMod q)) (x : Vec q n × Vec q n) :
    Theorem3MultiUser.keyCoins χ n x = (∏ i, χ (x.1 i)) * ∏ i, χ (x.2 i) := by
  change PMFLaws.independent (noiseVec χ n) (noiseVec χ n) x = _
  rw [PMFLaws.independent_apply]; simp only [noiseVec,Hybrid.inds_apply]

private theorem enc_atom (χ : PMF (ZMod q)) (x : Vec q n × Vec q n × Vec q 8) :
    Theorem3MultiUser.encCoins χ n 8 x = (∏ i, χ (x.1 i)) * ((∏ i, χ (x.2.1 i)) * ∏ i, χ (x.2.2 i)) := by
  have eq : Theorem3MultiUser.encCoins χ n 8 = PMFLaws.independent (noiseVec χ n)
      (PMFLaws.independent (noiseVec χ n) (noiseVec χ 8)) := by
    simp only [Theorem3MultiUser.encCoins,PMFLaws.independent,PMF.map_bind,PMF.map_comp]; rfl
  rw [eq,PMFLaws.independent_apply,PMFLaws.independent_apply]; simp only [noiseVec,Hybrid.inds_apply]

private theorem key_law (χ : PMF (ZMod q)) :
    (NoiseFull.blockLaw (slots n) χ .key).map (colCoins n) = Hybrid.inds 8 (fun _ => Theorem3MultiUser.keyCoins χ n) := by
  ext x
  rw [PMFLaws.map_equiv_apply,NoiseFull.blockLaw,typed_atom,Hybrid.inds_apply]
  simp only [key_atom,Finset.prod_mul_distrib]
  change (∏ i : KeySlot n, χ ((colCoins n).symm x i)) = _
  simp only [Fintype.prod_sum_type,Fintype.prod_prod_type]
  change (∏ i, ∏ j, χ ((x j).1 i)) * (∏ i, ∏ j, χ ((x j).2 i)) = _
  congr 1 <;> apply Finset.prod_comm

private theorem enc_law (χ : PMF (ZMod q)) :
    (NoiseFull.blockLaw (slots n) χ .enc).map (rowCoins n) = Hybrid.inds 8 (fun _ => Theorem3MultiUser.encCoins χ n 8) := by
  ext x
  rw [PMFLaws.map_equiv_apply,NoiseFull.blockLaw,typed_atom,Hybrid.inds_apply]
  simp only [enc_atom,Finset.prod_mul_distrib]
  change (∏ i : EncSlot n, χ ((rowCoins n).symm x i)) = _
  simp only [Fintype.prod_sum_type,Fintype.prod_prod_type]
  rfl

open Frodo.KEM (Profile)
variable (p : Profile)
local instance : NeZero (2 ^ p.d) := ⟨pow_ne_zero p.d (by norm_num)⟩

/-- The exact finite Table 3 law, cast into the modulus of the LWE game. -/
def table3 : PMF (LWEBridge.Z p.d) := (signedLaw p).map Int.cast

private theorem label_buffer (d : Domain) :
    (rowLaw p d).map (fun t i => (readSlots p d t i : LWEBridge.Z p.d)) =
      NoiseFull.blockLaw (slots p.n) (table3 p) d := by
  unfold table3
  rw [←block_map (slots p.n) (signedLaw p) (fun t : ℤ => (t : LWEBridge.Z p.d)) d]
  change (rowLaw p d).map (fun t i => (readSlots p d t i : LWEBridge.Z p.d)) = _
  rw [show (fun t i => (readSlots p d t i : LWEBridge.Z p.d)) =
    (fun (r : slots p.n d → ℤ) i => (r i : LWEBridge.Z p.d)) ∘ readSlots p d from rfl,
    ←PMF.map_comp, rowLaw, ideal_buffer_law]
  rfl

/-- A fixed public design matrix is allowed. The result consists of eight
independent normal-form LWE column samples with that design. -/
def columnsFrom (A : Mat (2 ^ p.d) p.n p.n) (r : Figure5Expansion.Row p .key) : Cols (2 ^ p.d) p.n 8 :=
  let c := colCoins p.n (fun i => (readSlots p .key r i : LWEBridge.Z p.d))
  fun j => colFrom A (c j).1 (c j).2

/-- Eight independent normal-form encryption rows under the public design. -/
def rowsFrom (X : Design (2 ^ p.d) p.n 8) (r : Figure5Expansion.Row p .enc) : Fin 8 → Row (2 ^ p.d) p.n 8 :=
  let c := rowCoins p.n (fun i => (readSlots p .enc r i : LWEBridge.Z p.d))
  fun j => rowFrom X (c j).1 (c j).2.1 (c j).2.2

theorem columns_law (A : Mat (2 ^ p.d) p.n p.n) :
    (rowLaw p .key).map (columnsFrom p A) = Hybrid.inds 8 (fun _ => lweCol (table3 p) A) := by
  rw [Theorem3MultiUser.sample_cols']
  rw [← key_law]
  rw [← label_buffer]
  simp only [PMF.map_comp]
  rfl

theorem rows_law (X : Design (2 ^ p.d) p.n 8) :
    (rowLaw p .enc).map (rowsFrom p X) = Hybrid.inds 8 (fun _ => lweRow (table3 p) X) := by
  rw [Theorem3MultiUser.sample_rows']
  rw [← enc_law]
  rw [← label_buffer]
  simp only [PMF.map_comp]
  rfl

open private LWEBridge.dot_sum from SecurityProofs.PKE.LWEBridge

private theorem mul_entry {r n c : ℕ} (L : Algebraic.Mat p.d r n) (R : Algebraic.Mat p.d n c)
    (i : Fin r) (j : Fin c) :
    (L * R : Algebraic.Mat p.d r c) i j = ∑ k, L i k * R k j :=
  LWEBridge.dot_sum (fun k => L i k) (fun k => R k j)

/-- The independent ideal byte row and its rectangular labels reconstruct
literally the same serialized public-key value (with its actual matrix seed). -/
theorem key_publication (base : Ietf.Primitives) (z : Ietf.Bytes 16) (r : Figure5Expansion.Row p .key) :
    let op := AlgebraicIetf.ops p base
    let seed := op.matrixSeed z
    let A := (LWEBridge.design p.d p.n).symm (op.gen seed)
    designToPub p seed (A,columnsFrom p A r) =
      (Figure5CoeffPKE.keyAt p base z (readSlots p .key r)).1 := by
  intro op seed A
  have eqA (i j : Fin p.n) : LWEBridge.residue p.d (A i j) = op.gen seed i j := by
    exact congrFun (congrFun ((LWEBridge.design p.d p.n).apply_symm_apply (op.gen seed)) i) j
  unfold designToPub Figure5CoeffPKE.keyAt
  congr 1
  funext i j
  let S : Algebraic.Mat p.d p.n 8 := fun i j => (readSlots p .key r (keyS i j) : Algebraic.Residue p.d)
  change LWEBridge.residue p.d ((∑ k, A i k * (readSlots p .key r (keyS k j) : LWEBridge.Z p.d)) +
    (readSlots p .key r (keyE i j) : LWEBridge.Z p.d)) = (op.gen seed * S) i j + _
  rw [mul_entry]
  simp only [map_add,map_sum,map_mul,map_intCast,eqA,S]

/-- Re-encryption uses the same public matrix as the sampled body labels.
Adding the public encoder output costs no further noise coins. -/
theorem enc_publication (base : Ietf.Primitives) (seed : Ietf.Bytes 16)
    (X : Design (2 ^ p.d) p.n 8) (m : Field p) (r : Figure5Expansion.Row p .enc)
    (agree : (AlgebraicIetf.ops p base).gen seed = LWEBridge.design p.d p.n X.1) :
    bodyToAlg p (body (rowsFrom p X r) (encodeZ p base m)) =
      Figure5CoeffPKE.encAt p base (designToPub p seed X) m (readSlots p .enc r) := by
  let S : Algebraic.Mat p.d 8 p.n := fun i j => (readSlots p .enc r (encS' i j) : Algebraic.Residue p.d)
  let A := (AlgebraicIetf.ops p base).gen seed
  let pk := designToPub p seed X
  unfold bodyToAlg Figure5CoeffPKE.encAt
  congr 1
  · funext i j
    change LWEBridge.residue p.d ((∑ k, (readSlots p .enc r (encS' i k) : LWEBridge.Z p.d) * X.1 k j) +
      (readSlots p .enc r (encE' i j) : LWEBridge.Z p.d)) = (S * A : Algebraic.Mat p.d 8 p.n) i j + _
    rw [mul_entry]
    simp only [map_add,map_sum,map_mul,map_intCast,S,A,agree,LWEBridge.design,LWEBridge.vec]
    rfl
  · funext i j
    change LWEBridge.residue p.d (((∑ k, (readSlots p .enc r (encS' i k) : LWEBridge.Z p.d) * X.2 j k) +
      (readSlots p .enc r (encE'' i j) : LWEBridge.Z p.d)) + encodeZ p base m i j) =
        ((S * pk.B : Algebraic.Mat p.d 8 8) i j + _) + (AlgebraicIetf.ops p base).encode m i j
    rw [mul_entry]
    simp only [map_add,map_sum,map_mul,map_intCast,encodeZ,RingEquiv.apply_symm_apply,S,pk,designToPub,columns]

end
end Frodo.Security.Figure5SharedRows
