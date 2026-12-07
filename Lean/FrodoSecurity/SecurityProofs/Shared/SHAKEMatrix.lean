import SecurityProofs.Shared.PMFLaws
import SecurityProofs.Correctness.SeededEncryption
import SecurityProofs.Shared.PublicMatrixROM
import Mathlib.Logic.Equiv.Fin.Basic

/-! # The SHAKE public-matrix generator in the ideal row-oracle model

The oracle is sampled uniformly on all seed/row inputs that Gen may use, at
the prescribed 2n-byte output length. Its replies to repeated queries agree.
The rest of the SHAKE interface is immaterial to Gen.
-/
namespace Frodo.Security.SHAKEMatrix
open Ietf
open KEM (Profile)
open SeededEncryption (bytesEquiv)
open scoped ENNReal BigOperators Classical
noncomputable section

abbrev Seed := Fin 16 → Fin 256
abbrev Raw (n : ℕ) := Fin (2*n) → Fin 256
abbrev W := Fin 65536
abbrev flat (α : Type) [Fintype α] [Nonempty α] := PMF.uniformOfFintype α

theorem flat_equiv {A B : Type} [Fintype A] [Fintype B] [Nonempty A] [Nonempty B]
    (e : A ≃ B) : (flat A).map e = flat B := PMFLaws.uniform_map_equiv e

private theorem flat_snd (A B : Type) [Fintype A] [Fintype B] [Nonempty A] [Nonempty B] :
    (flat (A × B)).map Prod.snd = flat B := by
  ext b
  rw [PMF.map_apply, tsum_fintype, Fintype.sum_prod_type]
  simp [flat, PMF.uniformOfFintype_apply, Fintype.card_prod, ENNReal.mul_inv, nsmul_eq_mul,
    ← mul_assoc]
  rw [ENNReal.mul_inv_cancel (by exact_mod_cast Fintype.card_ne_zero) (by simp), one_mul]

private def half {n : ℕ} (k : Fin (2*n)) : Fin n := ⟨k.val/2, by omega⟩

/-- Serialize full unsigned words into successive little-endian byte pairs. -/
def pack {n : ℕ} (v : Fin n → W) (k : Fin (2*n)) : Fin 256 :=
  if k.val % 2 = 0 then ⟨(v (half k)).val % 256, by omega⟩
  else ⟨(v (half k)).val / 256, by have := (v (half k)).isLt; omega⟩

theorem read_pack {n : ℕ} (v : Fin n → W) (j : Fin n) :
    read16 (bytesEquiv (2*n) (pack v)) j.val = (v j).val := by
  have he : 2*j.val < 2*n := by omega
  have ho : 2*j.val+1 < 2*n := by omega
  have eh : half (⟨2*j.val,he⟩ : Fin (2*n)) = j := Fin.ext (by dsimp [half]; omega)
  have oh : half (⟨2*j.val+1,ho⟩ : Fin (2*n)) = j := Fin.ext (by dsimp [half]; omega)
  simp only [read16, byteAt, dif_pos he, dif_pos ho, bytesEquiv, Equiv.coe_fn_mk,
    Vector.getElem_ofFn, UInt8.toNat_ofFin]
  simp [pack, eh, oh, Nat.mul_add_mod, Nat.mod_add_div]

def packEquiv (n : ℕ) : (Fin n → W) ≃ Raw n :=
  Equiv.ofBijective pack ((Fintype.bijective_iff_injective_and_card _).mpr (by
    constructor
    · intro x y h
      funext j
      exact Fin.ext <| (read_pack x j).symm.trans
        ((congrArg (fun a => read16 (bytesEquiv (2*n) a) j.val) h).trans (read_pack y j))
    · simp [Raw, W, Fintype.card_fun, pow_mul]))

private def reduce (p : Profile) (w : W) : Algebraic.Residue p.d :=
  (BitVec.ofNat p.d w.val).toFin

private def split (p : Profile) : W ≃ Fin (2^(16-p.d)) × Fin (2^p.d) :=
  (finCongr (show 65536 = 2^(16-p.d) * 2^p.d by
    rcases p with ⟨l,v,g⟩; cases l <;> cases v <;> cases g <;> decide)).trans finProdFinEquiv.symm

private theorem reduce_uniform (p : Profile) : (flat W).map (reduce p) = flat _ := by
  let e := split p
  have he : reduce p = Prod.snd ∘ e := by
    funext w
    rfl
  rw [he, ← PMF.map_comp, flat_equiv, flat_snd]

def row (p : Profile) (r : Raw p.n) (j : Fin p.n) : Algebraic.Residue p.d :=
  (BitVec.ofNat p.d (read16 (bytesEquiv (2*p.n) r) j.val)).toFin

/-- The actual read16/BitVec.ofNat conversion of a uniform 2n-byte row gives
n independent uniform coefficients (also for d=15, where a high bit is discarded). -/
theorem row_uniform (p : Profile) :
    (flat (Raw p.n)).map (row p) = flat (Fin p.n → Algebraic.Residue p.d) := by
  rw [← flat_equiv (packEquiv p.n), PMF.map_comp]
  have he : row p ∘ packEquiv p.n = (fun v j => reduce p (v j)) := by
    funext v j
    change (BitVec.ofNat p.d (read16 (bytesEquiv _ (pack v)) j.val)).toFin = _
    rw [read_pack]
    rfl
  rw [he]
  simpa only [Hybrid.inds_uniform, reduce_uniform] using
    Hybrid.inds_map p.n (fun _ => flat W) (fun _ => reduce p)

def address (p : Profile) (k : Seed × Fin p.n) : List UInt8 :=
  le16 k.2.val ++ octets (bytesEquiv 16 k.1)

/-- A little-endian 16-bit row prefix followed by the entire seed uniquely
identifies both the row number and the seed for all three dimensions. -/
theorem address_injective (p : Profile) : Function.Injective (address p) := by
  rintro ⟨s,i⟩ ⟨t,j⟩ h
  have hn : p.n ≤ 65536 := by rcases p with ⟨l,v,g⟩; cases l <;> cases v <;> cases g <;> decide
  change _ :: _ :: octets (bytesEquiv 16 s) = _ :: _ :: octets (bytesEquiv 16 t) at h
  obtain ⟨lo,hi,tail⟩ := List.cons.inj h |>.imp_right List.cons.inj
  have hL := congrArg UInt8.toNat lo
  have hH := congrArg UInt8.toNat hi
  change i.val % 256 = j.val % 256 at hL
  change (i.val / 256) % 256 = (j.val / 256) % 256 at hH
  have ij : i = j := Fin.ext (by have := i.isLt; have := j.isLt; omega)
  have se : bytesEquiv 16 s = bytesEquiv 16 t := by
    apply Vector.toArray_inj.mp
    exact Array.toList_inj.mp tail
  exact Prod.ext ((bytesEquiv 16).injective se) ij

abbrev RawOracle (p : Profile) := Seed → Fin p.n → Raw p.n

/-- Extend the finite table at Gen addresses to a total primitive interface.
Other inputs, output lengths and algorithms receive dummy replies. -/
def oracle (p : Profile) (tab : RawOracle p) : Primitives where
  aes128 _ _ := Vector.replicate _ 0
  shake alg input len := if h : alg = .shake128 ∧ 2*p.n = len then
    if hin : ∃ k, address p k = input then
      (bytesEquiv (2*p.n) (tab hin.choose.1 hin.choose.2)).cast h.2
    else Vector.replicate _ 0
    else Vector.replicate _ 0

private theorem lookup (p : Profile) (tab : RawOracle p) (k : Seed × Fin p.n) :
    (oracle p tab).shake .shake128 (address p k) (2*p.n) = bytesEquiv _ (tab k.1 k.2) := by
  have hex : ∃ a, address p a = address p k := ⟨k,rfl⟩
  have uniq : hex.choose = k := address_injective p hex.choose_spec
  simp [oracle, hex, uniq]

def expanded (p : Profile) (t : RawOracle p) (s : Seed) : Algebraic.Mat p.d p.n p.n :=
  fun i j => (Gen p (oracle p t) (bytesEquiv 16 s) i j).toFin

theorem gen_entries (p : Profile) (method : p.generator = .shake) (t : RawOracle p)
    (s : Seed) (i j : Fin p.n) : expanded p t s i j = row p (t s i) j := by
  have get {A : Type} {n : ℕ} (f : Fin n → A) (k : Fin n) :
      (Vector.ofFn f).get k = f k := Vector.getElem_ofFn k.isLt
  simp only [expanded, Gen, genTable, method, asMatrix, tabulate, get]
  change (BitVec.ofNat p.d (read16 ((oracle p t).shake .shake128 (address p (s,i)) _) _)).toFin = _
  rw [lookup]
  rfl

/-- Applying the same uniformity-preserving conversion independently to the
entries of a uniform finite table yields a uniform table of converted entries. -/
private theorem map_table {I A B : Type} [Fintype I] [DecidableEq I] [Fintype A] [Nonempty A]
    [Fintype B] [Nonempty B] (f : A → B) (hf : (flat A).map f = flat B) :
    (flat (I → A)).map (fun t i => f (t i)) = flat (I → B) := by
  let n := Fintype.card I
  let e : Fin n ≃ I := (Fintype.equivFin I).symm
  let a := e.arrowCongr (Equiv.refl A)
  let b := e.arrowCongr (Equiv.refl B)
  have hfi : (flat (Fin n → A)).map (fun t i => f (t i)) = flat (Fin n → B) := by
    simpa only [Hybrid.inds_uniform, hf] using
      Hybrid.inds_map n (fun _ => flat A) (fun _ => f)
  rw [← flat_equiv a, ← flat_equiv b, ← hfi, PMF.map_comp, PMF.map_comp]
  rfl

/-- The full function taking each public seed to its Gen matrix is uniform
on matrix-valued functions, with consistent answers across repeated queries. -/
theorem oracle_law (p : Profile) (method : p.generator = .shake) :
    (flat (RawOracle p)).map (expanded p) = flat (Seed → Algebraic.Mat p.d p.n p.n) := by
  have hmat := map_table (I := Fin p.n) (row p) (row_uniform p)
  have hfull := map_table (I := Seed) (A := Fin p.n → Raw p.n)
    (B := Fin p.n → Fin p.n → Algebraic.Residue p.d)
    (fun (t : Fin p.n → Raw p.n) (i : Fin p.n) => row p (t i)) hmat
  have h : expanded p = (fun t s i => row p (t s i)) := by
    funext t s i j
    exact gen_entries p method t s i j
  rw [h]
  exact hfull

private theorem flat_eval {I B : Type} [Fintype I] [DecidableEq I] [Fintype B] [Nonempty B] (i : I) :
    (flat (I → B)).map (fun x => x i) = flat B := by
  classical
  let e := (Equiv.funSplitAt i B).trans (Equiv.prodComm _ _)
  have h : (fun x : I → B => x i) = Prod.snd ∘ e := rfl
  rw [h, ← PMF.map_comp, flat_equiv, flat_snd]

/-- At any fixed seed the ideal SHAKE Gen law is the uniform matrix distribution
drawA of the PKE decision games. -/
theorem matrix_law (p : Profile) (method : p.generator = .shake) (s : Seed) :
    (flat (RawOracle p)).map (fun t => expanded p t s) = PKE.drawA p.d p.n := by
  change (flat (RawOracle p)).map ((fun t => t s) ∘ expanded p) = _
  rw [← PMF.map_comp, oracle_law p method]
  exact flat_eval (B := Algebraic.Mat p.d p.n p.n) s

/-- Publishing an independently chosen seed preserves this law conditionally at
each seed. With uniform seedLaw the seed and the matrix are independent uniform. -/
theorem publish_matrix (p : Profile) (method : p.generator = .shake) (seedLaw : PMF Seed) :
    (seedLaw.bind fun s => (flat (RawOracle p)).map (fun t => (bytesEquiv 16 s, expanded p t s))) =
    seedLaw.bind fun s => (PKE.drawA p.d p.n).map (Prod.mk (bytesEquiv 16 s)) := by
  apply congrArg seedLaw.bind
  funext s
  rw [← matrix_law p method s, PMF.map_comp]
  rfl

private theorem flat_pair (A B : Type) [Fintype A] [Fintype B] [Nonempty A] [Nonempty B] :
    ((flat A).bind fun a => (flat B).map (Prod.mk a)) = flat (A × B) := PMFLaws.uniform_product.symm

/-- The 128-bit seed and resulting matrix have uniform joint distribution
on their Cartesian product when the seed itself is uniform. -/
theorem uniform_joint (p : Profile) (method : p.generator = .shake) :
    ((flat Seed).bind fun s => (flat (RawOracle p)).map (fun t => (s, expanded p t s))) =
    flat (Seed × Algebraic.Mat p.d p.n p.n) := by
  rw [← flat_pair]
  apply congrArg (flat Seed).bind
  funext s
  change _ = (PKE.drawA p.d p.n).map (Prod.mk s)
  rw [← matrix_law p method s, PMF.map_comp]
  rfl


end
end Frodo.Security.SHAKEMatrix
