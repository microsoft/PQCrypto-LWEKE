import SecurityProofs.Shared.AESMatrix
import SecurityProofs.Figure5.FreshMatrixOracle
import SecurityProofs.Figure5.CoeffPKE

/-! Canonical representation of a public AES-Gen matrix table. Each counter
addresses eight consecutive unsigned little-endian words. At 15-bit profiles
their unused most significant bit is set to zero. -/
namespace Frodo.Security.Figure5FreshGenAES
open Frodo Ietf AESMatrix
open SeededEncryption (bytesEquiv)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
abbrev Table (p : Profile) := Figure5FreshMatrixOracle.Table p

private def overlay (base : Primitives) (f : Block → Block → Block) : Primitives where
  aes128 k a := bytesEquiv 16 (f ((bytesEquiv 16).symm k) ((bytesEquiv 16).symm a))
  shake := base.shake

/-- On every key and input this primitive uses the designated ideal
permutation. The transform and noise-generating XOF is unchanged. -/
def rawBase (base : Primitives) (σ : Block → Equiv.Perm Block) : Primitives :=
  overlay base (fun s a => σ s a)

private theorem overlay_gen (p : Profile) (h : p.generator = .aes) (base : Primitives)
    (f : Block → Block → Block) (s : Block) :
    (AlgebraicIetf.ops p (overlay base f)).gen (bytesEquiv 16 s) = expanded p s (f s) := by
  funext i j
  have get {A : Type} {n : ℕ} (f : Fin n → A) (k : Fin n) : (Vector.ofFn f).get k = f k :=
    Vector.getElem_ofFn k.isLt
  simp only [AlgebraicIetf.ops,AlgebraicIetf.ofWords,expanded,Gen,genTable,h,asMatrix,tabulate,get,
    overlay,atKey,Equiv.symm_apply_apply,if_true]

theorem raw_gen (p : Profile) (h : p.generator = .aes) (base : Primitives)
    (σ : Block → Equiv.Perm Block) (s : Block) :
    (AlgebraicIetf.ops p (rawBase base σ)).gen (bytesEquiv 16 s) = expanded p s (σ s) :=
  overlay_gen p h base _ s

private theorem fits (p : Profile) : 2^p.d ≤ 65536 := by
  obtain ⟨l,v,g⟩ := p; cases l <;> cases v <;> cases g <;> decide

private def column (p : Profile) (b : Fin (p.n/8)) (j : Fin 8) : Fin p.n := ⟨8*b.val+j.val,by
  have := b.isLt
  have := j.isLt
  omega⟩

/-- The sixteen output bytes required to represent the requested row and
block of the matrix at this key. -/
def counterBlock (p : Profile) (G : Table p) (s : Block) (k : Slots p) : Block :=
  SHAKEMatrix.pack (n:=8) fun j =>
    let w := G s k.1 (column p k.2 j)
    ⟨w.val,lt_of_lt_of_le w.isLt (fits p)⟩

private def canonical (p : Profile) (base : Primitives) (G : Table p) (s a : Block) : Block :=
  if hk : ∃ k, address p k = a then counterBlock p G s hk.choose
  else (bytesEquiv 16).symm (base.aes128 (bytesEquiv 16 s) (bytesEquiv 16 a))

private theorem canonical_at (p : Profile) (base : Primitives) (G : Table p) (s : Block) (k : Slots p) :
    canonical p base G s (address p k) = counterBlock p G s k := by
  have h : ∃ j, address p j = address p k := ⟨k,rfl⟩
  simp only [canonical,dif_pos h,(address_injective p) h.choose_spec]

def baseOf (p : Profile) (_h : p.generator = .aes) (base : Primitives) (G : Table p) : Primitives :=
  overlay base (canonical p base G)

@[simp] theorem gen (p : Profile) (h : p.generator = .aes) (base : Primitives) (G : Table p) (s : Block) :
    (AlgebraicIetf.ops p (baseOf p h base G)).gen (bytesEquiv 16 s) = G s := by
  rw [baseOf,overlay_gen p h,gen_blocks p h]
  simp only [canonical_at]
  funext i j
  let b : Fin (p.n/8) := ⟨j.val/8,block_index p j⟩
  let t : Fin 8 := ⟨j.val%8,Nat.mod_lt _ (by decide)⟩
  have col : column p b t = j := Fin.ext (by change 8*(j.val/8)+j.val%8=j.val; omega)
  change (BitVec.ofNat p.d (read16 (bytesEquiv 16 (counterBlock p G s (i,b))) t.val)).toFin = G s i j
  unfold counterBlock
  rw [SHAKEMatrix.read_pack (n:=8) _ t]
  apply Fin.ext
  change (G s i (column p b t)).val % (2^p.d) = _
  rw [col,Nat.mod_eq_of_lt (G s i j).isLt]

@[simp] theorem matrixSeed (p : Profile) (h : p.generator = .aes) (base : Primitives) (G : Table p) (z : Bytes 16) :
    (AlgebraicIetf.ops p (baseOf p h base G)).matrixSeed z = (AlgebraicIetf.ops p base).matrixSeed z := rfl

@[simp] theorem encode (p : Profile) (h : p.generator = .aes) (base : Primitives) (G : Table p)
    (m : Figure5Profile.Field p) :
    (AlgebraicIetf.ops p (baseOf p h base G)).encode m = (AlgebraicIetf.ops p base).encode m := rfl

private theorem same_ops (p : Profile) (a b : Primitives) (hs : a.shake = b.shake)
    (hg : ∀ z, Gen p a z = Gen p b z) : AlgebraicIetf.ops p a = AlgebraicIetf.ops p b := by
  rcases a with ⟨aa,sh⟩
  rcases b with ⟨bb,sh'⟩
  change sh=sh' at hs
  subst sh'
  have gen_eq : (fun seed => AlgebraicIetf.ofWords (Gen p ⟨aa,sh⟩ seed)) =
      (fun seed => AlgebraicIetf.ofWords (Gen p ⟨bb,sh⟩ seed)) :=
    funext fun seed => congrArg (fun A => AlgebraicIetf.ofWords A) (hg seed)
  exact congrArg (fun g => { AlgebraicIetf.ops p ⟨aa,sh⟩ with gen := g }) gen_eq

private theorem gen_words (p : Profile) (h : p.generator = .aes) (base : Primitives)
    (σ : Block → Equiv.Perm Block) (z : Bytes 16) :
    Gen p (rawBase base σ) z = Gen p (baseOf p h base (fun s => expanded p s (σ s))) z := by
  obtain ⟨s,rfl⟩ := (bytesEquiv 16).surjective z
  have eq := (raw_gen p h base σ s).trans (gen p h base (fun t => expanded p t (σ t)) s).symm
  funext i j
  apply BitVec.toFin_inj.mp
  exact congrFun (congrFun eq i) j

private theorem shake_noise (p : Profile) (a b : Primitives) (same : a.shake = b.shake) (T : Figure5Expansion.Table p) :
    (Figure5Expansion.primitives p a T).shake = (Figure5Expansion.primitives p b T).shake := by
  rcases a with ⟨aa,sh⟩
  rcases b with ⟨bb,sh'⟩
  change sh=sh' at same
  subst sh'
  rfl

private theorem replace_noise (p : Profile) (a b : Primitives) (hs : a.shake = b.shake)
    (hg : ∀ z, Gen p a z = Gen p b z) (T : Figure5Expansion.Table p) :
    Figure5Profile.pke p (Figure5Expansion.primitives p a T) =
      Figure5Profile.pke p (Figure5Expansion.primitives p b T) := by
  have e := same_ops p (Figure5Expansion.primitives p a T) (Figure5Expansion.primitives p b T)
    (shake_noise p a b hs T) (fun z => (Figure5Expansion.matrix p a T z).trans
      ((hg z).trans (Figure5Expansion.matrix p b T z).symm))
  unfold Figure5Profile.pke
  rw [e]

/-- At every frozen noise table, the PKE using raw ideal AES agrees with
the PKE reading its decoded matrix table, for each of the six AES profiles. -/
theorem pke_raw_noise (p : Profile) (h : p.generator = .aes) (base : Primitives)
    (σ : Block → Equiv.Perm Block) (T : Figure5Expansion.Table p) :
    Figure5Profile.pke p (Figure5Expansion.primitives p (rawBase base σ) T) =
      Figure5Profile.pke p (Figure5Expansion.primitives p (baseOf p h base (fun s => expanded p s (σ s))) T) :=
  replace_noise p (rawBase base σ) (baseOf p h base (fun s => expanded p s (σ s))) rfl (gen_words p h base σ) T

end
end Frodo.Security.Figure5FreshGenAES
