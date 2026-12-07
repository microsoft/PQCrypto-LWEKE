import CRef_to_Lean.DotProduct
import CRef_to_Lean.DecapSelection

/-! Interpretation of the 16-bit C arrays at the two comparison call sites. -/
namespace Frodo.KEM
open Frodo.Selection

def referenceMask (p : Profile) : BitVec 16 := BitVec.ofNat 16 (2^p.d - 1)

def maskWords (p : Profile) {r c : Nat} (a : Matrix 16 r c) : Matrix 16 r c :=
  fun i j => a i j &&& referenceMask p

def widenWords {d r c : Nat} (a : Matrix d r c) : Matrix 16 r c :=
  fun i j => (a i j).setWidth 16

def rawPairs {r c : Nat} (a b : Matrix 16 r c) : List (BitVec 16 × BitVec 16) :=
  (List.finRange r).flatMap fun i => (List.finRange c).map fun j => (a i j,b i j)

/-- The C user's mask on each 16-bit word canonicalizes the residue. At
D=15 the entire incoming high bit may be arbitrary. -/
theorem maskWords_eq (p : Profile) {r c : Nat} (a : Matrix 16 r c) :
    maskWords p a = widenWords (Frodo.DotProduct.narrow p.d a) := by
  funext i j
  cases p with
  | mk l v g =>
    cases l
    · exact Frodo.DotProduct.c_final_mask15 _
    · simpa [maskWords, widenWords, Frodo.DotProduct.narrow, referenceMask, Profile.d]
        using Frodo.DotProduct.c_final_mask16 (a i j)
    · simpa [maskWords, widenWords, Frodo.DotProduct.narrow, referenceMask, Profile.d]
        using Frodo.DotProduct.c_final_mask16 (a i j)

/-- The first regenerated array may contain any representative. The second
already has canonical words from frodo_add. The received arrays are the
canonical results of unpacking. These are the four actual arguments to the two
C comparisons. -/
theorem raw_reference_selection (p : Profile) (received : CipherBody p)
    (bbp : Matrix 16 8 p.n) (cc : Matrix 16 8 8)
    (hcc : maskWords p cc = cc) (keys : List (BitVec 8 × BitVec 8)) :
    selectKey (verify (rawPairs (widenWords (unpack p 8 p.n received.c1)) (maskWords p bbp)) |||
               verify (rawPairs (widenWords (unpack p 8 8 received.c2)) cc)) keys =
      if (CipherBody.mk (pack p (Frodo.DotProduct.narrow p.d bbp))
              (pack p (Frodo.DotProduct.narrow p.d cc)) = received)
      then keys.map Prod.fst else keys.map Prod.snd := by
  have hc : cc = widenWords (Frodo.DotProduct.narrow p.d cc) := hcc.symm.trans (maskWords_eq p cc)
  conv =>
    lhs
    rw [hc,maskWords_eq]
  exact reference_selection p received _ _ keys

/-- Two arbitrary serialized secret keys with the same public fields and
the same reduced secret matrix give the same answer for every ciphertext. -/
theorem decapsBytes_eq_of_representatives (p : Profile) (h : Primitives)
    (k k' : Bytes p.skBytes) (ct : Bytes p.ctBytes)
    (hs : (parseSecret p k).s = (parseSecret p k').s)
    (hpk : (parseSecret p k).pk = (parseSecret p k').pk)
    (hhash : (parseSecret p k).pkh = (parseSecret p k').pkh)
    (hwords : ∀ i j, ((parseSecret p k).st i j).setWidth p.d =
                      ((parseSecret p k').st i j).setWidth p.d) :
    decapsBytes p h k ct = decapsBytes p h k' ct := by
  have hm : reduceSecret p (parseSecret p k).st = reduceSecret p (parseSecret p k').st := by
    funext i j
    apply BitVec.eq_of_toNat_eq
    simpa only [reduceSecret,transpose,BitVec.toNat_ofNat,BitVec.toNat_setWidth] using
      congrArg BitVec.toNat (hwords j i)
  unfold decapsBytes decaps decrypt
  simp only [hm, hs, hpk, hhash]

/-- At D=15, flip bit 15 independently in any subset of the stored secret
coefficients. The serialized keys give exactly the same decapsulation result. -/
theorem flip_high_bits_640 (v : Variant) (g : Generator) (h : Primitives)
    (key : Bytes (Profile.mk .l640 v g).skBytes)
    (ct : Bytes (Profile.mk .l640 v g).ctBytes)
    (toggle : Fin 8 → Fin (Profile.mk .l640 v g).n → Bool) :
    let p : Profile := ⟨.l640,v,g⟩
    let old := parseSecret p key
    let fresh : Secret p := { old with st := fun i j => (if toggle i j then old.st i j ^^^ 0x8000 else old.st i j) }
    decapsBytes p h (secretBytes fresh) ct = decapsBytes p h key ct := by
  dsimp only
  apply decapsBytes_eq_of_representatives
  · simp only [parseSecret_secretBytes]
  · simp only [parseSecret_secretBytes]
  · simp only [parseSecret_secretBytes]
  · intro i j
    simp only [parseSecret_secretBytes,Profile.d]
    split
    · rw [BitVec.setWidth_xor]
      change _ ^^^ (0 : BitVec 15) = _
      simp
    · rfl

end Frodo.KEM
