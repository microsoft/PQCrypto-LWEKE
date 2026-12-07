import SecurityProofs.Figure5.FreshMatrixOracle
import SecurityProofs.Figure5.CoeffPKE

/-! Install ideal SHAKE128 Gen rows in an otherwise fixed primitive record.
The canonical representation stores every residue as a 16-bit little-endian
word with zero high bits. The decoded Gen table is the interface observed
by the scheme. -/
namespace Frodo.Security.Figure5FreshGenPrimitives
open Frodo Ietf SHAKEMatrix
open SeededEncryption (bytesEquiv)
open Frodo.KEM (Profile Xof)
open scoped Classical
noncomputable section

open private SHAKEMatrix.lookup from SecurityProofs.Shared.SHAKEMatrix

abbrev Table (p : Profile) := Figure5FreshMatrixOracle.Table p

def isGen (p : Profile) (alg : Xof) (input : List UInt8) (n : ℕ) : Prop :=
  alg = .shake128 ∧ n = 2*p.n ∧ ∃ k, SHAKEMatrix.address p k = input

def rawBase (p : Profile) (base : Primitives) (t : RawOracle p) : Primitives where
  aes128 := base.aes128
  shake alg input n := if isGen p alg input n then (oracle p t).shake alg input n else base.shake alg input n

theorem off (p : Profile) (base : Primitives) (t : RawOracle p) (alg : Xof) (input : List UInt8) (n : ℕ)
    (h : ¬ isGen p alg input n) : (rawBase p base t).shake alg input n = base.shake alg input n := if_neg h

private theorem otherLength (p : Profile) (base : Primitives) (t : RawOracle p) (alg : Xof)
    (input : List UInt8) (n : ℕ) (h : n ≠ 2*p.n) : (rawBase p base t).shake alg input n = base.shake alg input n :=
  off _ _ _ _ _ _ (fun hit => h hit.2.1)

/-- Every raw Gen call receives its chosen byte string, including a word's
unused high bit when d = 15. -/
theorem raw_query (p : Profile) (base : Primitives) (t : RawOracle p) (k : SHAKEMatrix.Seed × Fin p.n) :
    (rawBase p base t).shake .shake128 (SHAKEMatrix.address p k) (2*p.n) =
      bytesEquiv (2*p.n) (t k.1 k.2) := by
  simp only [rawBase,if_pos (show isGen p _ _ _ from ⟨rfl,rfl,k,rfl⟩),SHAKEMatrix.lookup]

theorem raw_gen (p : Profile) (h : p.generator = .shake) (base : Primitives) (t : RawOracle p)
    (s : SHAKEMatrix.Seed) :
    (AlgebraicIetf.ops p (rawBase p base t)).gen (bytesEquiv 16 s) = expanded p t s := by
  funext i j
  rw [gen_entries p h]
  have get {α : Type} {n : ℕ} (f : Fin n → α) (i : Fin n) : (Vector.ofFn f).get i = f i :=
    Vector.getElem_ofFn i.isLt
  simp only [AlgebraicIetf.ops,AlgebraicIetf.ofWords,Gen,genTable,h,asMatrix,tabulate,get]
  change (BitVec.ofNat p.d (read16 ((rawBase p base t).shake .shake128 (SHAKEMatrix.address p (s,i)) _) _)).toFin = _
  rw [raw_query]
  rfl

private theorem fits (p : Profile) : 2^p.d ≤ 65536 := by
  obtain ⟨l,v,g⟩ := p; cases l <;> cases v <;> cases g <;> decide

def canonical (p : Profile) (G : Table p) : RawOracle p := fun s i =>
  pack (fun j => ⟨(G s i j).val,lt_of_lt_of_le (G s i j).isLt (fits p)⟩)

theorem expanded_canonical (p : Profile) (h : p.generator = .shake) (G : Table p) :
    expanded p (canonical p G) = G := by
  funext s i j
  rw [gen_entries p h]
  unfold canonical row
  rw [read_pack]
  exact Fin.ext (Nat.mod_eq_of_lt (G s i j).isLt)

def baseOf (p : Profile) (_h : p.generator = .shake) (base : Primitives) (G : Table p) : Primitives :=
  rawBase p base (canonical p G)

@[simp] theorem gen (p : Profile) (h : p.generator = .shake) (base : Primitives) (G : Table p)
    (s : SHAKEMatrix.Seed) :
    (AlgebraicIetf.ops p (baseOf p h base G)).gen (bytesEquiv 16 s) = G s := by
  rw [baseOf,raw_gen p h,expanded_canonical p h]

private theorem output_lengths (p : Profile) :
    16 ≠ 2*p.n ∧ 4*(p.n*8) ≠ 2*p.n ∧ 2*(2*(8*p.n)+64) ≠ 2*p.n ∧
      p.secBytes ≠ 2*p.n ∧ p.seedSEBytes+p.secBytes ≠ 2*p.n := by
  obtain ⟨l,v,g⟩ := p; cases l <;> cases v <;> cases g <;> decide

theorem raw_matrixSeed (p : Profile) (base : Primitives) (t : RawOracle p) (z : Bytes 16) :
    (AlgebraicIetf.ops p (rawBase p base t)).matrixSeed z = (AlgebraicIetf.ops p base).matrixSeed z :=
  otherLength p base t _ _ _ (output_lengths p).1

@[simp] theorem matrixSeed (p : Profile) (h : p.generator = .shake) (base : Primitives) (G : Table p) (z : Bytes 16) :
    (AlgebraicIetf.ops p (baseOf p h base G)).matrixSeed z = (AlgebraicIetf.ops p base).matrixSeed z :=
  raw_matrixSeed p base _ z

@[simp] theorem encode (p : Profile) (h : p.generator = .shake) (base : Primitives) (G : Table p)
    (m : Figure5Profile.Field p) :
    (AlgebraicIetf.ops p (baseOf p h base G)).encode m = (AlgebraicIetf.ops p base).encode m := rfl

/-- Decoding raw or canonical rows gives the same Gen function, including
when different raw high bits decode to the same q-residue. -/
private theorem raw_gen_all (p : Profile) (h : p.generator = .shake) (base : Primitives) (t : RawOracle p) :
    (AlgebraicIetf.ops p (rawBase p base t)).gen =
      fun s => expanded p t ((bytesEquiv 16).symm s) := by
  funext s
  have index : bytesEquiv 16 ((bytesEquiv 16).symm s) = s := Equiv.apply_symm_apply _ _
  exact (congrArg ((AlgebraicIetf.ops p (rawBase p base t)).gen) index.symm).trans
    (raw_gen p h base t ((bytesEquiv 16).symm s))

/-- Replacing the matrix rows changes only Gen in the algebraic IETF record.
The key and encryption noise, public-key hash, derivation and final hash
still invoke the supplied base primitive. -/
theorem raw_ops (p : Profile) (h : p.generator = .shake) (base : Primitives) (t : RawOracle p) :
    AlgebraicIetf.ops p (rawBase p base t) =
      { AlgebraicIetf.ops p base with gen := fun s => expanded p t ((bytesEquiv 16).symm s) } := by
  let b := rawBase p base t
  obtain ⟨z,k,e,sec,material⟩ := output_lengths p
  have master (u : Bytes 16) : b.shake p.xof (octets u) 16 = _ := raw_matrixSeed p base t u
  have keys : AlgebraicIetf.keyNoise p b = AlgebraicIetf.keyNoise p base := by
    funext s
    simp only [b,AlgebraicIetf.keyNoise,otherLength _ _ _ _ _ _ k]
  have enc : AlgebraicIetf.encNoise p b = AlgebraicIetf.encNoise p base := by
    funext s
    simp only [b,AlgebraicIetf.encNoise,otherLength _ _ _ _ _ _ e]
  have pk (v : Ietf.Public p) : publicHash b v = publicHash base v := otherLength _ _ _ _ _ _ sec
  have der : derive p b = derive p base := by
    funext pk m s
    simp only [derive,b,otherLength _ _ _ _ _ _ material]
  have final (c : Ietf.Cipher p) (v : Bytes p.secBytes) : finish b c v = finish base c v :=
    otherLength _ _ _ _ _ _ sec
  have mat : (fun s => AlgebraicIetf.ofWords (Gen p b s)) =
      (fun s => expanded p t ((bytesEquiv 16).symm s)) := raw_gen_all p h base t
  change AlgebraicIetf.ops p b = _
  have master_eq := funext master
  have final_eq := funext (fun c : Algebraic.Cipher p.d p.n (AlgebraicIetf.domains p) => funext (final (AlgebraicIetf.cipherTo p c)))
  simp only [AlgebraicIetf.ops,keys,enc,pk,der]
  erw [master_eq, final_eq, mat]
  rfl

theorem ops_raw (p : Profile) (h : p.generator = .shake) (base : Primitives) (t : RawOracle p) :
    AlgebraicIetf.ops p (rawBase p base t) =
      AlgebraicIetf.ops p (baseOf p h base (expanded p t)) := by
  rw [baseOf,raw_ops p h,raw_ops p h,expanded_canonical p h]

theorem pke_raw (p : Profile) (h : p.generator = .shake) (base : Primitives) (t : RawOracle p) :
    Figure5Profile.pke p (rawBase p base t) =
      Figure5Profile.pke p (baseOf p h base (expanded p t)) := by
  unfold Figure5Profile.pke
  rw [ops_raw p h base t]

theorem frozen_raw (p : Profile) (h : p.generator = .shake) (base : Primitives) (t : RawOracle p)
    (T : NoiseTape.Tables p) :
    Figure5CoeffPKE.frozen p (rawBase p base t) T =
      Figure5CoeffPKE.frozen p (baseOf p h base (expanded p t)) T := by
  simp only [Figure5CoeffPKE.frozen,Figure5CoeffPKE.keyAt,Figure5CoeffPKE.encAt,ops_raw p h base t]

/-- Combine the matrix replacement with an independent tagged raw
coefficient-expansion table, as in the CCA source experiment. -/
theorem pke_expansion_raw (p : Profile) (h : p.generator = .shake) (base : Primitives)
    (t : RawOracle p) (T : Figure5Expansion.Table p) :
    Figure5Profile.pke p (Figure5Expansion.primitives p (rawBase p base t) T) =
      Figure5Profile.pke p (Figure5Expansion.primitives p (baseOf p h base (expanded p t)) T) := by
  simpa only [Figure5CoeffPKE.frozen_raw] using
    frozen_raw p h base t (fun d s => AdaptiveNoise.readSlots p d (T d s))

end
end Frodo.Security.Figure5FreshGenPrimitives
