import SecurityProofs.Figure5.Profile

/-! Freeze the two IETF noise-expansion streams as a byte table.
A table uses the actual SHAKE variant and the full tagged seed address.
Every requested prefix at an installed address reads the same stream. -/
namespace Frodo.Security.Figure5Expansion
open Frodo Ietf AdaptiveNoise
open Frodo.KEM (Profile Xof)
open scoped Classical
noncomputable section

abbrev Row (p : Profile) (d : Domain) := Bytes (2 * Fintype.card (slots p.n d))
abbrev Table (p : Profile) := (d : Domain) → Bytes p.seedSEBytes → Row p d

/-- Install a finite prefix. For positions beyond the installed row, read
the corresponding byte of the original XOF's prefix of length i+1. -/
private def extend {w : ℕ} (row : Bytes w) (base : Primitives) (alg : Xof)
    (input : List UInt8) (i : ℕ) : UInt8 :=
  if h : i < w then row[i] else (base.shake alg input (i+1))[i]

def primitives (p : Profile) (base : Primitives) (T : Table p) : Primitives where
  aes128 := base.aes128
  shake alg input len :=
    if alg = p.xof then
      if h : ∃ a : Domain × Bytes p.seedSEBytes, address a = input then
        let a := Classical.choose h
        Vector.ofFn fun i => extend (T a.1 a.2) base alg input i.val
      else base.shake alg input len
    else base.shake alg input len

theorem shake_tagged (p : Profile) (base : Primitives) (T : Table p) (d : Domain)
    (s : Bytes p.seedSEBytes) (n : ℕ) :
    (primitives p base T).shake p.xof (address (d,s)) n =
      Vector.ofFn fun i => extend (T d s) base p.xof (address (d,s)) i.val := by
  have hit : ∃ a : Domain × Bytes p.seedSEBytes, address a = address (d,s) := ⟨(d,s),rfl⟩
  have eq : Classical.choose hit = (d,s) := address_injective _ (Classical.choose_spec hit)
  simp only [primitives,if_true,dif_pos hit]
  exact congrArg (fun a : Domain × Bytes p.seedSEBytes =>
    Vector.ofFn (n:=n) fun i => extend (T a.1 a.2) base p.xof (address (d,s)) i.val) eq

@[simp] theorem shake_row (p : Profile) (base : Primitives) (T : Table p) (d : Domain)
    (s : Bytes p.seedSEBytes) :
    (primitives p base T).shake p.xof (address (d,s)) (2 * Fintype.card (slots p.n d)) = T d s := by
  rw [shake_tagged]
  apply Vector.ext
  intro i hi
  simp [extend,hi]

/-- Prefix agreement holds at tagged inputs even at lengths other than
the two lengths needed by the IETF algorithms. -/
theorem prefix_agrees (p : Profile) (base : Primitives) (T : Table p) (d : Domain)
    (s : Bytes p.seedSEBytes) {a b i : ℕ} (hi : i<a) (hj : i<b) :
    ((primitives p base T).shake p.xof (address (d,s)) a)[i] =
      ((primitives p base T).shake p.xof (address (d,s)) b)[i] := by
  simp only [shake_tagged,Vector.getElem_ofFn]

theorem shake_elsewhere (p : Profile) (base : Primitives) (T : Table p) (alg : Xof)
    (input : List UInt8) (outBytes : ℕ)
    (off : alg ≠ p.xof ∨ ∀ a : Domain × Bytes p.seedSEBytes, address a ≠ input) :
    (primitives p base T).shake alg input outBytes = base.shake alg input outBytes := by
  rcases off with h|h
  · simp [primitives,h]
  · have neg : ¬ ∃ a : Domain × Bytes p.seedSEBytes, address a = input := by simpa using h
    simp only [primitives,dif_neg neg,ite_self]

@[simp] theorem sampled_table (p : Profile) (base : Primitives) (T : Table p) :
    NoiseOWProfile.table p (primitives p base T) = fun d s => readSlots p d (T d s) := by
  funext d s
  change readSlots p d ((primitives p base T).shake p.xof (address (d,s)) _) = _
  rw [shake_row]

theorem shake_other_length (p : Profile) (base : Primitives) (T : Table p) (alg : Xof)
    (input : List UInt8) (outBytes : ℕ) (len : input.length ≠ p.seedSEBytes+1) :
    (primitives p base T).shake alg input outBytes = base.shake alg input outBytes := by
  apply shake_elsewhere _ _ _ _ _ _ (Or.inr ?_)
  rintro ⟨d,s⟩ eq
  apply len
  rw [←eq]
  simp [address,octets]

private theorem seed_sizes (p : Profile) : 16 ≠ p.seedSEBytes+1 ∧ 18 ≠ p.seedSEBytes+1 := by
  obtain ⟨l,v,g⟩ := p; cases l <;> cases v <;> cases g <;> decide

@[simp] theorem master_seed (p : Profile) (base : Primitives) (T : Table p) (z : Bytes 16) :
    (primitives p base T).shake p.xof (octets z) 16 = base.shake p.xof (octets z) 16 := by
  exact shake_other_length _ _ _ _ _ _ (by simpa [octets] using (seed_sizes p).1)

private theorem row_query (p : Profile) (base : Primitives) (T : Table p) (s : Bytes 16)
    (i len : ℕ) : (primitives p base T).shake .shake128 (le16 i ++ octets s) len =
      base.shake .shake128 (le16 i ++ octets s) len := by
  apply shake_other_length
  simpa [le16,octets] using (seed_sizes p).2

@[simp] theorem matrix (p : Profile) (base : Primitives) (T : Table p) (s : Bytes 16) :
    Gen p (primitives p base T) s = Gen p base s := by
  unfold Gen genTable
  cases p.generator with
  | aes => rfl
  | shake => simp only [row_query]

/-- The tag separates the two streams for any two seeds, even equal seeds. -/
theorem separated (p : Profile) (s t : Bytes p.seedSEBytes) :
    address (.key,s) ≠ address (.enc,t) := by
  intro h
  exact Domain.noConfusion (congrArg Prod.fst ((address_injective _) h))

private theorem transform_lengths (p : Profile) :
    p.pkBytes ≠ p.seedSEBytes+1 ∧ p.secBytes+p.secBytes+p.saltBytes ≠ p.seedSEBytes+1 ∧
    p.ctBytes+p.secBytes ≠ p.seedSEBytes+1 := by
  obtain ⟨l,v,g⟩ := p; cases l <;> cases v <;> cases g <;> decide

@[simp] theorem public_hash (p : Profile) (base : Primitives) (T : Table p) (pk : Public p) :
    publicHash (primitives p base T) pk = publicHash base pk := by
  apply shake_other_length
  simpa [octets] using (transform_lengths p).1

@[simp] theorem derivation (p : Profile) (base : Primitives) (T : Table p)
    (h m : Bytes p.secBytes) (s : Bytes p.saltBytes) :
    derive p (primitives p base T) h m s = derive p base h m s := by
  apply congrArg (Ietf.splitAt (n:=p.seedSEBytes) (m:=p.secBytes))
  apply shake_other_length
  simpa [octets,Nat.add_assoc] using (transform_lengths p).2.1

@[simp] theorem final_hash (p : Profile) (base : Primitives) (T : Table p) (ct : Cipher p)
    (k : Bytes p.secBytes) : finish (primitives p base T) ct k = finish base ct k := by
  apply shake_other_length
  simpa [octets] using (transform_lengths p).2.2

/-- Freeze the bytes that the supplied XOF returns at the two IETF lengths. -/
def ofPrimitives (p : Profile) (base : Primitives) : Table p :=
  fun d s => base.shake p.xof (address (d,s)) _

private theorem restore_at (p : Profile) (base : Primitives) (d : Domain) (s : Bytes p.seedSEBytes)
    (n : ℕ) (hn : n = 2*Fintype.card (slots p.n d)) :
    (primitives p base (ofPrimitives p base)).shake p.xof (address (d,s)) n =
      base.shake p.xof (address (d,s)) n := by
  subst n; exact shake_row _ _ _ _ _

theorem restore_key_stream (p : Profile) (base : Primitives) (s : Bytes p.seedSEBytes) :
    (primitives p base (ofPrimitives p base)).shake p.xof (0x5f :: octets s) (4*(p.n*8)) =
      base.shake p.xof (0x5f :: octets s) (4*(p.n*8)) :=
  restore_at p base .key s _ (by rw [(slot_counts p.n).1]; ring)

theorem restore_enc_stream (p : Profile) (base : Primitives) (s : Bytes p.seedSEBytes) :
    (primitives p base (ofPrimitives p base)).shake p.xof (0x96 :: octets s) (2*(2*(8*p.n)+64)) =
      base.shake p.xof (0x96 :: octets s) (2*(2*(8*p.n)+64)) :=
  restore_at p base .enc s _ (by rw [(slot_counts p.n).2]; ring)

/-- Reinstalling the scheme's own noise table recovers every algebraic
operation at the IETF interpretation, for any supplied deterministic XOF. -/
theorem restore_ops (p : Profile) (base : Primitives) :
    AlgebraicIetf.ops p (primitives p base (ofPrimitives p base)) = AlgebraicIetf.ops p base := by
  let fresh := primitives p base (ofPrimitives p base)
  have ek : AlgebraicIetf.keyNoise p fresh = AlgebraicIetf.keyNoise p base := by
    funext s; simp only [fresh, AlgebraicIetf.keyNoise,restore_key_stream]
  have ee : AlgebraicIetf.encNoise p fresh = AlgebraicIetf.encNoise p base := by
    funext s; simp only [fresh, AlgebraicIetf.encNoise,restore_enc_stream]
  have ed : derive p fresh = derive p base :=
    funext fun h => funext fun m => funext fun s => derivation _ _ _ h m s
  change AlgebraicIetf.ops p fresh = AlgebraicIetf.ops p base
  simp only [AlgebraicIetf.ops, ek, ee, ed, fresh]
  congr 1
  · funext z; exact master_seed p base (ofPrimitives p base) z
  · funext s; exact congrArg AlgebraicIetf.ofWords (matrix p base (ofPrimitives p base) s)
  · funext pk; exact public_hash p base (ofPrimitives p base) (AlgebraicIetf.publicTo p pk)
  · funext ct k; exact final_hash p base (ofPrimitives p base) (AlgebraicIetf.cipherTo p ct) k

theorem restore_pke (p : Profile) (base : Primitives) :
    Figure5Profile.pke p (primitives p base (ofPrimitives p base)) = Figure5Profile.pke p base := by
  rw [Figure5Profile.pke,restore_ops]
  rfl


end
end Frodo.Security.Figure5Expansion
