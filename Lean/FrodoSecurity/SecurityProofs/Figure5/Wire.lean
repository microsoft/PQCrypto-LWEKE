import SecurityProofs.Figure5.Algebraic
import AlgebraicIetfRefinement
import SecurityProofs.Correctness.SeededEncryption

/-! Figure 5's raw hash addresses instantiated with the IETF profile's
serialized public key, ciphertext body, message, salt and prekey. -/
namespace Frodo.Security.Figure5Wire
open Frodo Frodo.Ietf
open Frodo.KEM (Profile)
open Frodo.Security.Games
noncomputable section

/-- List the low bit first within each octet, consistent with the SHAKE
bitstring convention. The original IETF algorithms operate on octets. -/
def octetBits (b : UInt8) : List Bool :=
  List.ofFn fun i : Fin 8 => b.toBitVec.getLsbD i

def bits (xs : List UInt8) := xs.flatMap octetBits

@[simp] theorem bits_append (xs ys : List UInt8) : bits (xs ++ ys) = bits xs ++ bits ys := by
  simp [bits]

private theorem octet_inj : Function.Injective octetBits := by
  intro a b e
  apply UInt8.toBitVec_inj.mp
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  have eq := congrArg (fun l : List Bool => l[i]?) e
  change (List.ofFn (fun j : Fin 8 => a.toBitVec.getLsbD j))[i]? = (List.ofFn (fun j : Fin 8 => b.toBitVec.getLsbD j))[i]? at eq
  simpa only [List.getElem?_ofFn, hi, dif_pos,Option.some.injEq] using eq

theorem bits_inj : Function.Injective bits := by
  intro xs
  induction xs with
  | nil =>
    intro ys e
    cases ys with
    | nil => rfl
    | cons b ys => have := congrArg List.length e; simp [bits,octetBits] at this
  | cons a xs ih =>
    intro ys e
    cases ys with
    | nil => have := congrArg List.length e; simp [bits,octetBits] at this
    | cons b ys =>
      change octetBits a ++ bits xs = octetBits b ++ bits ys at e
      obtain ⟨head,tail⟩ := List.append_inj e (by simp [octetBits])
      rw [octet_inj head,ih tail]

/-- Decode one low-bit-first octet from the beginning of a query. -/
def readOctet (x : List Bool) : UInt8 :=
  UInt8.ofBitVec (Encoding.bitsLE 8 (fun i => (x[i]?).getD false))

def readOctets : ℕ → List Bool → List UInt8
  | 0, _ => []
  | n+1, x => readOctet x :: readOctets n (x.drop 8)

private theorem read_head (b : UInt8) (xs : List Bool) :
    readOctet (octetBits b ++ xs) = b := by
  apply UInt8.toBitVec_inj.mp
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  change (Encoding.bitsLE 8 (fun j => ((octetBits b ++ xs)[j]?).getD false)).getLsbD i = b.toBitVec.getLsbD i
  rw [Encoding.bit_bitsLE _ hi]
  have inHead : i < (octetBits b).length := by simpa [octetBits] using hi
  change ((octetBits b ++ xs)[i]?).getD false = _
  rw [List.getElem?_append_left (l₂:=xs) inHead]
  simp only [octetBits,List.getElem?_ofFn,dif_pos hi,Option.getD_some]

private theorem octets_inverse (xs : List UInt8) : readOctets xs.length (bits xs) = xs := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    change readOctet (octetBits x ++ bits xs) :: readOctets xs.length ((octetBits x ++ bits xs).drop 8) = x::xs
    rw [read_head,show 8=(octetBits x).length by simp [octetBits],List.drop_left,ih]

@[simp] private theorem read_len (n : ℕ) (x : List Bool) : (readOctets n x).length = n := by
  induction n generalizing x with
  | zero => rfl
  | succ n ih => simp [readOctets,ih]

private theorem bits_len (xs : List UInt8) : (bits xs).length = 8 * xs.length := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    change (octetBits x ++ bits xs).length = _
    simp [octetBits,ih,Nat.mul_succ,Nat.add_comm]
    omega

/-- The concrete byte interpretation ignores a trailing incomplete octet.
Honest Figure 5 queries always have length divisible by eight. -/
def rawOctets (x : List Bool) := readOctets (x.length/8) x

@[simp] theorem raw_bits (xs : List UInt8) : rawOctets (bits xs) = xs := by
  rw [rawOctets,bits_len,Nat.mul_div_cancel_left _ (by decide : 0<8),octets_inverse]

def field {n : ℕ} (x : Bytes n) := bits (octets x)

theorem field_inj (n : ℕ) : Function.Injective (@field n) := by
  intro x y h
  have e := bits_inj h
  cases x with | mk a ha =>
    cases y with | mk b hb =>
      have eq : a = b := by simpa [octets] using congrArg List.toArray e
      subst b
      rfl

def fields (p : Profile) : Games.Aligned.Fields p.d p.n (AlgebraicIetf.domains p) where
  pk pk := field (publicBytes (AlgebraicIetf.publicTo p pk))
  body b := let c := AlgebraicIetf.bodyTo p b; field (c.c1.append c.c2)
  msg := field
  salt := field
  digest := field
  key := field

/-- Extend the concrete octet functions to total bitstring tables. Incomplete
trailing octets are ignored outside the specified byte interface. -/
def tables (p : Profile) (pr : Primitives) : Games.Aligned.Hashes (AlgebraicIetf.domains p) where
  G₁ x := pr.shake p.xof (rawOctets x) p.secBytes
  G₂ x := Ietf.splitAt (pr.shake p.xof (rawOctets x) (p.seedSEBytes + p.secBytes))
  F x := pr.shake p.xof (rawOctets x) p.secBytes


/-- At every profile, the hashed fields in the Figure 5 model give exactly
the three hash operations of the algebraic IETF refinement. -/
theorem ops_ietf (p : Profile) (pr : Primitives) :
    Games.Aligned.ops (AlgebraicIetf.ops p pr) (fields p) (tables p pr) = AlgebraicIetf.ops p pr := by
  have inv := raw_bits
  unfold Games.Aligned.ops AlgebraicIetf.ops
  congr 1
  · funext pk
    exact congrArg (fun input => pr.shake p.xof input p.secBytes) (inv _)
  · funext digest m salt
    change Ietf.splitAt (pr.shake p.xof (rawOctets (field digest ++ field m ++ field salt)) _) = _
    simp only [field,← bits_append, inv]
    rfl
  · funext ct k
    change pr.shake p.xof (rawOctets ((fields p).body ct.body ++ field ct.salt ++ field k)) _ = _
    simp only [fields, field, ← bits_append, inv]
    simp [Ietf.finish,Ietf.cipherBytes, AlgebraicIetf.cipherTo,octets,Vector.append]

@[simp] theorem field_length (x : Bytes n) : (field x).length = 8*n := by
  simp [field, bits_len, octets]

/-- Recover a fixed-width message field from a public hash query. -/
def decodeField (n : ℕ) (x : List Bool) : Option (Bytes n) :=
  if x.length = 8*n then some ⟨(readOctets n x).toArray,by simp⟩ else none

@[simp] theorem decode_field (x : Bytes n) : decodeField n (field x) = some x := by
  have h : (octets x).length = n := by simp [octets]
  unfold decodeField
  rw [if_pos (field_length _)]
  have eq : readOctets n (field x) = octets x := by
    change readOctets n (bits (octets x)) = octets x
    exact (congrArg (fun m => readOctets m (bits (octets x))) h.symm).trans (octets_inverse _)
  simp [eq,octets]

/-- Fixed-length field boundaries make every honest coin-derivation address
unambiguous, including when the profile's salt is empty. -/
theorem derivation_address_inj (p : Profile) :
    Function.Injective (fun x : Bytes p.secBytes × Bytes p.secBytes × Bytes p.saltBytes =>
      field x.1 ++ field x.2.1 ++ field x.2.2) := by
  rintro ⟨d,m,s⟩ ⟨d',m',s'⟩ h
  obtain ⟨front,hs⟩ := List.append_inj' h (by simp)
  obtain ⟨hd,hm⟩ := List.append_inj front (by simp)
  simp only [Prod.mk.injEq]
  exact ⟨field_inj _ hd, field_inj _ hm, field_inj _ hs⟩

theorem pk_field_inj (p : Profile) : Function.Injective (fields p).pk := by
  intro x y e
  have bytes := field_inj _ e
  have back := congrArg (fun b => AlgebraicIetf.publicOf p (Ietf.parsePublic p b)) bytes
  simpa using back

theorem body_field_inj (p : Profile) : Function.Injective (fields p).body := by
  intro x y e
  have bytes := field_inj _ e
  let b := AlgebraicIetf.bodyTo p
  have first : (b x).c1 = (b y).c1 := Vector.append_inj_left bytes
  have second : (b x).c2 = (b y).c2 := Vector.append_inj_right bytes
  have both : b x = b y := by
    cases eqx : b x; cases eqy : b y
    simp only [eqx,eqy] at first second
    simp_all
  simpa [b] using congrArg (AlgebraicIetf.bodyOf p) both

/-- The full final-hash address uniquely determines the body, salt, and
prekey. This includes raw field equality across two different users. -/
theorem finish_address_inj (p : Profile) :
    Function.Injective (fun x : Algebraic.Body p.d p.n × Bytes p.saltBytes × Bytes p.secBytes =>
      (fields p).body x.1 ++ field x.2.1 ++ field x.2.2) := by
  rintro ⟨c,s,k⟩ ⟨c',s',k'⟩ h
  obtain ⟨front,hk⟩ := List.append_inj' h (by simp)
  obtain ⟨hc,hs⟩ := List.append_inj' front (by simp)
  exact Prod.ext (body_field_inj _ hc) (Prod.ext (field_inj _ hs) (field_inj _ hk))

/-- Distinct prekeys yield distinct final-hash inputs for the same ciphertext
at all parameter profiles, including a zero-length salt. -/
theorem final_address_inj (p : Profile) (ct : Algebraic.Body p.d p.n) (salt : Bytes p.saltBytes) :
    Function.Injective (fun k : Bytes p.secBytes => (fields p).body ct ++ field salt ++ field k) := by
  intro a b e
  exact field_inj _ (List.append_cancel_left e)

end
end Frodo.Security.Figure5Wire
