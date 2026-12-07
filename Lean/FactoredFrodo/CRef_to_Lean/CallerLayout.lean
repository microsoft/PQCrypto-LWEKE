import CRef_to_Lean.WireSpans

/-! Raw wire windows and the fields used by the typed caller. The equalities
hold for every correctly sized buffer, including arbitrary malformed keys and
ciphertexts. They concern byte values, independently of a helper implementation. -/
namespace Frodo.KEM.Caller

@[simp] theorem octets_size (x : Bytes n) : (octets x).length = n := by
  simp [octets]

@[simp] theorem octets_cat (a : Bytes n) (b : Bytes m) :
    octets (a.append b) = octets a ++ octets b := by
  change (a.toArray ++ b.toArray).toList = _
  rw [Array.toList_append]; rfl

@[simp] theorem take_octets (a : Bytes n) (tail : List UInt8) :
    (octets a ++ tail).take n = octets a := by
  rw [List.take_append_of_le_length (by simp), List.take_of_length_le (by simp)]

theorem octets_split (x : Bytes (n+m)) :
    octets x = octets (splitAt (n:=n) x).1 ++ octets (splitAt (n:=n) x).2 := by
  rw [← octets_cat, append_splitAt]

/-- Exact raw correspondence of the public seed and the packed public matrix. -/
theorem raw_public (p : Profile) (pk : Bytes p.pkBytes) :
    (octets pk).take 16 = octets (parsePublic p pk).seedA ∧
    (octets pk).drop 16 = octets (parsePublic p pk).b := by
  have hx : octets pk = octets (splitAt (n:=16) (m:=p.packedBytes p.n 8) pk).1 ++
      octets (splitAt (n:=16) (m:=p.packedBytes p.n 8) pk).2 :=
    octets_split (n:=16) (m:=p.packedBytes p.n 8) pk
  change (octets pk).take 16 = octets (splitAt (n:=16) pk).1 ∧
    (octets pk).drop 16 = octets (splitAt (n:=16) pk).2
  rw [hx]
  simp

/-- Exact raw correspondence of both ciphertext matrices and the salt. -/
theorem raw_cipher (p : Profile) (ct : Bytes p.ctBytes) :
    let c := parseCipher p ct
    let k := p.packedBytes 8 p.n
    let l := p.packedBytes 8 8
    (octets ct).take k = octets c.body.c1 ∧
    ((octets ct).drop k).take l = octets c.body.c2 ∧
    (octets ct).drop (k+l) = octets c.salt := by
  let c := parseCipher p ct
  have hx : octets ct = octets c.body.c1 ++ octets c.body.c2 ++ octets c.salt := by
    have hct := cipherBytes_parseCipher p ct
    have ho := congrArg octets hct.symm
    change octets ct = octets ((c.body.c1.append c.body.c2).append c.salt) at ho
    rw [octets_cat, octets_cat] at ho
    exact ho
  dsimp only
  rw [hx]
  simp (disch := first | assumption | (simp only [octets_size]; omega))
    [c, List.append_assoc, List.drop_append, List.drop_eq_nil_of_le,
     Nat.add_sub_cancel_left, Nat.add_sub_cancel]

/-- The incoming secret is cut into fallback bytes, the entire embedded public
key, the uncompressed secret words, and the stored public-key digest. -/
theorem raw_secret (p : Profile) (sk : Bytes p.skBytes) :
    let s := parseSecret p sk
    (octets sk).take p.secBytes = octets s.s ∧
    ((octets sk).drop p.secBytes).take p.pkBytes = octets (publicBytes s.pk) ∧
    (octets sk).drop (p.secBytes + p.pkBytes + 2*(8*p.n)) = octets s.pkh := by
  let a := splitAt (n:=p.secBytes+p.pkBytes+2*(8*p.n)) (m:=p.secBytes) sk
  let b := splitAt (n:=p.secBytes+p.pkBytes) (m:=2*(8*p.n)) a.1
  let c := splitAt (n:=p.secBytes) (m:=p.pkBytes) b.1
  have hx : octets sk = ((octets c.1 ++ octets c.2) ++ octets b.2) ++ octets a.2 := by
    have h1 : octets sk = octets a.1 ++ octets a.2 := octets_split (n:=p.secBytes+p.pkBytes+2*(8*p.n)) sk
    have h2 : octets a.1 = octets b.1 ++ octets b.2 := octets_split (n:=p.secBytes+p.pkBytes) a.1
    have h3 : octets b.1 = octets c.1 ++ octets c.2 := octets_split (n:=p.secBytes) b.1
    rw [h1, h2, h3]
  change (octets sk).take p.secBytes = octets c.1 ∧
    ((octets sk).drop p.secBytes).take p.pkBytes = octets (publicBytes (parsePublic p c.2)) ∧
    (octets sk).drop _ = octets a.2
  rw [hx, publicBytes_parsePublic]
  simp (disch := first | assumption | (simp only [octets_size]; omega))
    [List.append_assoc, List.drop_append, List.drop_eq_nil_of_le,
     show p.secBytes+p.pkBytes+2*(8*p.n)-p.secBytes = p.pkBytes+2*(8*p.n) by omega,
     Nat.add_sub_cancel_left, Nat.add_sub_cancel]

end Frodo.KEM.Caller
