import SecurityProofs.Figure5.Profile
import SecurityProofs.Figure5.Reveal

/-! Decode an arbitrary public G₂ address into the digest, message and salt
fields carried on the IETF wire. A transcript can then be filtered at a fixed
digest and salt without enumerating the message space. -/
namespace Frodo.Security.Figure5DecodeRow
open Frodo Frodo.Ietf Figure5Wire Figure5Profile Figure5Public
open Frodo.KEM (Profile)

private theorem pack_read_octet (raw : List Bool) (size : 8 ≤ raw.length) :
    octetBits (readOctet raw) = raw.take 8 := by
  apply List.ext_getElem (by simp [octetBits,Nat.min_eq_left size])
  intro i hi _
  have h : i < 8 := by simpa [octetBits] using hi
  simp only [octetBits,List.getElem_ofFn,List.getElem_take]
  change (Encoding.bitsLE 8 (fun j => (raw[j]?).getD false)).getLsbD i = _
  rw [Encoding.bit_bitsLE _ h,List.getElem?_eq_getElem (by omega)]
  rfl

private theorem pack_read (n : ℕ) (raw : List Bool) (size : raw.length = 8*n) :
    bits (readOctets n raw) = raw := by
  induction n generalizing raw with
  | zero => exact (show raw = [] from List.length_eq_zero_iff.mp (by omega)).symm
  | succ n ih =>
    change octetBits (readOctet raw) ++ bits (readOctets n (raw.drop 8)) = raw
    rw [pack_read_octet raw (by omega),ih (raw.drop 8) (by simp only [List.length_drop]; omega)]
    exact List.take_append_drop _ _

theorem decodeField_eq_some_iff (n : ℕ) (raw : List Bool) (v : Bytes n) :
    decodeField n raw = some v ↔ raw = field v := by
  constructor
  · unfold decodeField; split
    next size =>
      rintro h
      injection h with h
      subst v
      simpa [field,octets] using (pack_read n raw size).symm
    · simp
  · rintro rfl; exact decode_field v

/-- Parse each field at the profile's exact width. The final decoder
checks the entire remaining input, including when the salt has zero bytes. -/
def decode (p : Profile) (raw : List Bool) : Option (Field p × Field p × Salt p) := do
  let width := 8*p.secBytes
  let d ← decodeField p.secBytes (raw.take width)
  let rest := raw.drop width
  let m ← decodeField p.secBytes (rest.take width)
  let s ← decodeField p.saltBytes (rest.drop width)
  return (d,m,s)

@[simp] theorem decode_addr (p : Profile) (d m : Field p) (s : Salt p) :
    decode p (addr (wire p) m s d) = some (d,m,s) := by
  change decode p ((field d ++ field m) ++ field s) = _
  rw [List.append_assoc]
  simp only [decode,List.take_left' (field_length d),List.drop_left' (field_length d),
    List.take_left' (field_length m),List.drop_left' (field_length m),decode_field]
  rfl

theorem decode_eq_some_iff (p : Profile) (raw : List Bool) (d m : Field p) (s : Salt p) :
    decode p raw = some (d,m,s) ↔ raw = addr (wire p) m s d := by
  constructor
  · dsimp only [decode]
    cases hd : decodeField p.secBytes (raw.take (8*p.secBytes)) with
    | none => simp
    | some d' =>
      cases hm : decodeField p.secBytes ((raw.drop (8*p.secBytes)).take (8*p.secBytes)) with
      | none => simp
      | some m' =>
        cases hs : decodeField p.saltBytes ((raw.drop (8*p.secBytes)).drop (8*p.secBytes)) with
        | none => simp
        | some s' =>
          rintro h
          obtain ⟨rfl,rfl,rfl⟩ : d' = d ∧ m' = m ∧ s' = s := by simpa using h
          change raw = (field d' ++ field m') ++ field s'
          rw [← (decodeField_eq_some_iff ..).mp hd, ← (decodeField_eq_some_iff ..).mp hm,
            ← (decodeField_eq_some_iff ..).mp hs, List.append_assoc,List.take_append_drop,List.take_append_drop]
  · rintro rfl; exact decode_addr p d m s

private theorem decodeField_exists (n : ℕ) (raw : List Bool) (size : raw.length=8*n) :
    ∃ v, decodeField n raw = some v := by
  unfold decodeField
  rw [if_pos size]
  exact ⟨_,rfl⟩

/-- Even an arbitrary bitstring parses iff its total length is correct. -/
theorem decode_isSome_iff (p : Profile) (raw : List Bool) :
    (decode p raw).isSome ↔ raw.length = 8*p.secBytes + 8*p.secBytes + 8*p.saltBytes := by
  constructor
  · intro ok; obtain ⟨⟨d,m,s⟩,yes⟩ := Option.isSome_iff_exists.mp ok
    rw [(decode_eq_some_iff ..).mp yes]
    change ((field d ++ field m) ++ field s).length = _
    simp [Nat.add_assoc]
  · intro size
    obtain ⟨d,hd⟩ := decodeField_exists p.secBytes (raw.take (8*p.secBytes))
      (by simp only [List.length_take]; omega)
    obtain ⟨m,hm⟩ := decodeField_exists p.secBytes ((raw.drop (8*p.secBytes)).take (8*p.secBytes))
      (by simp only [List.length_take,List.length_drop]; omega)
    obtain ⟨s,hs⟩ := decodeField_exists p.saltBytes ((raw.drop (8*p.secBytes)).drop (8*p.secBytes))
      (by simp only [List.length_drop]; omega)
    dsimp only [decode]
    rw [hd,hm,hs]
    rfl

/-- Retain the exact original replies for this digest and salt. A malformed
input contributes nothing. Repeated entries stay in their transcript order. -/
def rows {V : Type} (p : Profile) (d : Field p) (s : Salt p) (log : List (List Bool × V)) :
    List (Field p × V) := log.filterMap fun (raw,v) => do
  let (dg,m,salt) ← decode p raw
  if d = dg ∧ s = salt then return (m,v) else none

theorem mem_rows {V : Type} (p : Profile) (d : Field p) (s : Salt p) (log : List (List Bool × V))
    (m : Field p) (v : V) : (m,v) ∈ rows p d s log ↔ (addr (wire p) m s d,v) ∈ log := by
  rw [rows,List.mem_filterMap]
  constructor
  · rintro ⟨⟨raw,val⟩,mem,ok⟩
    cases hd : decode p raw with
    | none => simp [hd] at ok
    | some info =>
      obtain ⟨dg,msg,salt⟩ := info
      by_cases eff : d = dg ∧ s = salt
      · obtain ⟨rfl,rfl⟩ := eff
        have ev : msg=m ∧ val=v := by simpa [hd] using ok
        obtain ⟨rfl,rfl⟩ := ev
        rwa [← (decode_eq_some_iff ..).mp hd]
      · simp [hd,eff] at ok
  · intro mem
    exact ⟨(_,v),mem,by simp⟩

theorem length_rows {V : Type} (p : Profile) (d : Field p) (s : Salt p) (log : List (List Bool × V)) :
    (rows p d s log).length ≤ log.length := List.length_filterMap_le .. 

end Frodo.Security.Figure5DecodeRow
