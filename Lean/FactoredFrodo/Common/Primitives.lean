import Std

/-! Executable byte-oriented definitions of SHAKE128/256 (FIPS 202) and
AES-128 single-block encryption (FIPS 197). These definitions specify the
primitives used by the KEM. Known-answer tests are separate from the
functional-refinement obligations for the reference C primitives. -/

namespace Frodo.Primitives

def rot64 (v : UInt64) (r : Nat) : UInt64 :=
  (v <<< r.toUInt64) ||| (v >>> ((64 - r) % 64).toUInt64)

/-- In lane order `x + 5*y`. -/
def rho : Array Nat := #[0,1,62,28,27, 36,44,6,55,20, 3,10,43,25,39,
  41,45,15,21,8, 18,2,61,56,14]

def iota : Array UInt64 := #[
  0x0000000000000001,0x0000000000008082,0x800000000000808A,0x8000000080008000,
  0x000000000000808B,0x0000000080000001,0x8000000080008081,0x8000000000008009,
  0x000000000000008A,0x0000000000000088,0x0000000080008009,0x000000008000000A,
  0x000000008000808B,0x800000000000008B,0x8000000000008089,0x8000000000008003,
  0x8000000000008002,0x8000000000000080,0x000000000000800A,0x800000008000000A,
  0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008]

def keccakRound (a : Array UInt64) (rc : UInt64) : Array UInt64 := Id.run do
  let c := (Array.range 5).map fun x => a[x]! ^^^ a[x+5]! ^^^ a[x+10]! ^^^ a[x+15]! ^^^ a[x+20]!
  let d := (Array.range 5).map fun x => c[(x+4)%5]! ^^^ rot64 c[(x+1)%5]! 1
  let mut b := Array.replicate 25 (0 : UInt64)
  for y in [:5] do
    for x in [:5] do
      let lane := x + 5*y
      b := b.set! (y + 5*((2*x+3*y)%5)) (rot64 (a[lane]! ^^^ d[x]!) rho[lane]!)
  let b' := (Array.range 25).map fun lane =>
    let x := lane % 5
    let row := (lane / 5) * 5
    b[lane]! ^^^ ((~~~ b[row+(x+1)%5]!) &&& b[row+(x+2)%5]!)
  return b'.set! 0 (b'[0]! ^^^ rc)

def keccakF (a : Array UInt64) : Array UInt64 := iota.foldl keccakRound a

/-- FIPS 202 `SHAKE`, for byte-aligned inputs and outputs. `rate` is the
sponge rate in bytes (168 for SHAKE128, 136 for SHAKE256). The delimited
suffix is `1F`; when one byte remains, both padding edits affect that byte. -/
def shake (rate : Nat) (input : Array UInt8) (outLen : Nat) : Vector UInt8 outLen := Id.run do
  let padding := rate - input.size % rate
  let bytes := input ++ Array.replicate padding 0
  let bytes := bytes.set! input.size 0x1f
  let bytes := bytes.set! (bytes.size - 1) (bytes[bytes.size - 1]! ||| 0x80)
  let mut a := Array.replicate 25 (0 : UInt64)
  for block in [:bytes.size / rate] do
    for i in [:rate] do
      let byte := bytes[block*rate+i]!.toUInt64
      a := a.set! (i/8) (a[i/8]! ^^^ (byte <<< (8*(i%8)).toUInt64))
    a := keccakF a
  -- Keep each squeezed state once. The dependent output length follows by construction.
  let mut states := #[a]
  for _ in [1:(outLen+rate-1)/rate] do
    a := keccakF a
    states := states.push a
  return Vector.ofFn fun i =>
    let j := i.val % rate
    (states[i.val/rate]![j/8]! >>> (8*(j%8)).toUInt64).toUInt8

def shake128 (input : Array UInt8) (outLen : Nat) : Vector UInt8 outLen := shake 168 input outLen

def shake256 (input : Array UInt8) (outLen : Nat) : Vector UInt8 outLen := shake 136 input outLen

/-- Multiplication by x modulo x^8 + x^4 + x^3 + x + 1. -/
private def xtime (x : UInt8) : UInt8 :=
  (x <<< 1) ^^^ (if x &&& 0x80 == 0 then 0 else 0x1b)

private def gfMul (a b : UInt8) : UInt8 := Id.run do
  let mut x := a
  let mut y := b
  let mut acc : UInt8 := 0
  for _ in [:8] do
    if y &&& 1 != 0 then acc := acc ^^^ x
    x := xtime x
    y := y >>> 1
  return acc

private def rot8 (v r : UInt8) : UInt8 := (v <<< r) ||| (v >>> (8-r))

/-- FIPS 197 §5.1.1. Raising to 254 computes the multiplicative inverse
of each nonzero field element and sends zero to zero. -/
private def sbox : Array UInt8 := (Array.range 256).map fun n => Id.run do
  let mut x := n.toUInt8
  let mut inv : UInt8 := 1
  for i in [:8] do
    if i != 0 then inv := gfMul inv x
    x := gfMul x x
  return inv ^^^ rot8 inv 1 ^^^ rot8 inv 2 ^^^ rot8 inv 3 ^^^ rot8 inv 4 ^^^ 0x63

private def nextAESKey (prev : Array UInt8) (rcon : UInt8) : Array UInt8 := Id.run do
  let mut k := prev
  for i in [:4] do
    k := k.set! i (prev[i]! ^^^ sbox[prev[12 + (i+1)%4]!.toNat]! ^^^ (if i == 0 then rcon else 0))
  for i in [4:16] do k := k.set! i (prev[i]! ^^^ k[i-4]!)
  return k

private def subShift (state : Array UInt8) : Array UInt8 :=
  (Array.range 16).map fun i =>
    let row := i % 4
    let col := i / 4
    sbox[state[4*((col+row)%4) + row]!.toNat]!

private def mixColumns (state : Array UInt8) : Array UInt8 :=
  (Array.range 16).map fun i =>
    let base := 4*(i/4)
    let parity := state[base]! ^^^ state[base+1]! ^^^ state[base+2]! ^^^ state[base+3]!
    state[i]! ^^^ parity ^^^ xtime (state[i]! ^^^ state[base+(i+1)%4]!)

private def addAESKey (state key : Array UInt8) : Array UInt8 :=
  (Array.range 16).map fun i => state[i]! ^^^ key[i]!

/-- AES-128 on one 16-byte block. The key and block lengths are enforced in the type. -/
def aes128 (key block : Vector UInt8 16) : Vector UInt8 16 := Id.run do
  let mut k := key.toArray
  let mut state := addAESKey block.toArray k
  let mut rcon : UInt8 := 1
  for round in [1:11] do
    k := nextAESKey k rcon
    rcon := xtime rcon
    state := subShift state
    if round != 10 then state := mixColumns state
    state := addAESKey state k
  return Vector.ofFn fun i => state[i.val]!

end Frodo.Primitives
