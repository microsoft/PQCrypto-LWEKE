import Std

/-! Parameters of draft-longa-cfrg-frodokem-03: §9.1, Tables 1–3;
sampling thresholds and serialized sizes appear in Tables 5 and 6.
All lengths ending in `Bytes` count octets. -/

namespace Frodo.KEM

inductive Level where
  | l640 | l976 | l1344
  deriving Repr, DecidableEq

inductive Variant where
  | standard | ephemeral
  deriving Repr, DecidableEq

inductive Generator where
  | aes | shake
  deriving Repr, DecidableEq

inductive Xof where
  | shake128 | shake256
  deriving Repr, DecidableEq

structure Profile where
  level : Level
  variant : Variant
  generator : Generator
  deriving Repr, DecidableEq

namespace Profile

def n (p : Profile) : Nat :=
  match p.level with | .l640 => 640 | .l976 => 976 | .l1344 => 1344

/-- The draft's uppercase D: the coefficient width, with q = 2^D. -/
def d (p : Profile) : Nat :=
  match p.level with | .l640 => 15 | .l976 | .l1344 => 16

def b (p : Profile) : Nat :=
  match p.level with | .l640 => 2 | .l976 => 3 | .l1344 => 4

def xof (p : Profile) : Xof :=
  match p.level with | .l640 => .shake128 | .l976 | .l1344 => .shake256

/-- The common length (lensec / 8) of u, s, k, pkh and ss. -/
def secBytes (p : Profile) : Nat := 8 * p.b

def seedSEBytes (p : Profile) : Nat :=
  match p.variant with | .standard => 2 * p.secBytes | .ephemeral => p.secBytes

def saltBytes (p : Profile) : Nat :=
  match p.variant with | .standard => 2 * p.secBytes | .ephemeral => 0

/-- The thresholds tested by Sample (§6.5), from Table 5. The final entry
32767 is omitted: the loop stops before it. -/
def thresholds (p : Profile) : List Nat :=
  match p.level with
  | .l640 => [4643,13363,20579,25843,29227,31145,32103,32525,32689,32745,32762,32766]
  | .l976 => [5638,15915,23689,28571,31116,32217,32613,32731,32760,32766]
  | .l1344 => [9142,23462,30338,32361,32725,32765]

def packedBytes (p : Profile) (rows cols : Nat) : Nat := (rows * cols * p.d + 7) / 8

def pkBytes (p : Profile) : Nat := 16 + p.packedBytes p.n 8

def skBytes (p : Profile) : Nat := p.secBytes + p.pkBytes + 2 * (8 * p.n) + p.secBytes

def ctBytes (p : Profile) : Nat := p.packedBytes 8 p.n + p.packedBytes 8 8 + p.saltBytes

private def expectedSizes (p : Profile) : Nat × Nat × Nat :=
  match p.level, p.variant with
  | .l640, .standard => (9616, 19888, 9752)
  | .l640, .ephemeral => (9616, 19888, 9720)
  | .l976, .standard => (15632, 31296, 15792)
  | .l976, .ephemeral => (15632, 31296, 15744)
  | .l1344, .standard => (21520, 43088, 21696)
  | .l1344, .ephemeral => (21520, 43088, 21632)

/-- Byte layouts imply the draft's key and ciphertext lengths (Table 6) for all profiles. -/
theorem wire_sizes (p : Profile) : (p.pkBytes, p.skBytes, p.ctBytes) = expectedSizes p := by
  obtain ⟨l, v, g⟩ := p
  cases l <;> cases v <;> cases g <;> decide

end Profile
end Frodo.KEM
