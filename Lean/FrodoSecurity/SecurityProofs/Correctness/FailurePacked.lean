import SecurityProofs.Correctness.FailureCertificate
import SecurityProofs.Correctness.SamplerLaw

/-! Kernel-evaluated fixed-point integral convolutions for one Frodo noise entry.
The stored window contains exactly the integers in [-r,r), the no-wrap decoding
region. Every product discards both tails and rounds every surviving coefficient down. -/
namespace Frodo.Security.FailurePacked
open Spreadness

def precision : ℕ := 320
def scale : ℕ := 2^precision
def width : ℕ := 2*precision+1
def base : ℕ := 2^width

def mask (slots : ℕ) : ℕ := (((1 <<< (width*slots)) - 1) / (base-1)) * (2*scale-1)

def clippedProduct (radius maskValue a b : ℕ) : ℕ :=
  ((a*b) >>> (width*radius + precision)) &&& maskValue

def bit (j : ℕ) (c : ℕ) : ℕ := c <<< (width*j)

abbrev Index (l : Level) := Fin (weights l).length

def shifted (r : ℕ) (z : ℤ) := ((r:ℤ)+z).toNat

def entry (l : Level) (i : Index l) : ℕ := (weights l).get i

def seedValue (l : Level) (r : ℕ) : ℕ :=
  ∑ i : Index l, bit (shifted r (SamplerLaw.signed l i)) (entry l i * (scale/65536))

def productValue (l : Level) (r : ℕ) : ℕ :=
  ∑ i : Index l, ∑ j : Index l,
    bit (shifted r (SamplerLaw.signed l i * SamplerLaw.signed l j)) (entry l i * entry l j * (scale/65536^2))

def seeds (l : Level) (r : ℕ) : ℕ × ℕ := (seedValue l r, productValue l r)

/-- Binary exponentiation for the 2n product coefficients, starting with E″. -/
def power (mul : ℕ → ℕ → ℕ) : ℕ → ℕ → ℕ → ℕ → ℕ
  | 0, _, accum, _ => accum
  | fuel+1, e, accum, g =>
    if e = 0 then accum else
    power mul fuel (e/2) (if e%2=1 then mul accum g else accum) (mul g g)

def goodNumerator (l : Level) (r n : ℕ) : ℕ :=
  let g := seeds l r
  let e := 2*n
  power (clippedProduct r (mask (2*r))) 12 e g.1 g.2 % (base-1)

def passes (l : Level) (radius n tenths : ℕ) : Bool :=
  let k := goodNumerator l radius n
  decide (k ≤ scale ∧ (64*(scale-k))^10 <<< tenths < scale^10)

set_option maxRecDepth 100000
set_option maxHeartbeats 10000000

theorem computed640 : passes .l640 4096 640 1387 = true := by decide +kernel
theorem computed976 : passes .l976 4096 976 1996 = true := by decide +kernel
theorem computed1344 : passes .l1344 2048 1344 2525 = true := by decide +kernel

end Frodo.Security.FailurePacked
