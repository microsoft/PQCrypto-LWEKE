import CRef_to_Lean.KEM
import Common.Primitives

namespace Frodo.KEM

/-- Concrete FIPS 197 / FIPS 202 primitives usable with every profile. -/
def fipsPrimitives : Primitives where
  aes128 := Frodo.Primitives.aes128
  shake
    | .shake128, input, n => Frodo.Primitives.shake128 input.toArray n
    | .shake256, input, n => Frodo.Primitives.shake256 input.toArray n

end Frodo.KEM
