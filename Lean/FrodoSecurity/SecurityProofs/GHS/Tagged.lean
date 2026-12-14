import SecurityProofs.AppendixC.STU

/-! An internal representation of the public-key inputs in GHS Figures 6–7.
A row contains independent coins for all keys at a fixed message and salt.
The extra ciphertext coordinate routes the final hash to the right key.
The external games expose a single coin and the untagged ciphertext. -/

namespace Frodo.Security.GHS

def tagged (P : STU.Base PK SK C M R) : STU.Base PK SK (PK × C) M (PK → R) where
  keygen := P.keygen
  encrypt pk m row := (pk, P.enc pk m (row pk))
  decrypt sk ct := P.dec sk ct.2

/-- Rearrange a point-addressed random function into a table of rows.
There is one row coordinate per public key, including keys outside the user list. -/
def rows (PK M S R : Type) : (((PK × M) × S) → R) ≃ ((M × S) → PK → R) where
  toFun g ms pk := g ((pk, ms.1), ms.2)
  invFun g x := g (x.1.2, x.2) x.1.1
  left_inv _ := rfl
  right_inv _ := rfl

end Frodo.Security.GHS
