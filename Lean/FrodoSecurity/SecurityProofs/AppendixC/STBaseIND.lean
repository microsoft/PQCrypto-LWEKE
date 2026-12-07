import SecurityProofs.AppendixC.STCoinReplace

/-! The ordinary base IND-CPA scheme. Its algorithms need only private coins. -/
namespace Frodo.Security.STBaseIND
open Games OracleComp OracleSpec
noncomputable section
variable {PK SK C M R : Type}

abbrev Trivial := Unit →ₒ Unit

/-- Base IND-CPA with only private encryption coins. Its public oracle has
a single possible input and answer. -/
def plain [SelectableType R] (P : STU.Base PK SK C M R) : PKE Trivial PK SK C M where
  keygen := liftM P.keygen
  encrypt pk m := do return P.enc pk m (← liftM ($ᵗ R))
  decrypt sk c := pure (P.dec sk c)

end
end Frodo.Security.STBaseIND
