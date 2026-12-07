import SecurityProofs.AppendixC.UJointGame
import SecurityProofs.AppendixC.UAfterChallengeProgram

/-! The one-user, challenge-first restriction of the literal Figure 4 game.
After the challenge, an observer can interleave private randomness, G and F
queries, and decapsulations. Blacklisted ciphertexts return the outer none. -/
namespace Frodo.Security.UCCAFirst
open OracleComp OracleSpec Games UChallengeGame
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK M S C R K α : Type}

abbrev Post := UAfterChallenge.Post
abbrev PostG (M S C R K : Type) := PublicOracles (STU.Oracles M S C R K) ++ₒ ((C × S) →ₒ Option K)
abbrev Attack (PK M S C R K : Type) :=
  PK → (C × S) → K → OracleComp (PostG M S C R K) Bool

def postImpl : QueryImpl (PostG M S C R K) (OracleComp (Source 1 M S C R K)) where
  impl | query j a => match j,a with
    | .inl i,x => OracleComp.lift (query (spec:=Source 1 M S C R K) (Sum.inl i) x)
    | .inr (),ct => OracleComp.lift (query (spec:=Source 1 M S C R K) (Sum.inr (Sum.inr ())) ((0 : Fin 1),ct))

/-- A complete Figure 4 participant with a single initial challenge. -/
def attacker (A : Attack PK M S C R K) (pub : Fin 1 → PK) :
    OracleComp (Source 1 M S C R K) Bool := do
  let (ct,k) ← OracleComp.lift (query (spec:=Source 1 M S C R K) (Sum.inr (Sum.inl ())) (0 : Fin 1))
  simulateQ postImpl (A (pub 0) ct k)

def plugG (g : M × S → R) : QueryImpl (PostG M S C R K) (OracleComp (Post M (C × S) K)) where
  impl | query j a => match j,a with
    | .inl (.inl n),t => OracleComp.lift (query (spec:=Post M (C × S) K) (Sum.inl n) t)
    | .inl (.inr (.inl ())),a => pure (g a)
    | .inl (.inr (.inr ())),a => OracleComp.lift (query (spec:=Post M (C × S) K) (Sum.inr (.inl ())) a)
    | .inr (),ct => OracleComp.lift (query (spec:=Post M (C × S) K) (Sum.inr (.inr ())) ct)

end
end Frodo.Security.UCCAFirst
