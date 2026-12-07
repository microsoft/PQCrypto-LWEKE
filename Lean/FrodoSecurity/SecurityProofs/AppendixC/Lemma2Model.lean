import SecurityProofs.AppendixC.STU

/-! Finite countermodel for the printed plaintext-checking query budget in
Appendix C, Lemma 2. Keys are trivial, base encryption returns its uniform coin,
and base decryption returns the ciphertext bit. -/
namespace Frodo.Security.Lemma2Model
open Games OracleComp OracleSpec
noncomputable section

def base : STU.Base Unit Unit Bool Bool Bool where
  keygen := pure ((),())
  encrypt _ _ r := r
  decrypt _ c := some c

abbrev Oracles (Salt : Type) := STU.Oracles Bool Salt Bool Bool Bool

def search (Salt : Type) (_ : Fin 1 → Unit) : OracleComp
    (PublicOracles (Oracles Salt) ++ₒ pcaSpec 1 Bool (Bool × Salt)) (Fin 1 × Bool) := do
  let ct ← liftM (query (spec:=PublicOracles (Oracles Salt) ++ₒ pcaSpec 1 Bool (Bool × Salt)) (Sum.inr (Sum.inl ())) (0 : Fin 1))
  let yes : Bool ← liftM (query (spec:=PublicOracles (Oracles Salt) ++ₒ pcaSpec 1 Bool (Bool × Salt)) (Sum.inr (Sum.inr ())) ((0 : Fin 1),ct.1,ct))
  return (0,if yes then ct.1 else !ct.1)

/-- Boolean score after fixing the two G entries at the sampled salt. -/
def wins (row : Bool → Bool) (m : Bool) : Bool :=
  let c := row m
  (if row c == c then c else !c) == m

theorem checked_score (g : Bool → Salt → Bool) (s : Salt) (m : Bool) :
    let c := base.enc () m (g m s)
    ((if STU.checked base g () () (c,s) = some c then c else !c) == m) =
      wins (fun b => g b s) m := by
  intro c
  simp only [STU.checked,base,STU.Base.enc,STU.Base.dec,Option.bind_some,wins]
  dsimp [c]
  by_cases h0 : g false s = true <;> by_cases h1 : g true s = true <;> cases m <;> simp [base, h0, h1]

end
end Frodo.Security.Lemma2Model
