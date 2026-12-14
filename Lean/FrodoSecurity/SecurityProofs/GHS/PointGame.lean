import SecurityProofs.GHS.Tagged
import SecurityProofs.AppendixC.STSecretSemantics
import SecurityProofs.AppendixC.STEventBudget

/-! Public-key-addressed salted encryption and the adaptive OW-PCA game.
The participant can choose an arbitrary public key for each public oracle
query. A check always uses the public key of the requested user. -/

namespace Frodo.Security.GHS
open OracleComp

/-- GHS Definitions 6 and 7 measure absolute bias. The Frodo game
library uses twice the absolute bias for IND games. -/
noncomputable def advantage (game : ProbComp Bool) (_legal : probFailure game = 0) : ℝ :=
  |(probOutput game true).toReal - 1 / 2|

theorem twice_advantage (game : ProbComp Bool) (legal : probFailure game = 0) :
    2 * advantage game legal = Games.indAdvantage game legal :=
  (Games.indAdvantage_eq game legal).symm

namespace Theorem7
open Games OracleComp OracleSpec STCoinReplace USimulation
noncomputable section

variable {PK SK M S C R α : Type} {u : ℕ}

/-- Right side of the published Theorem 7 in its own normalization. -/
def paperBound (q t cap messages : ℕ) (δ ε : ℝ) : ℝ :=
  q * δ + cap / (messages : ℝ) + 2 * (t : ℝ) * q / messages + 4 * ε

abbrev Source (u : ℕ) (PK M S C R : Type) :=
  PublicOracles (H (PK × M) S R) ++ₒ pcaSpec u M (C × S)

abbrev Attack (u : ℕ) (PK M S C R : Type) :=
  (Fin u → PK) → OracleComp (Source u PK M S C R) (Fin u × M)

/-- GHS Figure 6. The salt is chosen exactly once, by the encryption
algorithm. The same function G is used for encryption and re-encryption. -/
def st [Fintype S] [Nonempty S] [DecidableEq C] (P : STU.Base PK SK C M R) :
    PKE (H (PK × M) S R) PK (SK × PK) (C × S) M where
  keygen := do
    let (pk, sk) ← liftM P.keygen
    return (pk, sk, pk)
  encrypt pk m := do
    let salt ← liftM (Games.uniform S)
    let r ← UChallenge.read ((pk,m),salt)
    return (P.enc pk m r, salt)
  decrypt key ct := do
    match P.dec key.1 ct.1 with
    | none => return none
    | some m =>
      let r ← UChallenge.read ((key.2,m),ct.2)
      return if ct.1 = P.enc key.2 m r then some m else none

/-- An address ((pk,m),salt) selects a single component of the stored row.
The internal ciphertext tag is inserted by the checker and stripped before
a challenge is returned to the participant. -/
def encodeAt (pub : Fin u → PK) (a : OracleComp (Source u PK M S C R) α) :
    OracleComp (Full u M S (PK × C) (PK → R)) α :=
  let O := Full u M S (PK × C) (PK → R)
  a.construct' pure (fun i x _ next => match i,x,next with
    | .inl (.inl n),t,k =>
      OracleComp.lift (query (spec:=O) (.inl (.inl n)) t) >>= k
    | .inl (.inr ()),((pk,m),s),k => do
      let row ← OracleComp.lift (query (spec:=O) (.inl (.inr ())) (m,s))
      k (row pk)
    | .inr (.inl ()),j,k => do
      let ct ← OracleComp.lift (query (spec:=O) (.inr (.inl ())) j)
      k (ct.1.2,ct.2)
    | .inr (.inr ()),(j,m,c,s),k =>
      OracleComp.lift (query (spec:=O) (.inr (.inr ())) (j,m,(pub j,c),s)) >>= k) failure

def encode (A : Attack u PK M S C R) (pub : Fin u → PK) :=
  encodeAt pub (A pub)

/-- In particular this preserves separate bounds for public G queries
and plaintext checks, even on branches that abort or exceed a cap. -/
theorem encode_budget (pub : Fin u → PK) (a : OracleComp (Source u PK M S C R) α)
    (cost : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) → ℕ) (n : ℕ) (h : Within cost a n) :
    Within cost (encodeAt pub a) n := by
  induction a using OracleComp.inductionOn generalizing n with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨hq,hk⟩ := h
    rcases i with (n|⟨⟩) | (⟨⟩|⟨⟩)
    · exact ⟨hq, fun y => ih y _ (hk y)⟩
    · rcases x with ⟨⟨pk,m⟩,s⟩
      exact ⟨hq, fun row => ih (row pk) _ (hk _)⟩
    · exact ⟨hq, fun ct => ih (ct.1.2,ct.2) _ (hk _)⟩
    · rcases x with ⟨j,m,c,s⟩
      exact ⟨hq, fun y => ih y _ (hk y)⟩

end
end Theorem7
end Frodo.Security.GHS
