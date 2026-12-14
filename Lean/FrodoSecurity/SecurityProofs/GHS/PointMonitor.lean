import SecurityProofs.AppendixC.STEventProgram

/-! The address-overlap experiment for GHS Theorem 7. Each challenge uses
the chosen user's actual public key, its privately sampled message, and its salt. -/
namespace Frodo.Security.GHS.Theorem7
open Games OracleSpec OracleComp STChallenge STCoinReplace
open scoped Classical
noncomputable section

variable {PK SK M S R C α : Type}

/-- The underlying PKE uses private encryption coins. The accompanying public
oracle accepts all point addresses, including keys chosen by the adversary. -/
def basePKE [SelectableType R] (P : STU.Base PK SK C M R) :
    Games.PKE (H (PK × M) S R) PK SK C M where
  keygen := liftM P.keygen
  encrypt pk m := do return P.enc pk m (← liftM ($ᵗ R))
  decrypt sk c := pure (P.dec sk c)

variable [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]

/-- A call for user j samples one private plaintext and one public salt. -/
def drawAddress (pk : Fin u → PK) (j : Fin u) : PublicComp (H (PK × M) S R) ((PK × M) × S) := do
  let m ← liftM (Games.uniform M)
  let s ← liftM (Games.uniform S)
  return ((pk j,m),s)

variable [DecidableEq PK] [DecidableEq M] [DecidableEq S] [SelectableType R]

def online (P : STU.Base PK SK C M R) (pk : Fin u → PK) (dummy : M) (b : Bool)
    (A : STEventIND.Body u (PK × M) S R C α) (h : Counter u cap)
    (seen hidden : Finset ((PK × M) × S)) : PublicComp (H (PK × M) S R) Bool :=
  STEventIND.monitor idOracle (fun j _ => drawAddress pk j)
    (fun j a => (basePKE (S:=S) P).enc (pk j) (if b then a.2 else dummy)) A h seen hidden

def branch (P : STU.Base PK SK C M R) (u cap : ℕ) (dummy : M) (b : Bool)
    (A : (Fin u → PK) → STEventIND.Body u (PK × M) S R C (Fin u × M)) :
    PublicComp (H (PK × M) S R) Bool := do
  let keys ← drawKeys (basePKE (S:=S) P).keygen u
  let pk := fun j => (keys j).1
  online P pk dummy b (A pk) (Hist.empty : Counter u cap) ∅ ∅

end
end Frodo.Security.GHS.Theorem7
