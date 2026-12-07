import SecurityProofs.AppendixC.STCoinReplace
import SecurityProofs.AppendixC.AdaptivePCO

/-! The untagged ST experiment. A single global G answers queries, supplies
challenge coins, and supplies the candidate coins for the plaintext check. -/
namespace Frodo.Security.STSecret
open Games OracleComp OracleSpec UChallenge
noncomputable section
open scoped Classical
variable {PK SK C M S R : Type} [DecidableEq C] [DecidableEq M] [Fintype M] [Nonempty M]
variable [Fintype S] [Nonempty S]

def play (P : STU.Base PK SK C M R) (secret : Bool) (ks : Fin u → PK × SK)
    (A : OracleComp (STCoinReplace.Full u M S C R) (Fin u × M)) :
    Hist u cap M → PublicComp (STCoinReplace.H M S R) Bool :=
  A.construct' (fun (j,m) h => pure (decide (m ∈ h.entries j))) (fun i x _ next h => match i,x,next with
    | .inl i,a,k => OracleComp.lift (query (spec:=PublicOracles (STCoinReplace.H M S R)) i a) >>= fun y => k y h
    | .inr (.inl ()),j,k => if room : (h.entries j).length < cap then do
        let m ← liftM (Games.uniform M)
        let s ← liftM (Games.uniform S)
        let r ← read (m,s)
        k (P.enc (ks j).1 m r,s) (h.record j m room)
      else failure
    | .inr (.inr ()),(j,m,c,s),k => do
      let r ← read (m,s)
      k (decide (c = P.enc (ks j).1 m r) && (!secret || decide (P.dec (ks j).2 c = some m))) h)
    (fun _ => failure)

def game (P : STU.Base PK SK C M R) (secret : Bool) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (STCoinReplace.Full u M S C R) (Fin u × M)) :
    PublicComp (STCoinReplace.H M S R) Bool := do
  let ks ← drawKeys (liftM P.keygen) u
  play P secret ks (A fun j => (ks j).1) (Hist.empty : Hist u cap M)

end
end Frodo.Security.STSecret
