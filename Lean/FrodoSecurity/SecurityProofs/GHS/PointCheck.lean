import SecurityProofs.GHS.PointGame

/-! At the requested public key, a plaintext check uses the same oracle
point for the candidate as its encryption would. Secret checks additionally
verify that the base decoder recovers that candidate. -/
namespace Frodo.Security.GHS.Theorem7
open Games OracleComp OracleSpec UChallenge STCoinReplace
noncomputable section
open scoped Classical

variable {PK SK M S C R : Type} {u cap : ℕ}
  [DecidableEq C] [DecidableEq M] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]

/-- The real game reads G for challenges and checks decryption. The
simulation uses fresh coins for challenges and public equality for checks. -/
def play [SelectableType R] (P : STU.Base PK SK C M R) (secret : Bool) (ks : Fin u → PK × SK)
    (A : OracleComp (Source u PK M S C R) (Fin u × M)) :
    Hist u cap M → PublicComp (H (PK × M) S R) Bool :=
  A.construct' (fun (j,m) h => pure (decide (m ∈ h.entries j))) (fun i x _ next h => match i,x,next with
    | .inl i,a,k => OracleComp.lift (query (spec:=PublicOracles (H (PK × M) S R)) i a) >>= fun y => k y h
    | .inr (.inl ()),j,k => if room : (h.entries j).length < cap then do
        let m ← liftM (Games.uniform M)
        let s ← liftM (Games.uniform S)
        let r ← if secret then read (((ks j).1,m),s) else liftM ($ᵗ R)
        k (P.enc (ks j).1 m r,s) (h.record j m room)
      else failure
    | .inr (.inr ()),(j,m,c,s),k => do
      let r ← read (((ks j).1,m),s)
      let matchesCiphertext := decide (c = P.enc (ks j).1 m r)
      k (if secret then matchesCiphertext && decide (P.dec (ks j).2 c = some m)
        else matchesCiphertext) h)
    (fun _ => failure)

end
end Frodo.Security.GHS.Theorem7
