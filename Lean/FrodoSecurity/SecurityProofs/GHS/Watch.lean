import SecurityProofs.GHS.PointCheck

/-! Record both kinds of visits to a G address. A plaintext check
visits its proposed message even if the check returns false. -/
namespace Frodo.Security.GHS.Theorem7
open Games OracleComp OracleSpec UChallenge STCoinReplace
open scoped Classical
noncomputable section

variable {PK SK M C S R : Type} {u cap : ℕ}
  [DecidableEq PK] [DecidableEq M] [DecidableEq S] [DecidableEq C]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]

def watchWith (finish : (Fin u × M) → Hist u cap M → Finset ((PK × M) × S) →
    Finset ((PK × M) × S) → Bool) (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK)
    (A : OracleComp (Source u PK M S C R) (Fin u × M)) :
    Hist u cap M → Finset ((PK × M) × S) → Finset ((PK × M) × S) →
      PublicComp (H (PK × M) S R) Bool :=
  A.construct' (fun v h seen hid => pure (finish v h seen hid))
    (fun i x _ next h seen hid => match i,x,next with
    | .inl (.inl n),a,k =>
        OracleComp.lift (query (spec:=PublicOracles (H (PK × M) S R)) (.inl n) a) >>=
          fun y => k y h seen hid
    | .inl (.inr ()),a,k => do
        let r ← read a
        k r h (insert a seen) hid
    | .inr (.inl ()),j,k => if room : (h.entries j).length < cap then do
        let m ← liftM (Games.uniform M)
        let s ← liftM (Games.uniform S)
        let a := (((ks j).1,m),s)
        let r ← read a
        k (P.enc (ks j).1 m r,s) (h.record j m room) seen (insert a hid)
      else failure
    | .inr (.inr ()),(j,m,c,s),k => do
        let a := (((ks j).1,m),s)
        let r ← read a
        k (decide (c = P.enc (ks j).1 m r) && decide (P.dec (ks j).2 c = some m))
          h (insert a seen) hid)
    (fun _ _ _ => failure)

def watch (P : STU.Base PK SK C M R) (ks : Fin u → PK × SK)
    (A : OracleComp (Source u PK M S C R) (Fin u × M)) (h : Hist u cap M)
    (seen hid : Finset ((PK × M) × S)) : PublicComp (H (PK × M) S R) Bool :=
  watchWith (fun _ _ vis hidden => decide (¬ Disjoint vis hidden)) P ks A h seen hid

end
end Frodo.Security.GHS.Theorem7
