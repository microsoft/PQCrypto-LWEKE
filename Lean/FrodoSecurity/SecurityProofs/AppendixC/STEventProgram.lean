import SecurityProofs.AppendixC.STCoinReplace

/-! The stopped address-overlap experiment for the coin-derivation hash in Figure 7.
Honest challenge addresses contain a privately drawn message and salt. Every public
request, including a simulated plaintext check, uses the common untagged table. -/
namespace Frodo.Security.STEventIND
open Games OracleSpec OracleComp STChallenge STCoinReplace
open scoped Classical
noncomputable section
variable {M S R C PK SK α : Type}
abbrev Body (u : ℕ) (M S R C α : Type) :=
  OracleComp (PublicOracles (H M S R) ++ₒ OWSpec u (C × S)) α
abbrev Addr (M S : Type) := M × S

/-- Trace interpretation, parametrized by the implementation of public queries,
private challenge draws, and the encryption challenge service. -/
def monitor {J : Type} {E : OracleSpec J} [DecidableEq M] [DecidableEq S]
    (forward : QueryImpl (PublicOracles (H M S R)) (OracleComp E))
    (draw : Fin u → Fin cap → OracleComp E (M × S))
    (enc : Fin u → M → OracleComp E C)
    (A : Body u M S R C α) :
    Counter u cap → Finset (Addr M S) → Finset (Addr M S) → OracleComp E Bool :=
  A.construct' (fun _ _ _ _ => pure false) (fun i x _ next ctr pub hid =>
    match i,x,next with
    | .inl (.inl n),t,k => forward.impl (query (spec := PublicOracles (H M S R)) (Sum.inl n) t) >>= fun y => k y ctr pub hid
    | .inl (.inr ()),a,k => if a ∈ hid then pure true else do
        let y ← forward.impl (query (spec := PublicOracles (H M S R)) (Sum.inr ()) a)
        k y ctr (insert a pub) hid
    | .inr (),j,k =>
      if room : (ctr.entries j).length < cap then do
        let a ← draw j ⟨_,room⟩
        if a ∈ pub ∨ a ∈ hid then pure true else do
          let c ← enc j a.1
          k (c,a.2) (ctr.record j () room) pub (insert a hid)
      else pure false)
    (fun _ _ _ => pure false)

def pairDraw [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] : PublicComp (H M S R) (M × S) := do
  let m ← liftM (Games.uniform M)
  let s ← liftM (Games.uniform S)
  return (m,s)

variable [DecidableEq M] [DecidableEq S] [DecidableEq C] [Fintype M] [Nonempty M]
  [Fintype S] [Nonempty S] [SelectableType R]

def online (P : STU.Base PK SK C M R) (pub : Fin u → PK) (dummy : M) (b : Bool)
    (A : Body u M S R C α) (h : Counter u cap) (seen hidden : Finset (Addr M S)) : PublicComp (H M S R) Bool :=
  monitor idOracle (fun _ _ => pairDraw)
    (fun j m => (basePKE (S:=S) P).enc (pub j) (if b then m else dummy)) A h seen hidden

def branch (P : STU.Base PK SK C M R) (u cap : ℕ) (dummy : M) (b : Bool)
    (A : (Fin u → PK) → OracleComp (Full u M S C R) (Fin u × M)) : PublicComp (H M S R) Bool := do
  let ks ← drawKeys (basePKE (S:=S) P).keygen u
  let pk := fun j => (ks j).1
  online P pk dummy b (compile P pk (A pk)) (Hist.empty : Counter u cap) ∅ ∅

end
end Frodo.Security.STEventIND
