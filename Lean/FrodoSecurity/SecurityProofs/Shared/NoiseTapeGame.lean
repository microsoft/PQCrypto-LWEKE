import SecurityProofs.Shared.AdaptiveNoise
import SecurityProofs.AppendixC.STSecretSemantics
import SecurityProofs.AppendixC.STEventTrace

/-! Figure 6 with shared, domain-separated expansion buffers. The adversary,
all generated users, challenges and plaintext checks can read the same seed.
The public salt-dependent hash G remains fixed throughout one run. -/
namespace Frodo.Security.NoiseTape
open Games OracleSpec OracleComp AdaptiveNoise
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
variable {p : Profile} {Z PK SK C M S α : Type}
abbrev Seed (p : Profile) := Frodo.Ietf.Bytes p.seedSEBytes
abbrev Expand (p : Profile) := Expansion (profileSeed p) (slots p.n) ℤ
abbrev Tables (p : Profile) := (d : Domain) → Seed p → slots p.n d → ℤ
abbrev Calls (p : Profile) (u : ℕ) (M S C : Type) :=
  STCoinReplace.Full u M S C (Seed p) ++ₒ Expand p

structure Model (p : Profile) (Z PK SK C M : Type) where
  keyCoins : ProbComp (Z × Seed p)
  key : Z → (SampleBudget.KeySlot p.n → ℤ) → PK × SK
  enc : PK → M → (SampleBudget.EncSlot p.n → ℤ) → C
  dec : SK → C → Option M

def base (P : Model p Z PK SK C M) (T : Tables p) : STU.Base PK SK C M (Seed p) where
  keygen := do let (z,s) ← P.keyCoins; return P.key z (T .key s)
  encrypt pk m s := P.enc pk m (T .enc s)
  decrypt := P.dec

def draw (q : ProbComp α) : OracleComp (profileOracle p) α :=
  simulateQ ⟨fun | query n x => OracleComp.lift (query (spec:=profileOracle p) (.inr n) x)⟩ q

def sample (d : Domain) (s : Seed p) : OracleComp (profileOracle p) (slots p.n d → ℤ) :=
  OracleComp.lift (query (spec:=profileOracle p) (.inl d) s)

def keygen (P : Model p Z PK SK C M) : OracleComp (profileOracle p) (PK × SK) := do
  let (z,s) ← draw P.keyCoins
  return P.key z (← sample .key s)

def encrypt (P : Model p Z PK SK C M) (pk : PK) (m : M) (s : Seed p) :
    OracleComp (profileOracle p) C := do
  return P.enc pk m (← sample .enc s)

def keys (P : Model p Z PK SK C M) : (u : ℕ) → OracleComp (profileOracle p) (Fin u → PK × SK)
  | 0 => pure Fin.elim0
  | u+1 => do let k ← keygen P; let ks ← keys P u; return Fin.cases k ks

variable [DecidableEq C] [DecidableEq M] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]

def play (P : Model p Z PK SK C M) (G : M × S → Seed p) (ks : Fin u → PK × SK)
    (A : OracleComp (Calls p u M S C) (Fin u × M)) :
    Hist u cap M → OracleComp (profileOracle p) Bool :=
  A.construct' (fun (i,m) h => pure (decide (m ∈ h.entries i))) (fun t a _ next h => match t,a,next with
    | .inl (.inl (.inl n)),x,k => OracleComp.lift (query (spec:=profileOracle p) (.inr n) x) >>= fun y => k y h
    | .inl (.inl (.inr ())),x,k => k (G x) h
    | .inl (.inr (.inl ())),i,k => if room : (h.entries i).length < cap then do
        let m ← draw (Games.uniform M)
        let s ← draw (Games.uniform S)
        let c ← encrypt P (ks i).1 m (G (m,s))
        k (c,s) (h.record i m room)
      else failure
    | .inl (.inr (.inr ())), (i,m,c,s),k => do
        let candidate ← encrypt P (ks i).1 m (G (m,s))
        k (decide (c=candidate) && decide (P.dec (ks i).2 c = some m)) h
    | .inr d,seed,k => sample d seed >>= fun y => k y h)
    (fun _ => failure)

def experiment (P : Model p Z PK SK C M) (G : M × S → Seed p) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Calls p u M S C) (Fin u × M)) :
    OracleComp (profileOracle p) Bool := do
  let ks ← keys P u
  play P G ks (A fun i => (ks i).1) (Hist.empty : Hist u cap M)

end
end Frodo.Security.NoiseTape
