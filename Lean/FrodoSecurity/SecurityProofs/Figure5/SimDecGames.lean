import SecurityProofs.Figure5.SimDecAudit
import SecurityProofs.Figure5.SimRevealIND

/-! The single-challenge simulator and its two observable error games. -/
namespace Frodo.Security.Figure5SimDec
open Games OracleComp OracleSpec Figure5DecapGuess Figure5DecapGuessCCA
open Figure5Public (addr)
open Figure5DecapGuessROMGame (logged)
open scoped Classical
noncomputable section
variable {PK SK C M S D R K Z SS : Type} [DecidableEq C] [DecidableEq S]

def observer (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : List Bool → Option M)
    (A : Observer PK D R K SS C S) : Figure5SimReveal.After PK C S Z D R K SS :=
  fun pk fb d ct z => run P w decode pk d fb (logged ct) (A pk ct z) []

abbrev Test (PK SK C S D R K SS : Type) := PK → SK → D → Ghost C S R K → Open D R K SS Bool

variable [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype Z] [Nonempty Z]
  [Fintype SS] [Nonempty SS]

def auditRound (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : List Bool → Option M)
    (A : Observer PK D R K SS C S) (test : Test PK SK C S D R K SS) (pk : PK) (sk : SK) (fb : Z) (m : M) (s : S) :
    Open D R K SS Bool := do
  let d ← hquery .G₁ (w.pk pk)
  let v ← hquery .G₂ (addr w m s d)
  let ct := (P.encrypt pk m v.1,s)
  let z ← liftM (Games.uniform SS)
  detect (test pk sk d) (compile P w decode pk d fb (logged ct) (A pk ct z) [])

variable [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

def auditGame (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : List Bool → Option M)
    (A : Observer PK D R K SS C S) (test : Test PK SK C S D R K SS) : ProbComp Bool := do
  let (keys,fb,m,s) ← setup P S Z
  runROM (auditRound P w decode A test keys.1 keys.2 fb m s)

end
end Frodo.Security.Figure5SimDec
