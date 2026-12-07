import SecurityProofs.Figure5.DecapGuessCCA
import SecurityProofs.Figure5.Prefix

/-! Expand a one-user prechallenge decapsulation into its public table reads
at fixed key material. The source itself receives only the public key. -/
namespace Frodo.Security.Figure5Mask
open Games OracleComp OracleSpec Figure5Game Figure5DecapGuess Figure5DecapGuessROMGame
open Figure5DecapGuessCCA (Observer setup)
open USimulation
open scoped Classical ENNReal
noncomputable section
set_option maxHeartbeats 1400000
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K Z SS X Y : Type}
abbrev Oracles (D R K SS : Type) := hashSpec D R K SS
abbrev Q (D R K SS C S : Type) := PublicOracles (Oracles D R K SS) ++ₒ ((C×S) →ₒ Option SS)
abbrev Pre (PK D R K SS C S X : Type) := PK → OracleComp (Q D R K SS C S) X
abbrev Post (PK D R K SS C S X : Type) := X → Observer PK D R K SS C S

def send (a : OracleComp (Q D R K SS C S) X) : OracleComp (Full D R K SS C S) X :=
  simulateQ (⟨fun | query i x => match i,x with
                   | .inl i,x => OracleComp.lift (query (spec:=Full D R K SS C S) (.inl i) x)
                   | .inr (),ct => OracleComp.lift (query (spec:=Full D R K SS C S) (.inr (.inr ())) (0,ct))⟩ :
    QueryImpl (Q D R K SS C S) (OracleComp (Full D R K SS C S))) a

def participant (pre : Pre PK D R K SS C S X) (post : Post PK D R K SS C S X) :
    Attack 1 PK D R K SS C S := fun pub => do
  let x ← send (pre (pub 0))
  Figure5DecapOnly.first (post x) pub

variable [DecidableEq C]

def expandQuery (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK) (sk : SK) (fb : Z)
    : QueryImpl (Q D R K SS C S) (PublicComp (Oracles D R K SS)) where
  impl | query i x => match i,x with
                   | .inl i,x => OracleComp.lift (query (spec:=PublicOracles (Oracles D R K SS)) i x)
                   | .inr (),ct => do
                     let d ← hquery .G₁ (w.pk pk)
                     let z ← Figure5GameSelected.selectedDec P w (sk,pk,fb,d) ct
                     return some z

def expand (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK) (sk : SK) (fb : Z)
    (a : OracleComp (Q D R K SS C S) X) := simulateQ (expandQuery P w pk sk fb) a

def delayed (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK) (sk : SK) (fb : Z)
    (pre : Pre PK D R K SS C S X) (post : Post PK D R K SS C S X) : After D R K SS C S :=
  fun ct z => do
    let x ← Figure5Public.forward (ccaSpec 1 (C×S) SS) (expand P w pk sk fb (pre pk))
    post x pk ct z

def fPre : (ℕ ⊕ HashIndex) ⊕ Unit → ℕ | .inl (.inr .F) | .inr _ => 1 | _ => 0
def gPre : (ℕ ⊕ HashIndex) ⊕ Unit → ℕ | .inl (.inr .G₂) | .inr _ => 1 | _ => 0

private theorem forward_bind (p : PublicComp (Oracles D R K SS) X) (f : X → PublicComp (Oracles D R K SS) Y) :
    Figure5Public.forward (ccaSpec 1 (C×S) SS) (p >>= f) =
      (Figure5Public.forward (ccaSpec 1 (C×S) SS) p >>= fun x => Figure5Public.forward _ (f x)) := simulateQ_bind ..

theorem expanded_budget (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK) (sk : SK) (fb : Z)
    (A : OracleComp (Q D R K SS C S) X) (measure : Bool) (q : ℕ)
    (budget : Within (if measure then fPre else gPre) A q) :
    Within (if measure then fCost else gCost)
      (Figure5Public.forward (ccaSpec 1 (C×S) SS) (expand P w pk sk fb A)) q := by
  let cost := if measure then fCost else gCost
  let weight := if measure then fPre else gPre
  induction A using OracleComp.inductionOn generalizing q with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨head,tail⟩ := budget
    simp only [expand,simulateQ_query_bind,forward_bind]
    have left : Within cost (Figure5Public.forward (ccaSpec 1 (C×S) SS) ((expandQuery P w pk sk fb).impl (query i x))) (weight i) := by
      rcases i with i|⟨⟩
      · change Within cost (OracleComp.lift (query (spec:=Full D R K SS C S) (.inl i) x)) _
        have eq : cost (.inl i) = weight (.inl i) := by cases measure <;> rcases i with _|(_|_|_) <;> rfl
        rw [← eq]; exact Within.one _ _
      · obtain ⟨c,s⟩ := x
        change Within cost (Figure5Public.forward (ccaSpec 1 (C×S) SS) (do
          let d ← hquery .G₁ (w.pk pk)
          let z ← Figure5GameSelected.selectedDec P w (sk,pk,fb,d) (c,s)
          return some z)) _
        simp only [Figure5GameSelected.selectedDec,bind_assoc,pure_bind,forward_bind]
        cases measure <;> exact ⟨by simp [cost,weight,fPre,gPre,fCost,gCost],fun _ => ⟨by simp [cost,weight,fPre,gPre,fCost,gCost],fun _ => ⟨by simp [cost,weight,fPre,gPre,fCost,gCost],fun _ => trivial⟩⟩⟩
    have right := Within.bind left (fun y => ih y (q-weight i) (tail y))
    simpa only [show weight i + (q - weight i) = q from Nat.add_sub_of_le head] using! right

end
end Frodo.Security.Figure5Mask
