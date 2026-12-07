import SecurityProofs.Figure5.SimDecRun
import SecurityProofs.Figure5.SimReveal

/-! First-error monitors for the public decapsulation trace. The hidden
audit reads use the same G₂ oracle as the challenge and the public caller. -/
namespace Frodo.Security.Figure5SimDec
open Games OracleComp OracleSpec Figure5DecapGuess
open Figure5Public (addr)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K Z SS X : Type} [DecidableEq C] [DecidableEq S]
abbrev Open (D R K SS X : Type) := PublicComp (hashSpec D R K SS) X

def detect (test : Ghost C S R K → Open D R K SS Bool) (A : OracleComp (Audit D R K SS C S) X) :
    Open D R K SS Bool :=
  A.construct' (fun _ => pure false) (fun i x _ k => match i,x,k with
    | .inl i,x,k => OracleComp.lift (query i x) >>= k
    | .inr (),v,k => do let bad ← test v; if bad then return true else k ()) (pure false)

def listedTest (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK) (sk : SK) (d : D)
    (v : Ghost C S R K) : Open D R K SS Bool :=
  pure (decide (ListedWrong P w pk sk d v.2.1 v.2.2))

def unlistedTest (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK) (sk : SK) (d : D)
    (v : Ghost C S R K) : Open D R K SS Bool := do
  let m := P.decrypt sk v.2.1.1
  let a := addr w m v.2.1.2 d
  if a ∈ v.2.2.map Prod.fst then return false
  let (r,_) ← hquery .G₂ a
  return decide (v.2.1.1 = P.encrypt pk m r)

theorem fixed_unlisted (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pk : PK) (sk : SK) (d : D) (v : Ghost C S R K) (T : Tables D R K SS) :
    fixedTable T (unlistedTest P w pk sk d v) = pure (decide (Unlisted P w T pk sk d v.2.1 v.2.2)) := by
  unfold unlistedTest Unlisted
  dsimp only
  split <;> simp_all [fixed_bind,fixed_g2,fixed_pure]
  rw [fixed_g2, map_pure]

/-- Internal F reads and ghost notes never create a public G₂ guess. -/
theorem run_budget (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : List Bool → Option M)
    (pk : PK) (d : D) (fb : Z) (h : Hist 1 cap (C×S)) (A : OracleComp (Full D R K SS C S) X)
    (rows : Rows R K) (q : ℕ) (bd : USimulation.Within gCost A q) :
    USimulation.Within Figure5SimReveal.cost (run P w decode pk d fb h A rows) q := by
  induction A using OracleComp.inductionOn generalizing rows q with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨cost,rest⟩ := bd
    rcases i with (n|(⟨⟩|⟨⟩|⟨⟩)) | (⟨⟩|⟨⟩)
    · exact ⟨cost, fun v => ih v _ _ (rest v)⟩
    · exact ⟨cost, fun v => ih v _ _ (rest v)⟩
    · exact ⟨cost, fun v => ih v _ _ (rest v)⟩
    · exact ⟨cost, fun v => ih v _ _ (rest v)⟩
    · trivial
    · obtain ⟨j,ct⟩ := x
      change USimulation.Within _ (if ct ∈ h.entries j then _ else _) q
      by_cases banned : ct ∈ h.entries j
      · rw [if_pos banned]; exact ih none _ _ (rest _)
      · rw [if_neg banned]; exact ⟨Nat.zero_le _,fun v => ih (some v) _ _ (rest _)⟩

end
end Frodo.Security.Figure5SimDec
