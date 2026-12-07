import SecurityProofs.Quantum.Figure5.MeasuredCompileStable

/-! A branching monitor for the measured public simulator. Private extraction
outcomes and public responses are distinct, so only the latter select the
adversary's continuation. -/
namespace Frodo.Security.Figure5MeasuredCompiler
open Frodo Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA QuantumDecapInstrument
open QuantumPuncture QuantumChallengeCell Sequence QuantumAdaptiveLoose
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 250000
set_option maxRecDepth 7500
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option synthInstance.maxSize 3000
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]
local instance (priority := 2100) eqOrd (p : Profile) [o : LinearOrder (Derive p)] : DecidableEq (Derive p) := o.toDecidableEq
open private Sequence.atTable from SecurityProofs.Quantum.DecapCircuit
open private Figure5MeasuredCCA.bareAux from SecurityProofs.Quantum.Figure5.MeasuredPost

abbrev workMove (U : Unitary Z) := workMoveGen (X:=Derive p) (Y:=Pair p) U
abbrev readMove (P : Port (Derive p) (Pair p) Z) := readMoveGen P
abbrev observeInstr (l : Z→Z) := observeInstrGen (X:=Derive p) (Y:=Pair p) l
abbrev decapInstr (pr : Ietf.Primitives) (u : Setup p) (ct : Cipher p) :=
  decapInstrGen (Z:=Z) pr (request u ct)
def treeAux (pr : Ietf.Primitives) (u : Setup p) (ch : Cipher p) :
    {i : Bool} → (P : Program p Z i) → i=false → Tree p (Basis p Z)
  | _,.done E,_ => .done (E ×ˢ Finset.univ)
  | _,.gate U t,h => .gate (workMove (p:=p) U) (treeAux pr u ch t h)
  | _,.g1 P t,h => .gate (workMove (p:=p) (fixedQuery P u.g)) (treeAux pr u ch t h)
  | _,.finalHash P t,h => .ask (fun j => .inr (.inr (P.address j.1))) (workMove (p:=p) (fixedQuery P u.f)) (treeAux pr u ch t h)
  | _,.g2 P t,h => .ask (fun j => .inr (.inl (P.address j.1))) (readMove P) (treeAux pr u ch t h)
  | _,.observe l t,h => .split (observeInstr (p:=p) l) (fun o => treeAux pr u ch (t o) h)
  | _,.decap ct t,h =>
    if some ch=some ct then treeAux pr u ch (t none) h else
      .split (decapInstr (Z:=Z) pr u ct) (fun o => treeAux pr u ch (t (some o.2)) h)
  | _,.challenge _,h => False.elim (by contradiction)

def tree (pr : Ietf.Primitives) (u : Setup p) (ch : Cipher p) (P : Program p Z false) := treeAux pr u ch P rfl

private theorem treeFitsAux (pr : Ietf.Primitives) (u : Setup p) (ch : Cipher p) {i : Bool} (P : Program p Z i)
    (h : i=false) (g f d q : ℕ) (fits : Figure5MeasuredCCA.fits P g f d) (cap : g+f≤q) :
    QuantumAdaptiveLoose.fits (treeAux pr u ch P h) q := by
  induction P generalizing g f d q with
  | done => trivial
  | gate _ _ ih => exact ih h g f d q fits cap
  | g1 _ _ ih => exact ih h (g-1) f d q fits.2 (by omega)
  | g2 _ _ ih => exact ⟨by have := fits.1; omega, ih h (g-1) f d (q-1) fits.2 (by have := fits.1; omega)⟩
  | finalHash _ _ ih => exact ⟨by have := fits.1; omega, ih h g (f-1) d (q-1) fits.2 (by have := fits.1; omega)⟩
  | observe _ _ ih => exact fun o => ih o h g f d q (fits o) cap
  | decap ct t ih =>
    simp only [treeAux]
    split
    · exact ih none h g f (d-1) q (fits.2 none) cap
    · exact fun o => ih (some o.2) h g f (d-1) q (fits.2 (some o.2)) cap
  | challenge => contradiction

theorem treeFits (pr : Ietf.Primitives) (u : Setup p) (ch : Cipher p) (P : Program p Z false)
    (g f d q : ℕ) (fits : Figure5MeasuredCCA.fits P g f d) (cap : g+f≤q) :
    QuantumAdaptiveLoose.fits (tree pr u ch P) q := treeFitsAux pr u ch P rfl g f d q fits cap

def shifted (pr : Ietf.Primitives) (u : Setup p) (ch : Cipher p) {i : Bool} (P : Program p Z i) (h : i=false)
    (a : Derive p) (y : Pair p) (v : EuclideanSpace ℂ (Basis p Z)) : ℝ :=
  Measured.run .sim pr (Figure5MeasuredCCA.bareAux u ch P h) (changeDB (X:=Derive p) (Y:=Pair p) (Z:=Z) (frame (Z:=Z) a y v))

theorem shifted_stable (pr : Ietf.Primitives) (u : Setup p) (ch : Cipher p) {i : Bool} (P : Program p Z i)
    (h : i=false) (a : Derive p) (y : Pair p) :
    Stable (I:=Basis p Z) (fun v => shifted pr u ch P h a y (show EuclideanSpace ℂ (Basis p Z) from v)) := by
  intro v w
  dsimp only [State,Ket,CState] at v w
  exact shiftedStableGen pr (Figure5MeasuredCCA.bareAux u ch P h) a y v w

private theorem keep_vac (S : Finset (Basis p Z)) (a : Derive p) (v : EuclideanSpace ℂ (Basis p Z)) (h : Vac (Z:=Z) a v) : Vac (Z:=Z) a (show EuclideanSpace ℂ (Basis p Z) from keep (I:=Basis p Z) S v) := by
  intro w db ne; simp [keep,h w db ne]

end
end Frodo.Security.Figure5MeasuredCompiler
