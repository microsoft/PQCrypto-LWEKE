import SecurityProofs.Quantum.AdaptiveLoosePrefix
import SecurityProofs.Quantum.AdaptiveLooseCoins
import SecurityProofs.Quantum.Figure5.MeasuredCompileTree

/-! The PKE tester for the complete measured strategy runs its own ordinary
quantum prefix, receives the challenge, and then monitors the compressed
suffix. Its public inputs omit the encryption coins and retained plaintext. -/
namespace Frodo.Security.QuantumAdaptiveLoose.Prefix
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence
open Figure5MeasuredCCA Figure5MeasuredCCA.Loose
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
attribute [local instance 2000] Figure5MeasuredCCA.deriveEq
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 250000
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

def suffix (pr : Ietf.Primitives) (u : Setup p) (ch : Cipher p) (z : Field p) : Post p Z :=
  fun t => Figure5MeasuredCompiler.tree pr u ch (t ch z)

def family (pr : Ietf.Primitives) (A : Strategy p Z) (fb : Field p) : ShortFamily p (Basis p Z) :=
  fun pk c s g z f =>
    let u := cleanSetup pk fb g f
    {tree := joined pr u (suffix pr u (c,s) z) (A.play pk)
     input := by dsimp only [State]; exact rooted (Z:=Z) u A
     unit := by
       exact (uniform_norm (X:=Derive p) (Y:=Pair p) (Z:=Z) (A.initial pk)).trans (A.unit pk)}

theorem reach_suffix {b : Bool} (P : Program p Z b) (ch : Cipher p) (z : Field p) (g f d q : ℕ)
    (budget : Figure5MeasuredCCA.fits P g f d) (cap : g+f≤q) :
    reaches (fun t => ∃ g' f' d', Figure5MeasuredCCA.fits (t ch z) g' f' d' ∧ g'+f'≤q) P := by
  induction P generalizing g f d with
  | done => trivial
  | gate _ _ ih => exact ih g f d budget cap
  | g1 _ _ ih | g2 _ _ ih => exact ih (g-1) f d budget.2 (by omega)
  | finalHash _ _ ih => exact ih g (f-1) d budget.2 (by omega)
  | observe _ _ ih => exact fun o => ih o g f d (budget o) cap
  | decap _ _ ih => exact fun o => ih (some o) g f (d-1) (budget.2 _) cap
  | challenge t => exact ⟨g,f,d,budget ch z,cap⟩

theorem reach_mono (C D : Continuation p Z → Prop) {b : Bool} (P : Program p Z b)
    (point : ∀t, C t → D t) (h : reaches C P) : reaches D P := by
  induction P with
  | done => trivial
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => exact ih h
  | observe _ _ ih => exact fun o => ih o (h o)
  | decap _ _ ih => exact fun o => ih (some o) (h o)
  | challenge t => exact point t h

theorem family_cap (pr : Ietf.Primitives) (A : Strategy p Z) (B : QROM.Budget) (h : boundedStrategy A B)
    (fb : Field p) : Bounded (extend (family pr A fb)) (B.q+B.qF) := by
  intro pk c s g g₂ z f
  apply Prefix.fits
  apply reach_mono _ _ _ _ (reach_suffix (A.play pk) (c,s) z _ _ _ _ (h pk) (le_refl _))
  rintro t ⟨g',f',d',fit,cap⟩
  exact Figure5MeasuredCompiler.treeFits _ _ _ _ g' f' d' _ fit cap

end
end Frodo.Security.QuantumAdaptiveLoose.Prefix
