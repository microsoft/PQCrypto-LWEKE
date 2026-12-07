import SecurityProofs.Quantum.Figure5.MeasuredCCA
import SecurityProofs.Quantum.FirstFailureBound
import SecurityProofs.Quantum.MeasNoRecord

/-! Replay of the source Figure 5 budgets on its measured shared-table
instrument. A challenge uses one honest G₂ lookup. Refused challenge
ciphertexts consume no instrument lookup. -/
namespace Frodo.Security.Figure5MeasuredCCA
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QuantumDecapInstrument.Sequence QuantumDecapInstrument.FirstFailure Figure5Expansion
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option maxRecDepth 5500
set_option maxHeartbeats 800000
set_option linter.unusedSectionVars false
variable {p : Profile} [LinearOrder (Derive p)] {Z : Type} [Fintype Z] {b : Bool}

theorem lower_honest (base : Ietf.Primitives) (T : Table p) (a : Ietf.Bytes 16) (sk : Seed p)
    (pr : Ietf.Primitives) (u : Setup p)
    (key : (u.pk,u.sk) = Algebraic.pkeKeygen (AlgebraicIetf.ops p (primitives p base T)) a sk)
    (real : Bool) (w : Z) (P : Program p Z b) (hist : Option (Cipher p)) :
    honestTree p base T a sk (lower pr u real w P hist) := by
  induction P generalizing hist with
  | done => trivial
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => exact ih hist
  | observe l t ih => exact fun o => ih o.2 hist
  | decap ct t ih =>
    simp only [lower]
    split
    · exact ih none hist
    · exact ⟨key,fun k => ih (some k) hist⟩
  | challenge t ih =>
    simp only [lower,honestTree]
    intro o
    cases e : o.1 with
    | none => simp only [e]; trivial
    | some v => simp only [e]; apply ih

theorem lower_visible (pr : Ietf.Primitives) (u : Setup p) (real : Bool) (w : Z)
    (P : Program p Z b) (hist : Option (Cipher p)) : MeasNoRecord.visibleEnds (lower pr u real w P hist) := by
  induction P generalizing hist with
  | done E =>
    refine ⟨Finset.univ.filter (fun x : Work p Z => x.2 ∈ E),?_⟩
    ext x; simp [visibleEvent]
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => exact ih hist
  | observe l t ih => exact fun o => ih o.2 hist
  | decap ct t ih =>
    simp only [lower]
    split
    · exact ih none hist
    · exact fun k => ih (some k) hist
  | challenge t ih =>
    simp only [lower,MeasNoRecord.visibleEnds]
    intro o
    cases e : o.1 with
    | none => simp only [e]; exact ⟨∅,by simp⟩
    | some v => simp only [e]; apply ih

private theorem lower_within_aux (pr : Ietf.Primitives) (u : Setup p) (real : Bool) (w : Z)
    (P : Program p Z b) (hist : Option (Cipher p)) (g f d G D : ℕ) (fit : fits P g f d)
    (hg : g + (if b then 1 else 0) ≤ G) (hd : d ≤ D) : within (lower pr u real w P hist) G D := by
  induction P generalizing hist g f d G D with
  | done => trivial
  | gate _ _ ih => exact ih hist g f d G D fit hg hd
  | g1 _ _ ih =>
    obtain ⟨_,tail⟩ := fit
    exact ih hist (g-1) f d G D tail (by omega) hd
  | finalHash _ _ ih => exact ih hist g (f-1) d G D fit.2 hg hd
  | g2 _ _ ih =>
    obtain ⟨pos,tail⟩ := fit
    exact ⟨by omega,ih hist (g-1) f d (G-1) D tail (by omega) hd⟩
  | observe l t ih => exact fun o => ih o.2 hist g f d G D (fit _) hg hd
  | decap ct t ih =>
    obtain ⟨pos,tail⟩ := fit
    simp only [lower]
    split
    · exact ih none hist g f (d-1) G D (tail _) hg (by omega)
    · exact ⟨by omega,fun k => ih (some k) hist g f (d-1) G (D-1) (tail _) hg (by omega)⟩
  | challenge t ih =>
    simp only [if_true] at hg
    simp only [lower,within]
    refine ⟨by omega,fun o => ?_⟩
    cases e : o.1 with
    | none => simp only [e]; trivial
    | some v =>
      simp only [e]
      apply ih _ _ _ g f d (G-1) D (fit _ _) _ hd
      simp; omega

theorem lower_within (pr : Ietf.Primitives) (u : Setup p) (real : Bool) (w : Z)
    (P : Program p Z b) (hist : Option (Cipher p)) (g f d : ℕ) (fit : fits P g f d) :
    within (lower pr u real w P hist) (g + if b then 1 else 0) d :=
  lower_within_aux pr u real w P hist g f d _ d fit le_rfl le_rfl

omit [LinearOrder (Derive p)] in
theorem queries_of_within {X W : Type} [LinearOrder X] [Fintype X] [Fintype W]
    (t : Measured.Tree p X W) (g d : ℕ) (cap : within t g d) : MeasNoRecord.queries t (g+d) := by
  induction t generalizing g d with
  | done => trivial
  | gate _ _ ih => exact ih g d cap
  | read _ _ ih =>
    obtain ⟨pos,tail⟩ := cap
    exact ⟨by omega,by simpa only [show g+d-1 = (g-1)+d by omega] using ih (g-1) d tail⟩
  | observe l t ih => exact fun o => ih o g d (cap o)
  | decap r t ih =>
    obtain ⟨pos,tail⟩ := cap
    exact ⟨by omega,fun k => by simpa only [show g+d-1 = g+(d-1) by omega] using ih k g (d-1) (tail k)⟩

end
end Frodo.Security.Figure5MeasuredCCA
