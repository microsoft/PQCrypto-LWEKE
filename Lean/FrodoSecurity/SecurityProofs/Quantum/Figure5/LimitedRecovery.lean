import SecurityProofs.Quantum.Figure5.LimitedMeasured
import SecurityProofs.Quantum.Figure5.AdaptiveLooseBudget

/-! The actual full-prefix Frodo recovery observer evaluated with a
bounded-independent pair of public hash functions. -/
namespace Frodo.Security.Figure5LimitedHash
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence QuantumExtract
open QuantumLimitedTables Figure5MeasuredCCA Figure5MeasuredCCA.Loose Figure5MeasuredCompiler
open QuantumAdaptiveLoose (hit)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
attribute [local instance 2000] Figure5MeasuredCCA.deriveEq
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 480000
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

abbrev Score (n : ℕ) (f : PublicTable p→ℝ) := Local (Domain p) (Field p) n (fun H => (f H:ℂ))
private abbrev cost {b} (P : Program p Z b) := Context.fullCost P

private theorem plus (n : ℕ) (a b : PublicTable p → ℝ) (ha : Score n a) (hb : Score n b) :
    Score n (fun H => a H+b H) := by simp only [Score,Complex.ofReal_add];exact .add ha hb

private theorem all {J : Type} [Fintype J] (n : ℕ) (f : J→PublicTable p→ℝ) (h : ∀j,Score n (f j)) :
    Score n (fun H => ∑j,f j H) := by
  simp only [Score,Complex.ofReal_sum];exact QuantumLimitedTables.sum _ _ _ (fun j _=>h j)

private theorem after_degree (pr : Ietf.Primitives) (pk : Pub p) (fb : Field p) (ch : Cipher p)
    (k : Figure5QuantumMonitor.Secrets p) {i : Bool} (P : Program p Z i) (spent : i=false)
    (n : ℕ) (v : Vectors p Z) (deg : Degrees n v) :
    Score (2*(n+2*cost P)) (fun H => hit (treeAux pr (environment pk fb H) ch P spent) k (v H)) := by
  induction P generalizing n v with
  | done E => simp only [treeAux,hit,Score,Complex.ofReal_zero];exact constant _ _
  | gate U t ih => exact ih spent n _ (compute_degree (X:=Derive p) (R:=Pair p) (Z:=Z) n U v deg)
  | g1 U t ih =>
    apply widen (ih spent (n+1) _ (port_degree (X:=Derive p) (R:=Pair p) (Z:=Z) n U Sum.inl v deg));simp only [cost,Context.fullCost];omega
  | finalHash U t ih =>
    let S := Figure5ExtractMonitor.locus (fun j : Basis p Z => .inr (.inr (U.address j.1))) k
    let w : Vectors p Z := fun H => keep S (v H)
    apply plus
    · apply widen (mass_degree n S v deg);omega
    · apply widen (ih spent (n+1) _ (port_degree (X:=Derive p) (R:=Pair p) (Z:=Z) n U Sum.inr w (keep_degree (I:=Basis p Z) n S v deg)))
      simp only [cost,Context.fullCost];omega
  | g2 U t ih =>
    let S := Figure5ExtractMonitor.locus (fun j : Basis p Z => .inr (.inl (U.address j.1))) k
    let w : Vectors p Z := fun H => keep S (v H)
    have a := change_degree (X:=Derive p) (R:=Pair p) (Z:=Z) n w (keep_degree (I:=Basis p Z) n S v deg)
    have b := gate_degree (I:=Basis p Z) n (Sequence.query U) _ a
    apply plus
    · apply widen (mass_degree n S v deg);omega
    · apply widen (ih spent n _ (change_degree (X:=Derive p) (R:=Pair p) (Z:=Z) n _ b));simp only [cost,Context.fullCost];omega
  | observe L t ih =>
    apply all;intro o
    apply widen (ih o spent n _ (observed_degree n v deg L o))
    have h := Finset.le_sup (f:=fun a => cost (t a)) (Finset.mem_univ o)
    dsimp only [cost] at h
    simp only [cost,Context.fullCost];omega
  | decap ct t ih =>
    by_cases e : some ch=some ct
    · simp only [treeAux,if_pos e]
      apply widen (ih none spent n v deg)
      have h := Finset.le_sup (f:=fun a => cost (t a)) (Finset.mem_univ none)
      dsimp only [cost] at h
      simp only [cost,Context.fullCost];omega
    · simp only [treeAux,if_neg e,hit]
      apply all;intro o
      have a := change_degree (X:=Derive p) (R:=Pair p) (Z:=Z) n v deg
      have b := reply_degree pr pk fb ct o.1 o.2 n _ a
      apply widen (ih (some o.2) spent (n+2) _ (change_degree (X:=Derive p) (R:=Pair p) (Z:=Z) (n+2) _ b))
      have h := Finset.le_sup (f:=fun a => cost (t a)) (Finset.mem_univ (some o.2))
      dsimp only [cost] at h
      simp only [cost,Context.fullCost];omega
  | challenge => contradiction

private theorem before_degree (pr : Ietf.Primitives) (pk : Pub p) (fb : Field p) (ch : Cipher p)
    (z : Field p) (k : Figure5QuantumMonitor.Secrets p) {i : Bool} (P : Program p Z i)
    (n : ℕ) (v : Vectors p Z) (deg : Degrees n v) :
    Score (2*(n+2*cost P)) (fun H => let u := environment pk fb H
      hit (QuantumAdaptiveLoose.Prefix.joined pr u (QuantumAdaptiveLoose.Prefix.suffix pr u ch z) P) k (v H)) := by
  induction P generalizing n v with
  | done E => simp only [QuantumAdaptiveLoose.Prefix.joined,hit,Score,Complex.ofReal_zero];exact constant _ _
  | gate U t ih => exact ih n _ (compute_degree (X:=Derive p) (R:=Pair p) n U v deg)
  | g1 U t ih =>
    apply widen (ih (n+1) _ (port_degree (X:=Derive p) (R:=Pair p) n U Sum.inl v deg));simp only [cost,Context.fullCost];omega
  | finalHash U t ih =>
    apply widen (ih (n+1) _ (port_degree (X:=Derive p) (R:=Pair p) n U Sum.inr v deg));simp only [cost,Context.fullCost];omega
  | g2 U t ih =>
    apply widen (ih n _ (gate_degree (I:=Basis p Z) n (Sequence.query U) v deg));simp only [cost,Context.fullCost];omega
  | observe L t ih =>
    apply all;intro o
    apply widen (ih o n _ (observed_degree n v deg L o))
    have h := Finset.le_sup (f:=fun a => Context.fullCost (t a)) (Finset.mem_univ o)
    simp only [cost,Context.fullCost];omega
  | decap ct t ih =>
    apply all;intro o
    apply widen (ih (some o.2) (n+2) _ (reply_degree pr pk fb ct o.1 o.2 n v deg))
    have h := Finset.le_sup (f:=fun a => Context.fullCost (t a)) (Finset.mem_univ (some o.2))
    simp only [cost,Context.fullCost];omega
  | challenge t ih =>
    apply widen (after_degree pr pk fb ch k (t ch z) rfl n _ (change_degree (X:=Derive p) (R:=Pair p) n v deg))
    have h := Finset.le_sup (f:=fun a : Cipher p × Field p => Context.fullCost (t a.1 a.2)) (Finset.mem_univ (ch,z))
    dsimp only at h
    simp only [cost,Context.fullCost];omega

theorem cost_of_fits {i : Bool} (P : Program p Z i) (g f d : ℕ) (fit : Figure5MeasuredCCA.fits P g f d) :
    Context.fullCost P≤g+f+d := by
  induction P generalizing g f d with
  | done => exact Nat.zero_le _
  | gate _ _ ih => exact ih _ _ _ fit
  | g1 _ _ ih | g2 _ _ ih =>
    obtain ⟨yes,rem⟩ := fit
    have h := ih (g-1) f d rem;simp only [Context.fullCost];omega
  | finalHash _ _ ih =>
    obtain ⟨yes,rem⟩ := fit
    have h := ih g (f-1) d rem;simp only [Context.fullCost];omega
  | observe _ _ ih => exact Finset.sup_le fun o _ => ih o g f d (fit o)
  | decap _ t ih =>
    obtain ⟨yes,rem⟩ := fit
    have h := Finset.sup_le (s:=Finset.univ) (f:=fun o => Context.fullCost (t o)) (fun o _ => ih o g f (d-1) (rem o))
    simp only [Context.fullCost];omega
  | challenge _ ih => exact Finset.sup_le fun o _ => ih o.1 o.2 g f d (fit o.1 o.2)

def measured (pr : Ietf.Primitives) (A : Strategy p Z) (pk : Pub p) (fb : Field p) (ch : Cipher p)
    (z : Field p) (k : Figure5QuantumMonitor.Secrets p) (H : PublicTable p) : ℝ :=
  let run := QuantumAdaptiveLoose.Prefix.family pr A fb pk ch.1 ch.2 (H ∘ Sum.inl) z (H ∘ Sum.inr)
  hit run.tree k run.input

theorem measured_local (pr : Ietf.Primitives) (A : Strategy p Z) (B : QROM.Budget) (fit : boundedStrategy A B)
    (pk : Pub p) (fb : Field p) (ch : Cipher p) (z : Field p) (k : Figure5QuantumMonitor.Secrets p) :
    Score (4*(B.q+B.qF+B.qD)) (measured pr A pk fb ch z k) := by
  let v := fun H : PublicTable p => rooted (environment pk fb H) A
  have deg : Degrees 0 v := fun i => constant 0 ((uniformTable (X:=Derive p) (Y:=Pair p) (A.initial pk)) i)
  apply widen (before_degree pr pk fb ch z k (A.play pk) 0 v deg)
  have h := cost_of_fits (A.play pk) B.q B.qF B.qD (fit pk)
  unfold cost;omega

end
end Frodo.Security.Figure5LimitedHash
