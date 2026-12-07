import SecurityProofs.Quantum.SlotCompileSample
import SecurityProofs.Quantum.SlotCompileSize

/-! A one-receiver free oracle controller lowered to one measured Frodo
strategy. Coherent adversarial queries are lifted on clean scratch space.
Classical hash reads use one genuine query, measurement and reset. -/
namespace Frodo.Security.QuantumSlotCompile
open Frodo Games Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA QuantumMultiSource OracleComp
open QuantumPuncture QuantumDecapInstrument Sequence
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
variable {p : Profile} {Z : Type} [Fintype Z]

def classicalRead {D Y : Type} [Nonempty Y] (w : Z) (e : Y ↪ Cell p N)
    (a : D) (call : Port D Y (Space p Z N) → Program p (Space p Z N) b → Program p (Space p Z N) b)
    (t : Y → Program p (Space p Z N) b) : Program p (Space p Z N) b :=
  call (answerPort e a) (measure w fun i => t (Function.invFun e i))

def compileOp (N : ℕ) (w : Z) (i : Op) :
    (spec p Z).domain i → ((spec p Z).range i → Program p (Space p Z N) b) → Program p (Space p Z N) b :=
  match i with
  | .rd1 => fun x t => classicalRead w (fieldAddr p N) x Program.g1 t
  | .rd2 => fun x t => classicalRead w (pairAddr p N) x Program.g2 t
  | .rdF => fun x t => classicalRead w (fieldAddr p N) x Program.finalHash t
  | .gate => fun x t => .gate (gate x) (t ())
  | .g1 => fun x t => .g1 (port x) (t ())
  | .g2 => fun x t => .g2 (port x) (t ())
  | .finalHash => fun x t => .finalHash (port x) (t ())
  | .observe => fun l t => .observe (fun v => (none,l v.2)) (fun j => t j.2)

def compile (N : ℕ) (w : Z) (P : Code p Z) : (b : Bool) → Program p (Space p Z N) b :=
  P.construct' (C:=fun _ => (b : Bool) → Program p (Space p Z N) b)
    (fun r _ => .done (if r then Finset.univ else ∅))
    (fun i => match i with
      | .inl (.inl k) => fun _ _ next b =>
        if hk : k≤N then sample w (QuantumSlotCoins.gate (coinAddr p N k hk)) (coinAddr p N k hk) (fun j => next j b)
        else .done ∅
      | .inl (.inr op) => fun x _ next b => compileOp N w op x (fun j => next j b)
      | .inr (.inl ()) => fun _ _ next b => match b with
        | true => .challenge (fun ct k => next (ct,k) false)
        | false => .done ∅
      | .inr (.inr ()) => fun x _ next b => .decap x.2 (fun k => next k b))
    (fun _ => .done ∅)

def strategy (N : ℕ) (w : Z) (init : Pub p→State Z) (unit : ∀ pk, ‖init pk‖=1)
    (code : Pub p→Code p Z) : Strategy p (Space p Z N) where
  initial pk := tagged none (init pk)
  unit pk := (tagged_norm _ _).trans (unit pk)
  play pk := compile N w (code pk) true

end
end Frodo.Security.QuantumSlotCompile
