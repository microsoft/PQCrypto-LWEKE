import SecurityProofs.Quantum.MultiSource

/-! Every free controller with finite responses admits a uniform finite
register for all classical random choices in its syntax. -/
namespace Frodo.Security.QuantumSlotCompile
open Frodo Games Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA QuantumMultiSource OracleComp
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
variable {p : Profile} {Z : Type} [Fintype Z]

abbrev Index := (ℕ ⊕ Op) ⊕ (Unit ⊕ Unit)
abbrev Code (p : Profile) (Z : Type) [Fintype Z] := OracleComp (Source p Z 1) Bool

def finiteRange (p : Profile) (Z : Type) [Fintype Z] : (i : Index) → Fintype ((Source p Z 1).range i)
  | .inl (.inl n) => inferInstanceAs (Fintype (Fin (n+1)))
  | .inl (.inr .rd1) | .inl (.inr .rdF) => inferInstanceAs (Fintype (Field p))
  | .inl (.inr .rd2) => inferInstanceAs (Fintype (Pair p))
  | .inl (.inr .observe) => inferInstanceAs (Fintype Z)
  | .inl (.inr .gate) | .inl (.inr .g1) | .inl (.inr .g2) | .inl (.inr .finalHash) => inferInstanceAs (Fintype Unit)
  | .inr (.inl ()) => inferInstanceAs (Fintype (Cipher p × Field p))
  | .inr (.inr ()) => inferInstanceAs (Fintype (Option (Field p)))

def maxNext (i : Index) (f : (Source p Z 1).range i → ℕ) :=
  (@Finset.univ _ (finiteRange p Z i)).sup f

theorem maxNext_ge (i : Index) (f : (Source p Z 1).range i → ℕ) (x) : f x ≤ maxNext i f := by
  letI := finiteRange p Z i
  exact Finset.le_sup (Finset.mem_univ x)

def modulus : Index → ℕ | .inl (.inl n) => n | _ => 0

def coinCap (P : Code p Z) : ℕ :=
  P.construct' (fun _ => 0) (fun i _ _ k => max (modulus i) (maxNext i k)) 0

def height (P : Code p Z) : ℕ :=
  P.construct' (fun _ => 0) (fun i _ _ k => maxNext i k+1) 0

abbrev Cell (p : Profile) (N : ℕ) := Fin (N+1) ⊕ Pair p
abbrev Space (p : Profile) (Z : Type) (N : ℕ) := Option (Cell p N) × Z

def pairAddr (p : Profile) (N : ℕ) : Pair p ↪ Cell p N := ⟨Sum.inr, Sum.inr_injective⟩

def fieldAddr (p : Profile) (N : ℕ) : Field p ↪ Cell p N :=
  ⟨fun x => Sum.inr (Vector.replicate p.seedSEBytes 0,x),fun _ _ e => congrArg Prod.snd (Sum.inr.inj e)⟩

def coinAddr (p : Profile) (N k : ℕ) (h : k≤N) : Fin (k+1) ↪ Cell p N :=
  ⟨fun j => Sum.inl (Fin.castLE (Nat.succ_le_succ h) j),fun _ _ e => Fin.ext (congrArg (fun x : Fin (N+1) => x.val) (Sum.inl.inj e))⟩
end
end Frodo.Security.QuantumSlotCompile
