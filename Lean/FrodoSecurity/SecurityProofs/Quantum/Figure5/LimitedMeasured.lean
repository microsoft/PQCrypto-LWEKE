import SecurityProofs.Quantum.Figure5.LimitedHash
import SecurityProofs.Quantum.LimitedGates
import SecurityProofs.Quantum.AdaptiveLooseFamily

/-! The measured simulator makes one public digest evaluation and one final
hash evaluation for a decapsulation. Its coherent sealed-table operations
do not call either public function. -/
namespace Frodo.Security.Figure5LimitedHash
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence QuantumExtract
open QuantumLimitedTables Figure5MeasuredCCA Figure5MeasuredCCA.Loose Figure5MeasuredCompiler
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
attribute [local instance 2000] Figure5MeasuredCCA.deriveEq
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 160000
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

abbrev PublicTable (p : Profile) := Domain p → Field p
abbrev Vectors (p : Profile) (Z : Type) [Fintype Z] := PublicTable p → Input p Z

def environment (pk : Pub p) (fb : Field p) (H : PublicTable p) :=
  cleanSetup pk fb (H ∘ Sum.inl) (H ∘ Sum.inr)

private theorem projected_degree (pr : Ietf.Primitives) (r : Request p (Derive p)) (o : Option (Derive p))
    (n : ℕ) (v : Vectors p Z) (deg : Degrees n v) : Degrees n (fun H => Measured.projected pr r (v H) o) := by
  rintro ⟨z,db⟩
  apply basis_degree
  intro d j
  by_cases eq : extraction (targetFiber pr r) d=o
  · simp only [recordBranch,eq,if_true]
    exact change_degree n _ deg (j,d)
  · simp only [recordBranch,eq,if_false];exact constant _ _

theorem reply_degree (pr : Ietf.Primitives) (pk : Pub p) (fb : Field p) (ct : Cipher p) (o : Option (Derive p))
    (k : Field p) (n : ℕ) (v : Vectors p Z) (deg : Degrees n v) :
    Degrees (n+2) (fun H => Measured.branch .sim pr (request (environment pk fb H) ct) (v H) o k) := by
  rintro ⟨z,db⟩
  let u := fun a : Field p => cleanSetup pk fb (fun _ => a) (fun _ => fb)
  let b := fun a => (ct.1,ct.2,PreHash.tag pr (u a) ct o db)
  let w := fun a H => Measured.projected pr (request (u a) ct) (v H) o (z,db)
  have hw (a) := projected_degree pr (request (u a) ct) o n v deg (z,db)
  let out := fun a (H : PublicTable p) => if k=H (.inr (b a)) then w a H else 0
  have one (a : Field p) : Local (Domain p) (Field p) (n+1) (out a) := by
    apply choose_cell n (.inr (b a)) (fun y H => if k=y then w a H else 0)
    intro y;by_cases e : k=y
    · simpa only [if_pos e] using hw a
    · simp only [if_neg e];exact constant _ _
  have two := choose_cell (n+1) (.inl pk) out one
  have key (H : PublicTable p) : Measured.key .sim pr (request (environment pk fb H) ct) o db=H (.inr (b (H (.inl pk)))) :=
    PreHash.key_value pr (environment pk fb H) ct o db (H ∘ Sum.inr)
  simpa only [Measured.branch,WithLp.equiv_symm_apply,PiLp.toLp_apply,key,out,w] using! two

theorem observed_degree (n : ℕ) (v : Vectors p Z) (deg : Degrees n v) (l : Z→Z) (o : Z) :
    Degrees n (fun H => Measured.visible l (v H) o) := by
  rintro ⟨z,d⟩
  by_cases e : l z=o
  · simp only [Measured.visible,WithLp.equiv_symm_apply,PiLp.toLp_apply,e,if_true];exact deg _
  · simp only [Measured.visible,WithLp.equiv_symm_apply,PiLp.toLp_apply,e,if_false];exact constant _ _

end
end Frodo.Security.Figure5LimitedHash
