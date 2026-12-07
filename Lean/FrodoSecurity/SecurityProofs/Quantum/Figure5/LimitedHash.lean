import SecurityProofs.Quantum.LimitedQuery
import SecurityProofs.Quantum.Figure5.QuantumCPA
import SecurityProofs.Quantum.Figure5.LimitedEncoding

/-! One exact limited-independent seed for the disjoint public digest and
final-hash domains. The binary field contains each serialized address and enough output
coordinates for the Frodo key. -/
namespace Frodo.Security.Figure5LimitedHash
open Frodo Figure5Profile Figure5QuantumCPA QuantumLimitedTables SHAKEMatrix Figure5MixtureSecurity
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
variable {p : Profile} {I : Type} [Fintype I]

abbrev Domain := Figure5LimitedEncoding.Domain
abbrev Elem := Figure5LimitedEncoding.Elem
abbrev code := Figure5LimitedEncoding.code
abbrev decode := Figure5LimitedEncoding.decode
abbrev balanced := Figure5LimitedEncoding.balanced

def eval {n : ℕ} (s : Fin n → Elem p) (x : Domain p) := decode p (read (code p) s x)

theorem exact_on (p : Profile) (n : ℕ) (s : Finset (Domain p)) (bound : s.card≤n) :
    (flat (Fin n → Elem p)).map (fun seed => fun x : s => eval seed x)=flat (s→Field p) :=
  uniform_project (code p) (decode p) (balanced p) n s bound

theorem circuit_exact (p : Profile) (C : Circuit (Domain p) (Field p) I) (q : ℕ)
    (cap : cost C q) (ρ : I→I→ℂ) :
    mean (flat (Fin (2*q) → Elem p)) (fun seed => expectation C ρ (eval seed)) =
      mean (flat (Domain p→Field p)) (expectation C ρ) :=
  seeded_equivalent (code p) (decode p) (balanced p) C q cap ρ

end
end Frodo.Security.Figure5LimitedHash
