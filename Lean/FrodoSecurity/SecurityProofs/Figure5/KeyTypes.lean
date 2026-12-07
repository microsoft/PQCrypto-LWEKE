import SecurityProofs.Figure5.Profile

/-! Finite key representations for averaging security bounds over the exact
Figure 5 profile key generator. -/
namespace Frodo.Security.Figure5Profile
open Frodo.KEM (Profile)
noncomputable section

def finiteSK (p : Profile) : Fintype (Frodo.Algebraic.Mat p.d p.n 8) :=
  inferInstanceAs (Fintype (Fin p.n → Fin 8 → Fin (2^p.d)))

def finitePub (p : Profile) : Fintype (Pub p) :=
  letI := finiteSK p
  Fintype.ofEquiv (Frodo.Ietf.Bytes 16 × Frodo.Algebraic.Mat p.d p.n 8)
    ⟨fun v => ⟨v.1,v.2⟩,fun k => (k.seedA,k.B),fun _ => rfl,fun _ => rfl⟩

end
end Frodo.Security.Figure5Profile
