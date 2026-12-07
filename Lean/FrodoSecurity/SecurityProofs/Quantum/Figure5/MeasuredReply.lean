import SecurityProofs.Quantum.Figure5.MeasuredCCA

/-! The real decapsulation key of a populated shared table is exactly the
Figure 5 key on the corresponding ordinary G₂ function. -/
namespace Frodo.Security.Figure5MeasuredCCA
open Frodo Figure5Profile Figure5QuantumCPA QuantumDecapInstrument QuantumExtract
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
variable {p : Profile} [LinearOrder (Derive p)]
set_option maxRecDepth 5500
set_option maxHeartbeats 800000

theorem request_dec (pr : Ietf.Primitives) (u : Setup p) (ct : Cipher p) (h : G₂ p) :
    realReply pr (request u ct) (fun x => some (h x)) =
      Figure5ChallengeFirstNoF.dec pr (u.pk,u.sk,u.fallback) u.g h u.f ct := by
  let m := (pke p pr).decrypt u.sk ct.1
  let x : Derive p := (u.g u.pk,m,ct.2)
  have mem : h x ∈ targetFiber pr (request u ct) x ↔ (pke p pr).encrypt u.pk m (h x).1 = ct.1 := by
    have e : decode (request u ct) x = some m := decode_at _ m
    simp only [targetFiber,decapFiber,e,Option.elim_some,Finset.mem_filter,Finset.mem_univ,true_and]
    rfl
  change (if h x ∈ targetFiber pr (request u ct) x then
      rawFinal p u.f (serialized p (.inr (.inr (ct.1,ct.2,(h x).2)))) else
      rawFinal p u.f (serialized p (.inr (.inr (ct.1,ct.2,u.fallback))))) =
    if ct.1 = (pke p pr).encrypt u.pk m (h x).1 then u.f (ct.1,ct.2,(h x).2) else u.f (ct.1,ct.2,u.fallback)
  simp only [mem,raw_at,eq_comm]

end
end Frodo.Security.Figure5MeasuredCCA
