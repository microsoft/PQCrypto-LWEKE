import SecurityProofs.Quantum.Figure5.ExpansionTransfer.SeededTester

/-! Mask removal under ideal seeded-design labels, with arbitrary slot-to-user
assignment and with all independent tester coins kept unchanged. -/
namespace Frodo.Security.Figure5SharedRows.Seeded
open Frodo Figure5Profile Figure5QuantumCPA PKE.Rectangular
open Figure5MultiParallelCPA (bodyToAlg encodeZ)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option maxRecDepth 6500
set_option maxHeartbeats 700000
open private PKE.Rectangular.shift from SecurityProofs.PKE.Theorem3Rectangular
open private PKE.map_uniform_equiv from SecurityProofs.PKE.Theorem3

variable {p : Profile} {u c : ℕ}
local instance : NeZero (2 ^ p.d) := ⟨pow_ne_zero p.d (by norm_num)⟩

private theorem flatten_ideal (base : Ietf.Primitives) (z : Fin u → Ietf.Bytes 16) (recv : Fin c → Fin u)
    (m : Fin c → Field p) (test : (Fin u → Pub p) → (Fin c → Body p) → PMF Bool) :
    event base z recv m test false false =
      (publicDesigns (p:=p) base z false).bind fun X => (encLabels recv X false).bind fun rs =>
        test (pub base z X) (fun i => bodyToAlg p ((fun k j => (rs i k).1 j), (fun k j => (rs i k).2 j))) := by
  unfold event
  apply congrArg (publicDesigns (p:=p) base z false).bind; funext X
  let f (i : Fin c) (r : EncLabels p) : EncLabels p :=
    fun k => PKE.Rectangular.shift (encodeZ p base (m i) k) (r k)
  have h : (encLabels recv X false).map (fun rs i => f i (rs i)) = encLabels recv X false := by
    simp only [encLabels,ite_false]
    refine (Hybrid.inds_map c _ f).trans ?_
    apply congrArg (Hybrid.inds c); funext i
    refine (Hybrid.inds_map 8 _ (fun k r => PKE.Rectangular.shift (encodeZ p base (m i) k) r)).trans ?_
    apply congrArg (Hybrid.inds 8); funext k
    exact PKE.map_uniform_equiv _
  conv_rhs => rw [←h,PMF.bind_map]
  rfl

/-- The ideal event can replace every body message by a fixed zero message
without changing the joint distribution given to this same tester. -/
theorem ideal_blind (base : Ietf.Primitives) (z : Fin u → Ietf.Bytes 16) (recv : Fin c → Fin u)
    (m m' : Fin c → Field p) (test : (Fin u → Pub p) → (Fin c → Body p) → PMF Bool) :
    event base z recv m test false false = event base z recv m' test false false :=
  (flatten_ideal base z recv m test).trans (flatten_ideal base z recv m' test).symm

end
end Frodo.Security.Figure5SharedRows.Seeded
