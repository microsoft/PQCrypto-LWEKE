import SecurityProofs.Quantum.MultiSource

/-! Query accounting for both quantum and classical typed reads in the
multi-receiver reduction. One locally generated encapsulation makes three
reads; one permitted local decapsulation makes four. -/
namespace Frodo.Security.QuantumMultiBudget
open Frodo Games OracleSpec OracleComp USimulation Figure5Profile Figure5QuantumCPA QuantumMultiSource
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
variable {p : Profile} {Z : Type} [Fintype Z]

def slotWeight : (ℕ⊕Op)⊕(Unit⊕Unit) → ℕ
  | .inl (.inl _) | .inl (.inr .gate) | .inl (.inr .observe) | .inr (.inl ()) => 0
  | _ => 1

def publicWeight (i : ℕ⊕Op) := slotWeight (.inl i)

private theorem free_coins (D : ProbComp X) : Within publicWeight (liftM D : PublicComp (spec p Z) X) 0 := by
  induction D using OracleComp.inductionOn with
  | pure | failure => trivial
  | query_bind i x k ih => exact ⟨by rfl,ih⟩

private theorem bind_coins (D : ProbComp X) (k : X → PublicComp (spec p Z) Y) (q : ℕ)
    (ok : ∀ x, Within publicWeight (k x) q) : Within publicWeight (liftM D >>= k) q := by
  simpa using Within.bind (free_coins D) ok

private theorem enc (pr : Ietf.Primitives) (pk : Pub p) (b : Bool) :
    Within publicWeight (Figure5SlotHybrid.issue (scheme (Z:=Z) pr) pk b) 3 := by
  unfold Figure5SlotHybrid.issue scheme
  apply Within.bind (m:=0)
  · apply bind_coins;intro m
    apply bind_coins;intro s
    exact ⟨by decide,fun _ => ⟨by decide,fun _ => ⟨by decide,fun _ => trivial⟩⟩⟩
  · intro _;apply bind_coins;intro _;trivial

private theorem dec (pr : Ietf.Primitives) (ks : LocalKey p) (ct : Figure5MeasuredCCA.Cipher p) :
    Within publicWeight (decapsAt (Z:=Z) pr ks ct) 4 := by
  exact ⟨by decide,fun _ => ⟨by decide,fun _ => ⟨by decide,fun _ => ⟨by decide,fun _ => trivial⟩⟩⟩⟩

def sumBudget (q qD u cap : ℕ) := q+3*(u*cap-1)+4*qD

theorem localSlot_bound (pr : Ietf.Primitives) (A : Controller p Z u) (cap : ℕ) (j : Fin u) (s : Fin cap)
    (os : Figure5UserSetup.Others j (Pub p × LocalKey p)) (pk : Pub p) (q qD : ℕ)
    (bound : ∀ view,Within slotWeight (A view) q) (dbound : ∀ view,Within Figure5UserBudget.countDecaps (A view) qD) :
    Within slotWeight (QuantumSlotHybrid.localSlot (scheme pr) j s os pk A) (sumBudget q qD u cap) := by
  let view := Figure5UserSetup.insert j pk (fun i hi => (os i hi).1)
  have a := Figure5UserBudget.emulate_bound (scheme pr) j os slotWeight rfl 3 4
    (fun i hi b => enc pr (os i hi).1 b) (fun i hi ct => dec pr (os i hi).2 ct)
    (A view) (Hist.empty : Hist u cap _) q qD (bound view) (dbound view)
  have b := Figure5SlotBudget.embed_bound (scheme pr) (fun _ => pk) s.val slotWeight rfl 3
    (enc pr) _ (Hist.empty : Hist 1 cap _) _ a
  apply b.mono
  rw [Figure5UserBudget.slots_empty]
  simp only [Figure5SlotBudget.localSlots,Hist.empty,List.length_nil,Nat.sub_zero,Nat.zero_le,
    s.isLt,and_self,if_true]
  unfold sumBudget
  have u1 : u-1+1=u := by have := j.isLt;omega
  have e := congrArg (fun t => t*cap) u1
  simp only [Nat.add_mul,Nat.one_mul] at e
  have := s.isLt
  omega

end
end Frodo.Security.QuantumMultiBudget
