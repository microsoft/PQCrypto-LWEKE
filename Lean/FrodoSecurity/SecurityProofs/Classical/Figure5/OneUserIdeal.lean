import SecurityProofs.Classical.Figure5.OneUserToIND
import SecurityProofs.Figure5.FixedAtom
import SecurityProofs.Figure5.IdealExpansionCCA

/-! For one receiver the reduction forwards each allowed decapsulation to
the external challenger. Only the other encapsulations add public G₂ and
F queries to a slot test. -/
namespace Frodo.Security.Figure5Expansion
open Frodo Ietf Games OracleComp USimulation Figure5Profile Figure5Game
open Figure5DecapGuess (gCost fCost)
open Figure5CrossReject (decapsCost)
open Figure5MixtureSecurity (game advantage)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] Figure5Profile.finitePub Figure5Profile.finiteSK Figure5Profile.bytesSampler
set_option maxHeartbeats 1000000

open private Figure5Profile.signed_one from SecurityProofs.Figure5.FixedAtom
open private Figure5Profile.slot_restore from SecurityProofs.Classical.Figure5.OneUserToIND

def slotList (p : Profile) (pr : Primitives) (c : ℕ) (A : Attacker p 1) (s : Fin c) :=
  simList p pr (slotObserver p pr c A s)

/-- A pointwise signed IND bound for any fixed primitive interpretation. -/
theorem one_fixed (p : Profile) (pr : Primitives) (c : ℕ) (A : Attacker p 1)
    (qG qF d : ℕ) (hg : ∀ pub, Within gCost (A pub) qG)
    (hf : ∀ pub, Within fCost (A pub) qF) (hd : ∀ pub, Within decapsCost (A pub) d)
    (ok : probFailure (runROM (indCCA (saltedFO (pke p pr) (wire p)) 1 c A)) = 0)
    (a : ℝ) (nn : 0 ≤ a) (cap : ∀ pk m ct, Figure5CipherAtom.atom (pke p pr) pk m ct ≤ a) :
    let g := qG+(c-1)
    let f := qF+(c-1)
    indAdvantage (runROM (indCCA (saltedFO (pke p pr) (wire p)) 1 c A)) ok ≤
      (∑ s : Fin c, signedList p pr g (slotList p pr c A s)) +
        (c:ℝ)*spreadCorrection p g f d (seededFailure p pr) a := by
  let P := pke p pr
  let w := wire p
  let g := qG+(c-1)
  let f := qF+(c-1)
  rw [Figure5Game.normalized,← Figure5Profile.slot_restore,← Figure5Profile.slot_restore]
  apply (Figure5SlotHybrid.raw_bound (saltedFO P w) c A).trans
  calc
    _ ≤ ∑ s : Fin c, (signedList p pr g (slotList p pr c A s) +
          spreadCorrection p g f d (seededFailure p pr) a) := by
      apply Finset.sum_le_sum; intro s _
      let B := slotAttacker p pr c A s
      have G : ∀ pub, Within gCost (B pub) g := fun pub =>
        Figure5SlotBudget.g_bound P w pub s (A pub) qG (hg pub)
      have F : ∀ pub, Within fCost (B pub) f := fun pub =>
        Figure5SlotBudget.f_bound P w pub s (A pub) qF (hf pub)
      have D : ∀ pub, Within decapsCost (B pub) d := fun pub =>
        Figure5SlotBudget.d_bound P w pub s (A pub) d (hd pub)
      unfold Figure5SlotHybrid.gap
      rw [Figure5Profile.slot_restore,Figure5Profile.slot_restore]
      have b := Figure5Profile.signed_one p pr B g f d G F D (fun _ => a) (fun _ => nn) cap
      rw [UCCAAverage.expect_const _ (real_keys p pr) a] at b
      exact b
    _ = _ := by simp only [g,f,Finset.sum_add_distrib,Finset.sum_const,Finset.card_univ,Fintype.card_fin,nsmul_eq_mul]

/-- One receiver and arbitrary challenge scheduling in the shared ideal
expansion model, with the source's full set of genuine decapsulation queries.
Only the other c−1 slots increase the public hash budgets. -/
theorem one_ideal_indCCA (p : Profile) (base : Primitives) (c : ℕ) (A : Table p → Attacker p 1)
    (qG qF d : ℕ) (hg : ∀ T pub, Within gCost (A T pub) qG)
    (hf : ∀ T pub, Within fCost (A T pub) qF) (hd : ∀ T pub, Within decapsCost (A T pub) d)
    (ok : game (tableLaw p) p (primitives p base) 1 c A none = 0) :
    let g := qG+(c-1)
    let f := qF+(c-1)
    advantage (game (tableLaw p) p (primitives p base) 1 c A) ok ≤
      (∑ s : Fin c, Figure5MixtureList.advantage (tableLaw p) p (primitives p base) g
        (fun T => slotList p (primitives p base T) c (A T) s)) +
      (c:ℝ)*spreadCorrection p g f d (table4 p) (seedMass p) +
      (if c=0 ∨ d=0 then 0 else 1/(2:ℝ)^exceptionBits p) := by
  let L := fun (T : Table p) (_ : Fin 1) => slotList p (primitives p base T) c (A T)
  have bound := ideal_indCCA_of p base 1 c A L (qG+(c-1)) (qF+(c-1)) d ok (by
    intro T legal a nn risk
    simpa only [L,Fin.sum_univ_one,Nat.one_mul] using
      one_fixed p (primitives p base T) c (A T) qG qF d (hg T) (hf T) (hd T) legal a nn risk)
  simpa only [L,Fin.sum_univ_one,Nat.one_mul] using bound

end
end Frodo.Security.Figure5Expansion
