import SecurityProofs.Classical.Figure5.CoeffList
import SecurityProofs.Classical.Figure5.CoeffSim

/-! The one-challenge Figure 5 list tester. The decapsulation simulator
uses the same coefficient oracle as the source and the recovery challenge. -/
namespace Frodo.Security.Figure5CoeffList
open Frodo Frodo.Ietf Games OracleComp OracleSpec Figure5Profile AdaptiveNoise USimulation
open Figure5CoeffSim (Observer freeze rowCost gCost dCost)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5Profile.bytesSampler

def simList (p : Profile) (base : Primitives) (A : Observer p) (pk : Pub p) (c : Body p) :
    OracleComp (profileOracle p) (List (Field p)) :=
  list p (Figure5CoeffSim.observer p base A) pk c

theorem fixed_simList (p : Profile) (base : Primitives) (T : NoiseTape.Tables p)
    (A : Observer p) (pk : Pub p) (c : Body p) :
    NoiseTape.fixed T (simList p base A pk c) =
      Figure5SimReveal.list (wire p) (Figure5Wire.decodeField p.secBytes)
        (Figure5SimDec.observer (Figure5CoeffPKE.frozen p base T) (wire p)
          (Figure5Wire.decodeField p.secBytes) (fun pk ct z => freeze T (A pk ct z))) pk c := by
  simp only [simList, fixed_list, Figure5CoeffSim.fixed_observer]

theorem fixed_simList_raw (p : Profile) (base : Primitives) (raw : Figure5Expansion.Table p)
    (A : Observer p) (pk : Pub p) (c : Body p) :
    let T := fun d s => readSlots p d (raw d s)
    NoiseTape.fixed T (simList p base A pk c) =
      Figure5Profile.simList p (Figure5Expansion.primitives p base raw)
        (fun pk ct z => freeze T (A pk ct z)) pk c := by
  dsimp only
  rw [fixed_simList, Figure5CoeffPKE.frozen_raw]
  rfl

/-- Each decapsulation examines at most `g` recorded G₂ entries. Each
examination can read an encryption expansion row of weight `e`. -/
theorem simList_budget (p : Profile) (base : Primitives) (A : Observer p) (pk : Pub p) (c : Body p)
    (k e q g decap : ℕ) (hnoise : ∀ ct z, Within (rowCost k e) (A pk ct z) q)
    (hg : ∀ ct z, Within gCost (A pk ct z) g) (hd : ∀ ct z, Within dCost (A pk ct z) decap) :
    Within (NoiseTape.weight k e) (simList p base A pk c) (q + decap*g*e) :=
  list_budget p _ pk c k e _ fun fb d s z =>
    Figure5CoeffSim.observer_budget p base A pk fb d (c,s) z k e q g decap
      (hnoise _ _) (hg _ _) (hd _ _)

end
end Frodo.Security.Figure5CoeffList
