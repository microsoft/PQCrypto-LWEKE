import SecurityProofs.Classical.Figure5.CoeffHybridBudget
import SecurityProofs.Classical.Figure5.CoeffHybridLayout

/-! A public-coefficient adversary can choose a target user and challenge
slot without access to the coefficient table. Freezing any table recovers
the original pair reduction as an equality of open oracle programs. -/
namespace Frodo.Security.Figure5CoeffHybrid
open Frodo Ietf Games OracleComp OracleSpec USimulation AdaptiveNoise Figure5Profile
open Figure5UserHybrid (ask)
open Figure5CoeffSim (freeze rowCost gCost fCost dCost)
open Figure5CoeffHybridLayout (Ext Intf pack unpack outerCost)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5Profile.bytesSampler
set_option maxHeartbeats 1200000

abbrev Att (p : Profile) (u : ℕ) := (Fin u → Pub p) → OracleComp (Ext p u) Bool

def pair (p : Profile) (base : Primitives) (cap : ℕ) (A : Att p u) (j : Fin u) (s : Fin cap) :
    Att p 1 := fun pub =>
  let P := Figure5CoeffKEM.K p base
  unpack p (Figure5SlotHybrid.reduction P cap s
    (Figure5UserHybrid.reduction P cap j (fun pk => pack p (A pk))) pub)

theorem fixed_pair (p : Profile) (base : Primitives) (T : NoiseTape.Tables p) (cap : ℕ) (A : Att p u)
    (j : Fin u) (s : Fin cap) (pub : Fin 1 → Pub p) :
    freeze T (pair p base cap A j s pub) =
      Figure5SlotHybrid.reduction (saltedFO (Figure5CoeffPKE.frozen p base T) (wire p)) cap s
        (Figure5UserHybrid.reduction (saltedFO (Figure5CoeffPKE.frozen p base T) (wire p)) cap j
          (fun pk => freeze T (A pk))) pub := by
  simp only [pair,Figure5CoeffHybridLayout.freeze_unpack,Figure5SlotHybrid.reduction,
    Figure5CoeffHybridMap.slot_law,Figure5CoeffHybridMap.user_law,Figure5CoeffHybridLayout.source_pack,Figure5CoeffHybridLayout.project_eq]

private def cost (k e g f d : ℕ) : (ℕ ⊕ (HashIndex ⊕ Domain)) ⊕ (Unit ⊕ Unit) → ℕ
  | .inl i => Figure5CoeffKEM.weight k e g f i
  | .inr (.inl ()) => 0
  | .inr (.inr ()) => d

private theorem decCost_eq : outerCost Figure5UserBudget.countDecaps = dCost := by
  funext i
  rcases i with ((n|i)|(⟨⟩|⟨⟩))|d <;> rfl

private theorem weighted (p : Profile) (base : Primitives) (cap : ℕ) (A : Att p u) (j : Fin u) (s : Fin cap)
    (k e g f d q qD : ℕ)
    (h : ∀ pk, Within (outerCost (cost k e g f d)) (A pk) q)
    (hd : ∀ pk, Within dCost (A pk) qD) (pub : Fin 1 → Pub p) :
    Within (outerCost (cost k e g f d)) (pair p base cap A j s pub)
      (q + k*(u-1) + (g+f+e)*(u*cap-1) + (g+2*f+e)*qD) := by
  apply Figure5CoeffHybridLayout.budget_unpack
  apply Figure5CoeffHybridBudget.pair_budget (Figure5CoeffKEM.K p base) cap (fun pk => pack p (A pk)) j s
      (cost k e g f d) k (g+f+e) (g+2*f+e) q qD (fun _ => rfl) rfl
  · exact Figure5CoeffKEM.keygen_budget p base k e g f
  · exact fun pk => Figure5CoeffKEM.encaps_budget p base pk k e g f
  · exact fun sk ct => Figure5CoeffKEM.decaps_budget p base sk ct k e g f
  · exact fun pk => Figure5CoeffHybridLayout.budget_pack p _ _ q (h pk)
  · intro pk
    apply Figure5CoeffHybridLayout.budget_pack
    rw [decCost_eq]
    exact hd pk

private theorem row_cost (k e : ℕ) : outerCost (cost k e 0 0 0) = rowCost k e := by
  funext i
  rcases i with ((n|i)|(⟨⟩|⟨⟩))|d
  all_goals first | rfl | cases i <;> rfl | cases d <;> rfl

private theorem g_cost : outerCost (cost 0 0 1 0 0) = gCost := by
  funext i
  rcases i with ((n|i)|(⟨⟩|⟨⟩))|d
  all_goals first | rfl | cases i <;> rfl | cases d <;> rfl

private theorem f_cost : outerCost (cost 0 0 0 1 0) = fCost := by
  funext i
  rcases i with ((n|i)|(⟨⟩|⟨⟩))|d
  all_goals first | rfl | cases i <;> rfl | cases d <;> rfl

private theorem d_cost : outerCost (cost 0 0 0 0 1) = dCost := by
  funext i
  rcases i with ((n|i)|(⟨⟩|⟨⟩))|d
  all_goals first | rfl | cases i <;> rfl | cases d <;> rfl

theorem row_bound (p : Profile) (base : Primitives) (cap : ℕ) (A : Att p u) (j : Fin u) (s : Fin cap)
    (k e q qD : ℕ) (h : ∀ pk, Within (rowCost k e) (A pk) q)
    (hd : ∀ pk, Within dCost (A pk) qD) (pub : Fin 1 → Pub p) :
    Within (rowCost k e) (pair p base cap A j s pub) (q + k*(u-1) + e*(u*cap-1) + e*qD) := by
  simpa [row_cost] using weighted p base cap A j s k e 0 0 0 q qD (row_cost k e ▸ h) hd pub

theorem g_bound (p : Profile) (base : Primitives) (cap : ℕ) (A : Att p u) (j : Fin u) (s : Fin cap)
    (qG qD : ℕ) (h : ∀ pk, Within gCost (A pk) qG) (hd : ∀ pk, Within dCost (A pk) qD)
    (pub : Fin 1 → Pub p) :
    Within gCost (pair p base cap A j s pub) (qG+(u*cap-1)+qD) := by
  simpa [g_cost] using weighted p base cap A j s 0 0 1 0 0 qG qD (g_cost ▸ h) hd pub

theorem f_bound (p : Profile) (base : Primitives) (cap : ℕ) (A : Att p u) (j : Fin u) (s : Fin cap)
    (qF qD : ℕ) (h : ∀ pk, Within fCost (A pk) qF) (hd : ∀ pk, Within dCost (A pk) qD)
    (pub : Fin 1 → Pub p) :
    Within fCost (pair p base cap A j s pub) (qF+(u*cap-1)+2*qD) := by
  simpa [f_cost] using weighted p base cap A j s 0 0 0 1 0 qF qD (f_cost ▸ h) hd pub

theorem d_bound (p : Profile) (base : Primitives) (cap : ℕ) (A : Att p u) (j : Fin u) (s : Fin cap)
    (qD : ℕ) (hd : ∀ pk, Within dCost (A pk) qD) (pub : Fin 1 → Pub p) :
    Within dCost (pair p base cap A j s pub) qD := by
  simpa [d_cost] using weighted p base cap A j s 0 0 0 0 1 qD qD (d_cost ▸ hd) hd pub

end
end Frodo.Security.Figure5CoeffHybrid
