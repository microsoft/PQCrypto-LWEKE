import SecurityProofs.Quantum.MultiSource
import SecurityProofs.Quantum.Figure5.AdaptiveLooseMixture

/-! Disintegrate the genuine receiver keys and challenge randomness at one
chosen receiver. The one-user tester can sample all non-target key seeds. -/
namespace Frodo.Security.QuantumMultiCoins
open Frodo Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA Figure5MixtureSecurity
open QuantumMultiSource SHAKEMatrix Figure5Expansion
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub Figure5QuantumCPA.inputFinite
set_option linter.unusedSectionVars false
set_option maxHeartbeats 400000
set_option maxRecDepth 6500
variable {p : Profile} {u : ℕ}
open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private Figure5MeasuredCCA.avg_pair from SecurityProofs.Quantum.Figure5.MeasuredPublic

abbrev OtherCoins (p : Profile) (j : Fin u) := {i : Fin u // i≠j} → KeyCoins p
abbrev ChallengeCoins (p : Profile) := Field p × Salt p × Field p

def fill {V : Type} (j : Fin u) (os : {i : Fin u // i≠j} → V) (v : V) (i : Fin u) :=
  if h : i=j then v else os ⟨i,h⟩

@[simp] theorem fill_self {V : Type} (j : Fin u) (os : {i : Fin u // i≠j} → V) (v : V) :
    fill j os v j=v := by simp [fill]

@[simp] theorem fill_other {V : Type} (j : Fin u) (os : {i : Fin u // i≠j} → V) (v : V) (i : Fin u) (h : i≠j) :
    fill j os v i=os ⟨i,h⟩ := by simp [fill,h]

def fillEquiv (j : Fin u) (V : Type) : (({i : Fin u // i≠j} → V) × V) ≃ (Fin u → V) where
  toFun x := fill j x.1 x.2
  invFun ks := (fun i => ks i.1,ks j)
  left_inv := by rintro ⟨os,v⟩; simp; funext i;exact fill_other _ _ _ _ i.property
  right_inv ks := by funext i;by_cases eq : i=j <;> simp [fill,eq]

def targetKey (c : Figure5MeasuredCCA.Coins p) : KeyCoins p := (c.1,c.2.1,c.2.2.1)
def targetChallenge (c : Figure5MeasuredCCA.Coins p) : ChallengeCoins p := c.2.2.2

def coinEquiv (p : Profile) : (KeyCoins p × ChallengeCoins p) ≃ Figure5MeasuredCCA.Coins p where
  toFun := fun ⟨⟨r,z,k⟩,msd⟩ => (r,z,k,msd)
  invFun c := (targetKey c,targetChallenge c)
  left_inv _ := rfl
  right_inv _ := rfl

theorem flat_via {X Y : Type} [Fintype X] [Fintype Y] [Nonempty X] [Nonempty Y] (e : X ≃ Y) (f : Y→ℝ) :
    mean (flat Y) f=mean (flat X) (fun x => f (e x)) := by
  rw [←flat_equiv e];simp only [PMF.map,Figure5QuantumCPA.mean_bind,Figure5QuantumCPA.mean_pure,Function.comp_apply]

theorem split_keys {V : Type} [Fintype V] [Nonempty V] (j : Fin u) (f : (Fin u → V) → ℝ) :
    mean (flat (Fin u → V)) f = mean (flat ({i : Fin u // i≠j} → V)) (fun os => mean (flat V) (fun v => f (fill j os v))) := by
  rw [flat_via (fillEquiv j V) f,Figure5MeasuredCCA.avg_pair];rfl

theorem split_challenge (f : Figure5MeasuredCCA.Coins p→ℝ) : mean (flat (Figure5MeasuredCCA.Coins p)) f =
    mean (flat (KeyCoins p)) (fun k => mean (flat (ChallengeCoins p)) (fun m => f (coinEquiv p (k,m)))) := by
  rw [flat_via (coinEquiv p) f,Figure5MeasuredCCA.avg_pair]

theorem reindex (j : Fin u) (f : OtherCoins p j → KeyCoins p → Table p → Figure5QuantumCPA.Raw p → ChallengeCoins p → ℝ) :
    mean (flat (Fin u → KeyCoins p)) (fun ks => mean (tableLaw p) (fun T => mean (flat (Figure5QuantumCPA.Raw p)) (fun raw =>
      mean (flat (ChallengeCoins p)) (f (fun i => ks i.1) (ks j) T raw)))) =
    mean (flat (OtherCoins p j)) (fun os => mean (tableLaw p) (fun T => mean (flat (Figure5MeasuredCCA.Coins p)) (fun c =>
      mean (flat (Figure5QuantumCPA.Raw p)) (fun raw => f os (targetKey c) T raw (targetChallenge c))))) := by
  rw [split_keys j]
  apply congrArg (mean (flat (OtherCoins p j)));funext os
  simp only [fill_self,fill_other _ _ _ _ (Subtype.property _)]
  rw [mean_switch (flat (KeyCoins p)) (tableLaw p)]
  apply congrArg (mean (tableLaw p));funext T
  rw [split_challenge]
  apply congrArg (mean (flat (KeyCoins p)));funext k
  have restore : (fun i : {i : Fin u // i≠j} => fill j os k i.1)=os := funext (fun i => fill_other j os k i.1 i.2)
  rw [restore]
  exact mean_switch (flat (Figure5QuantumCPA.Raw p)) (flat (ChallengeCoins p)) (fun raw m => f os k T raw m)

variable {Z : Type} [Fintype Z]

def slotCode (pr : Ietf.Primitives) (A : Controller p Z u) (j : Fin u) (s : Fin cap) (os : OtherCoins p j)
    (pk : Pub p) : OracleComp (Source p Z 1) Bool :=
  QuantumSlotHybrid.localSlot (scheme pr) j s (fun i h => key pr (os ⟨i,h⟩)) pk A

def slotInput (pr : Ietf.Primitives) (ψ : (Fin u → Pub p) → QuantumPuncture.State Z) (j : Fin u)
    (os : OtherCoins p j) (pk : Pub p) := ψ (fill j (fun i => (key pr (os i)).1) pk)

theorem all_keys (pr : Ietf.Primitives) (ks : Fin u → KeyCoins p) (j : Fin u) :
    fill j (fun i => (key pr (ks i.1)).1) (key pr (ks j)).1 = (fun i => (key pr (ks i)).1) := by
  funext i;by_cases h : i=j <;> simp [fill,h]

end
end Frodo.Security.QuantumMultiCoins
