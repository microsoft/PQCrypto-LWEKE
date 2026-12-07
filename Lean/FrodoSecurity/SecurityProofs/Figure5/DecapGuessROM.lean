import SecurityProofs.Figure5.DecapPatch
import Batteries.Tactic.OpenPrivate

/-! Average one shared Figure 5 random oracle over four independent finite
tables. The two G₂ output components have separate tables, so an honest
prekey can be resampled while preserving every encryption coin. -/
namespace Frodo.Security.Figure5DecapGuessROM
open Games OracleSpec OracleComp SimOracle DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {D R K SS X : Type}
abbrev Bits := List Bool
private abbrev H (D R K SS : Type) := hashSpec D R K SS

variable [Fintype D] [Fintype R] [Fintype K] [Fintype SS] [Nonempty D] [Nonempty R] [Nonempty K] [Nonempty SS]
  [SelectableType D] [SelectableType (R × K)] [SelectableType SS]

private instance rout (i : HashIndex) : Fintype ((H D R K SS).range i) := by
  cases i <;> dsimp [H,hashSpec,OracleSpec.range] <;> infer_instance
private instance rn (i : HashIndex) : Nonempty ((H D R K SS).range i) := by
  cases i <;> dsimp [H,hashSpec,OracleSpec.range] <;> infer_instance

open private ROMExt.reachable ROMExt.covered ROMExt.covered_mean from SecurityProofs.Shared.ROMExt

/-- This support covers every branch, independently of public replies. -/
def support (p : PublicComp (H D R K SS) X) : Finset Bits :=
  ROMExt.reachable p.run .G₁ ∪ ROMExt.reachable p.run .G₂ ∪ ROMExt.reachable p.run .F

private def cover (s : Finset Bits) : ROMExt.Cover (H D R K SS)
  | .G₁ => s | .G₂ => s | .F => s
private abbrev Small (s : Finset Bits) (D R K SS : Type) :=
  JointROM.Tables (ROMExt.restricted (cover (D:=D) (R:=R) (K:=K) (SS:=SS) s))
private abbrev Four (s : Finset Bits) (D R K SS : Type) :=
  (s → D) × (s → R) × (s → K) × (s → SS)

private def join (s : Finset Bits) (t : Four s D R K SS) : Small s D R K SS
  | .G₁,x => t.1 x
  | .G₂,x => (t.2.1 x,t.2.2.1 x)
  | .F,x => t.2.2.2 x

private def splitEquiv (s : Finset Bits) : Four s D R K SS ≃ Small s D R K SS where
  toFun := join s
  invFun t := (t .G₁,fun x => (t .G₂ x).1,fun x => (t .G₂ x).2,t .F)
  left_inv _ := rfl
  right_inv t := by funext i x; cases i <;> rfl

private def asTables (t : JointROM.Tables (H D R K SS)) : Tables D R K SS :=
  ⟨t .G₁,t .G₂,t .F⟩

/-- Extend each finite table to raw bitstrings. Outside the chosen finite
set the values can be arbitrary. -/
def assemble (s : Finset Bits) (d : s → D) (r : s → R) (k : s → K) (f : s → SS) : Tables D R K SS :=
  asTables (ROMExt.complete (cover s) ∅ (join s (d,r,k,f)))

theorem entry₁ (s : Finset Bits) (d : s → D) (r : s → R) (k : s → K) (f : s → SS) (i : s) :
    (assemble s d r k f).G₁ i = d i := by
  simp [assemble,asTables,ROMExt.complete,cover,join,i.property] <;> rfl

theorem entry₂ (s : Finset Bits) (d : s → D) (r : s → R) (k : s → K) (f : s → SS) (i : s) :
    (assemble s d r k f).G₂ i = (r i,k i) := by
  simp [assemble,asTables,ROMExt.complete,cover,join,i.property] <;> rfl

theorem entryF (s : Finset Bits) (d : s → D) (r : s → R) (k : s → K) (f : s → SS) (i : s) :
    (assemble s d r k f).F i = f i := by
  simp [assemble,asTables,ROMExt.complete,cover,join,i.property] <;> rfl

theorem update₂ (s : Finset Bits) (d : s → D) (r : s → R) (k : s → K) (f : s → SS) (i : s) (v : K) :
    assemble s d r (Function.update k i v) f =
      { assemble s d r k f with G₂ := Function.update (assemble s d r k f).G₂ i.1 (r i,v) } := by
  apply congrArg (fun x : Bits → R × K => Tables.mk (assemble s d r k f).G₁ x (assemble s d r k f).F)
  change (assemble s d r (Function.update k i v) f).G₂ = Function.update (assemble s d r k f).G₂ i.val (r i,v)
  funext x
  by_cases h : x=i.1
  · subst x; rw [Function.update_self,entry₂,Function.update_self]
  · rw [Function.update_of_ne h]
    by_cases hs : x ∈ s
    · exact (entry₂ s d r _ f ⟨x,hs⟩).trans (by
        rw [Function.update_of_ne (show (⟨x,hs⟩ : s) ≠ i from fun e => h (congrArg Subtype.val e))]
        exact (entry₂ s d r k f ⟨x,hs⟩).symm)
    · simp [assemble,asTables,ROMExt.complete,cover,join,hs]

theorem updateF (s : Finset Bits) (d : s → D) (r : s → R) (k : s → K) (f : s → SS) (i : s) (v : SS) :
    assemble s d r k (Function.update f i v) =
      { assemble s d r k f with F := Function.update (assemble s d r k f).F i.1 v } := by
  apply congrArg (fun x : Bits → SS => Tables.mk (assemble s d r k f).G₁ (assemble s d r k f).G₂ x)
  change (assemble s d r k (Function.update f i v)).F = Function.update (assemble s d r k f).F i.val v
  funext x
  by_cases h : x=i.1
  · subst x; rw [Function.update_self,entryF,Function.update_self]
  · rw [Function.update_of_ne h]
    by_cases hs : x ∈ s
    · exact (entryF s d r k _ ⟨x,hs⟩).trans (by
        rw [Function.update_of_ne (show (⟨x,hs⟩ : s) ≠ i from fun e => h (congrArg Subtype.val e))]
        exact (entryF s d r k f ⟨x,hs⟩).symm)
    · simp [assemble,asTables,ROMExt.complete,cover,join,hs]

private theorem atTable (t : JointROM.Tables (H D R K SS)) (p : PublicComp (H D R K SS) X) :
    JointROM.fixed t p = fixedTable (asTables t) p := by
  apply congrArg (fun impl => simulateQ impl p)
  apply QueryImpl.ext
  funext β q
  obtain ⟨i,x⟩ := q
  rcases i with i|i
  · rfl
  · cases i <;> rfl

private theorem relabel {A B : Type} [Fintype A] [Fintype B] (e : A ≃ B) (g : B → ℝ) :
    mean g = mean (fun x => g (e x)) := by
  unfold mean
  rw [e.sum_comp,Fintype.card_congr e]

/-- One cover can be enlarged with arbitrary additional rows and shared
between different public programs. Every program output uses the very same
distribution of four tables. -/
theorem average (p : PublicComp (H D R K SS) X) (s : Finset Bits) (hp : support p ⊆ s) (x : X) :
    (probOutput (runROM p) x).toReal =
      mean (fun d : s → D => mean (fun r : s → R => mean (fun k : s → K => mean (fun f : s → SS =>
        (probOutput (fixedTable (assemble s d r k f) p) x).toReal)))) := by
  have cov : ROMExt.covered (cover s) p := by
    intro i a ha
    cases i with
    | G₁ => exact hp (Finset.mem_union_left _ (Finset.mem_union_left _ ha))
    | G₂ => exact hp (Finset.mem_union_left _ (Finset.mem_union_right _ ha))
    | F => exact hp (Finset.mem_union_right _ ha)
  have eq := ROMExt.covered_mean p (cover s) cov ∅ x
  change (probOutput (JointROM.close ∅ p) x).toReal = _
  apply eq.trans
  let score := fun t : Small s D R K SS =>
    (probOutput (JointROM.fixed (ROMExt.complete (cover s) ∅ t) p) x).toReal
  change mean score = _
  rw [relabel (splitEquiv s) score,mean_prod]
  apply congrArg mean; funext d
  rw [mean_prod]
  apply congrArg mean; funext r
  rw [mean_prod]
  apply congrArg mean; funext k
  apply congrArg mean; funext f
  exact congrArg (fun q => (probOutput q x).toReal) (atTable _ p)

open private DeferredSampling.resample from SecurityProofs.Shared.DeferredSampling in
theorem refresh {I Y : Type} [Fintype I] [DecidableEq I] [Fintype Y] [Nonempty Y]
    (j : I) (q : (I → Y) → ℝ) :
    mean q = mean (fun t : I → Y => mean (fun v : Y => q (Function.update t j v))) := by
  have e := DeferredSampling.resample j (fun t _ => q t)
  exact e.trans (mean_comm _)

/-- Resample the prekey in a fixed G₂ row and the F value at a row chosen
from that new prekey. Both old table cells and both new values can be
averaged independently. The coins table remains fixed. -/
theorem randomize (s : Finset Bits) (j : s) (fn : K → s) (d : s → D) (r : s → R)
    (score : Tables D R K SS → ℝ) :
    mean (fun k : s → K => mean (fun f : s → SS => score (assemble s d r k f))) =
      mean (fun k : s → K => mean (fun f : s → SS => mean (fun v : K => mean (fun y : SS =>
        score (assemble s d r (Function.update k j v) (Function.update f (fn v) y)))))) := by
  rw [refresh j (fun k => mean (fun f : s → SS => score (assemble s d r k f)))]
  apply congrArg mean; funext k
  rw [mean_comm (fun (f : s → SS) (v : K) => mean (fun y : SS =>
    score (assemble s d r (Function.update k j v) (Function.update f (fn v) y))))]
  apply congrArg mean; funext v
  exact refresh (fn v) (fun f => score (assemble s d r (Function.update k j v) f))

end
end Frodo.Security.Figure5DecapGuessROM
