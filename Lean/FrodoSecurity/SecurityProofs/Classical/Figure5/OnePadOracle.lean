import SecurityProofs.PKE.Theorem3ProgrammedList
import SecurityProofs.PKE.Theorem3PaddedList
import SecurityProofs.Classical.Figure5.FreshHideCore
import SecurityProofs.Classical.Figure5.GatedGenCCA

/-! Close a failed coefficient-oracle execution with the empty list and
pad its public list to constant size. All oracle calls precede this
deterministic operation. -/
namespace Frodo.Security.Figure5OnePadOracle
open Frodo Ietf Algebraic AdaptiveNoise Figure5Profile OracleComp
open Figure5CoeffRecovery (ListProg)
open Figure5FreshMatrixOracle (Table auxiliaryLaw withOracle)
open Figure5FreshMatrix (atSeed retainSeed)
open Figure5FreshGenIND (participant)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
open private Figure5FreshPKE.repair_eval from SecurityProofs.Figure5.FreshPKEGame
open private Theorem3PaddedList.bind_le from SecurityProofs.PKE.Theorem3PaddedList

def padded (p : Profile) (g : ℕ) (B : ListProg p) : ListProg p :=
  fun pk c => do
    let xs ← Figure5FreshHide.repair [] (B pk c)
    pure (Theorem3PaddedList.padList g xs)

/-- For every nonnegative integer weight on queries the new list computation
preserves the original path bound, including paths ending in an abort. -/
theorem budget (p : Profile) (g : ℕ) (B : ListProg p) (pk : Pub p) (c : Figure5Profile.Body p)
    (w : _ → ℕ) (n : ℕ) (h : USimulation.Within w (B pk c) n) :
    USimulation.Within w (padded p g B pk c) n :=
  USimulation.Within.bind (m:=0) (Figure5FreshHide.repair_budget w [] (B pk c) n h) (fun _ => trivial)

theorem law (p : Profile) (μ : PMF ℤ) (g : ℕ) (B : ListProg p) (pk : Pub p) (c : Figure5Profile.Body p) :
    game (profileSeed p) (slots p.n) μ (padded p g B pk c) =
      (game (profileSeed p) (slots p.n) μ (B pk c)).map
        (fun xs => some (Theorem3PaddedList.padList g (xs.getD []))) := by
  simp only [← NoiseFull.profile_game,PMF.map_bind,padded,NoiseTape.fixed_bind,Figure5FreshHide.fixed_repair]
  apply congrArg (NoiseFull.profileLaw p μ).bind
  funext T
  exact Figure5FreshPKE.repair_eval [] (fun xs => (Theorem3PaddedList.padList g xs)) _

/-- The list program only sees the decoded public table, key and ciphertext. -/
def lists (p : Profile) (μ : PMF ℤ) (D : PMF (SHAKEMatrix.Seed × Table p)) (B : Table p → ListProg p) :
    Theorem3ListRecovery.Lists p.d p.n (Field p) :=
  fun a pk c => D.bind fun z =>
    (game (profileSeed p) (slots p.n) μ
      (B (Function.update z.2 z.1 a) ⟨SeededEncryption.bytesEquiv 16 z.1,pk⟩ c)).map (·.getD [])

theorem branch_eq (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : Table p → ListProg p)
    (D : PMF (SHAKEMatrix.Seed × Table p)) (b : Bool) :
    let A := retainSeed D (withOracle p (participant p μ g (fun G => padded p g (B G))))
    let L := Theorem3PaddedList.extend g (lists p μ D B)
    Theorem3Direct.guess A (AlgebraicIetf.ops p base).encode b =
      Theorem3Direct.guess (Theorem3ListRecovery.tester (M:=Field p) (Vector.replicate p.secBytes 0) g L)
        (AlgebraicIetf.ops p base).encode b := by
  dsimp only
  funext X rs
  simp only [Theorem3Direct.guess,participant,retainSeed,withOracle,atSeed,Figure5FreshPKE.tester,
    Theorem3ListRecovery.tester,Theorem3PaddedList.extend,lists,law,PMF.bind_bind,PMF.bind_map,PMF.map_bind,
    PMF.map_comp,Function.comp_def,Option.getD_some]
  rw [PMF.bind_comm D]
  apply congrArg (PMF.uniformOfFintype (Field p)).bind; funext m
  apply congrArg D.bind; funext z
  congr 1; funext xs
  by_cases hit : m ∈ (Theorem3PaddedList.padList g (xs.getD [])).take g <;> simp [hit]

open private Figure5FreshGenIND.bit_mass from SecurityProofs.Classical.Figure5.FreshGenIND

theorem true_le (p : Profile) (base : Primitives) (μ : PMF ℤ) (g : ℕ) (B : ListProg p) :
    ((Figure5FreshPKE.freshBranch p base μ g B true) (some true)).toReal ≤
      ((Figure5FreshPKE.freshBranch p base μ g (padded p g B) true) (some true)).toReal := by
  simp only [Figure5FreshPKE.fresh_eq_ind,Figure5FreshGenIND.bit_mass]
  apply Theorem3PaddedList.bind_le; intro key
  apply Theorem3PaddedList.bind_le; intro t
  apply Theorem3PaddedList.bind_le; intro c
  simp only [Figure5FreshPKE.tester,law,PMF.map_comp,Function.comp_def,Option.getD_some]
  apply Theorem3PaddedList.bind_le; intro xs
  by_cases hit : t.2.2.2 ∈ (xs.getD []).take g
  · simp [Hybrid.win,hit,Theorem3PaddedList.contains g (xs.getD []) t.2.2.2 hit]
  · simp [Hybrid.win,hit,PMF.pure_apply]

end
end Frodo.Security.Figure5OnePadOracle
