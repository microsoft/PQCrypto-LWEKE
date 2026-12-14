import SecurityProofs.GHSFrodo.FreshOracle
import SecurityProofs.GHSFrodo.SeedSetup
import SecurityProofs.GHSFrodo.SeedGame

/-! Comparing the complete seeded and fresh right branches of the PKE
test. The average is over one shared expansion table. The circuit
hypothesis applies after fixing the honest words but not the seed indices. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE
open DeferredSampling (mean)
open scoped Classical
noncomputable section
set_option synthInstance.maxSize 3000
set_option maxHeartbeats 180000

/-- Two collision terms for disjoint tags and one coherent access term.
Q2 bounds the second moment of the number of expansion queries. -/
def seedCost (K L : Type) [Fintype K] [Fintype L] (u c : ℕ) (Q2 : ℝ) : ℝ :=
  ((u.choose 2 : ℝ) / Fintype.card K + ((u*c).choose 2 : ℝ) / Fintype.card L) +
    4*Q2*max ((u : ℝ) / Fintype.card K) (((u*c : ℕ) : ℝ) / Fintype.card L)

private theorem uniform_win {A : Type} [Fintype A] [Nonempty A] (f : A → PMF Bool) :
    Hybrid.win ((PMF.uniformOfFintype A).bind f) = mean (fun a => Hybrid.win (f a)) := by
  unfold Hybrid.win
  rw [PMF.bind_apply, tsum_fintype, ENNReal.toReal_sum]
  · simp only [ENNReal.toReal_mul, PMF.uniformOfFintype_apply, ENNReal.toReal_inv,
      ENNReal.toReal_natCast, ← Finset.mul_sum, mean, div_eq_inv_mul]
  · exact fun a _ => ENNReal.mul_ne_top (PMF.apply_ne_top _ _) (PMF.apply_ne_top _ _)

/-- The finite average is independent of the enumeration used for each
function space. In particular, slots have decidable equality even when
the abstract indices of the hidden-address lemma do not. -/
private theorem flexible_bridge {J I K L V : Type} [Fintype J] [Fintype I]
    [Fintype K] [Nonempty K] [Fintype L] [Nonempty L] [Fintype V] [Nonempty V]
    (F : (K ⊕ L → V) → (J ⊕ I → V) → ℝ) (Q2 : ℝ)
    (cost : ∀ v, Reprogram.Mixed (fun T => F T v) Q2) :
    ∀ (tab : Fintype (K ⊕ L → V)) (sd : Fintype ((J → K) × (I → L)))
    (tp : Fintype (J ⊕ I → V)), |@mean _ tab (fun T => @mean _ sd (fun s => F T (T ∘ SeedBounds.address s))) -
      @mean _ tab (fun T => @mean _ tp (F T))| ≤
      (((Fintype.card J).choose 2 : ℝ) / Fintype.card K +
       ((Fintype.card I).choose 2 : ℝ) / Fintype.card L) +
       4*Q2*max ((Fintype.card J : ℝ) / Fintype.card K)
                       ((Fintype.card I : ℝ) / Fintype.card L) := by
  let a : Fintype (K ⊕ L → V) := inferInstance
  let b : Fintype ((J → K) × (I → L)) := inferInstance
  let t : Fintype (J ⊕ I → V) := inferInstance
  intro tab sd tp
  rw [Subsingleton.elim tab a, Subsingleton.elim sd b, Subsingleton.elim tp t]
  exact SeedGame.mixed_tagged_bridge F Q2 cost

variable {d n u c : ℕ} {W K L M Z : Type}
  [Fintype W] [Nonempty W] [Fintype K] [Nonempty K] [Fintype L] [Nonempty L]

/-- The marked branch averaged over the shared table differs from the
same tester on independent honest coins by at most the seed cost. -/
theorem short_to_fresh (sample : W → Residue d) (encode : M → Mat d 8 8)
    (choose : Table W K L n → Select d n u c M Z) (guess : Table W K L n → Read d n u c Z)
    (Q2 : ℝ)
    (cost : ∀ v, Reprogram.Mixed
      (fun T => Hybrid.win (fixedTape sample encode (choose T) (guess T) v)) Q2) :
    |mean (fun T => Hybrid.win (oracleBranch ((shortKeys sample T u).map (fun ks i => (ks i).1))
       (shortEnc sample encode T) (choose T) (guess T) true)) -
     mean (fun T => Hybrid.win (oracleBranch (publicBatch ((PMF.uniformOfFintype W).map sample) n u)
       (encrypt sample encode) (choose T) (guess T) true))| ≤ seedCost K L u c Q2 := by
  simp only [seeded_oracle, fresh_oracle, uniform_win]
  have h := flexible_bridge (J := Fin u) (I := Slots u c) (K := K)
    (L := L) (V := Cell W n)
    (fun T v => Hybrid.win (fixedTape sample encode (choose T) (guess T) v)) Q2 cost
    inferInstance inferInstance inferInstance
  simpa only [seedCost, Slots, Fintype.card_prod, Fintype.card_fin] using h

end
end Frodo.Security.GHSFrodo
