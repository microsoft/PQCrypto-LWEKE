import SecurityProofs.AppendixC.NoiseFullProduct
import SecurityProofs.PKE.LWEBridge

/-! Coordinate changes between one fresh expansion block and the eight
independent key columns or encryption rows used by the normal-form LWE hybrids. -/
namespace Frodo.Security.Figure5FreshMatrix
open Frodo Algebraic AdaptiveNoise SampleBudget
open scoped Classical BigOperators ENNReal
noncomputable section
open private PKE.keyCoins PKE.encCoins from SecurityProofs.PKE.Theorem3

def colCoins {X : Type} (n : ℕ) :
    (KeySlot n → X) ≃ (Fin 8 → (Fin n → X) × (Fin n → X)) where
  toFun t j := (fun i => t (keyS i j), fun i => t (keyE i j))
  invFun t := fun | .inl (i,j) => (t j).1 i | .inr (i,j) => (t j).2 i
  left_inv t := by funext x; rcases x with ⟨i,j⟩|⟨i,j⟩ <;> rfl
  right_inv _ := rfl

def rowCoins {X : Type} (n : ℕ) :
    (EncSlot n → X) ≃ (Fin 8 → (Fin n → X) × (Fin n → X) × (Fin 8 → X)) where
  toFun t i := (fun j => t (encS' i j), fun j => t (encE' i j), fun j => t (encE'' i j))
  invFun t := fun | .inl (i,j) => (t i).1 j | .inr (.inl (i,j)) => (t i).2.1 j
                  | .inr (.inr (i,j)) => (t i).2.2 j
  left_inv t := by funext x; rcases x with ⟨i,j⟩|(⟨i,j⟩|⟨i,j⟩) <;> rfl
  right_inv _ := rfl

theorem block_map {D X Y : Type} (slot : D → Type) [∀ d, Fintype (slot d)] (μ : PMF X) (f : X → Y) (d : D) :
    (NoiseFull.blockLaw slot μ d).map (fun t i => f (t i)) = NoiseFull.blockLaw slot (μ.map f) d := by
  unfold NoiseFull.blockLaw
  rw [←Hybrid.inds_map (Fintype.card (slot d)) (fun _ => μ) (fun _ => f)]
  simp only [PMF.map_comp]; rfl

private theorem key_atom (μ : PMF (Residue d)) (n : ℕ) (x : PKE.Vec d n × PKE.Vec d n) :
    PKE.keyCoins μ n x = (∏ i, μ (x.1 i)) * ∏ i, μ (x.2 i) := by
  change PMFLaws.independent (PKE.noiseVec μ n) (PKE.noiseVec μ n) x = _
  rw [PMFLaws.independent_apply]; simp only [PKE.noiseVec,Hybrid.inds_apply]

private theorem enc_atom (μ : PMF (Residue d)) (n : ℕ) (x : PKE.Vec d n × PKE.Vec d n × PKE.Vec d 8) :
    PKE.encCoins μ n x = (∏ i, μ (x.1 i)) * ((∏ i, μ (x.2.1 i)) * ∏ i, μ (x.2.2 i)) := by
  have eq : PKE.encCoins μ n = PMFLaws.independent (PKE.noiseVec μ n)
      (PMFLaws.independent (PKE.noiseVec μ n) (PKE.noiseVec μ 8)) := by
    simp only [PKE.encCoins,PMFLaws.independent,PMF.map_bind,PMF.map_comp]; rfl
  rw [eq,PMFLaws.independent_apply,PMFLaws.independent_apply]; simp only [PKE.noiseVec,Hybrid.inds_apply]

private theorem key_law (μ : PMF (Residue d)) (n : ℕ) :
    (NoiseFull.blockLaw (slots n) μ .key).map (colCoins n) = Hybrid.inds 8 (fun _ => PKE.keyCoins μ n) := by
  ext x
  rw [PMFLaws.map_equiv_apply,NoiseFull.blockLaw,typed_atom,Hybrid.inds_apply]
  simp only [key_atom,Finset.prod_mul_distrib]
  change (∏ i : KeySlot n, μ ((colCoins n).symm x i)) = _
  simp only [Fintype.prod_sum_type,Fintype.prod_prod_type]
  change (∏ i, ∏ j, μ ((x j).1 i)) * (∏ i, ∏ j, μ ((x j).2 i)) = _
  congr 1 <;> apply Finset.prod_comm

private theorem enc_law (μ : PMF (Residue d)) (n : ℕ) :
    (NoiseFull.blockLaw (slots n) μ .enc).map (rowCoins n) = Hybrid.inds 8 (fun _ => PKE.encCoins μ n) := by
  ext x
  rw [PMFLaws.map_equiv_apply,NoiseFull.blockLaw,typed_atom,Hybrid.inds_apply]
  simp only [enc_atom,Finset.prod_mul_distrib]
  change (∏ i : EncSlot n, μ ((rowCoins n).symm x i)) = _
  simp only [Fintype.prod_sum_type,Fintype.prod_prod_type]
  rfl

private local instance residueCommRing (d : ℕ) : CommRing (Residue d) :=
  Fin.instCommRing (2 ^ d)

def residueLaw (d : ℕ) (μ : PMF ℤ) : PMF (Residue d) := μ.map (fun x : ℤ => (x : Residue d))

theorem key_coins (n d : ℕ) (μ : PMF ℤ) :
    (NoiseFull.blockLaw (slots n) μ .key).map (fun t => colCoins n (fun i => (t i : Residue d))) =
      Hybrid.inds 8 (fun _ => PKE.keyCoins (residueLaw d μ) n) := by
  rw [← key_law (residueLaw d μ) n,residueLaw,← block_map (slots n) μ (fun x : ℤ => (x : Residue d)) _,PMF.map_comp]
  rfl

theorem enc_coins (n d : ℕ) (μ : PMF ℤ) :
    (NoiseFull.blockLaw (slots n) μ .enc).map (fun t => rowCoins n (fun i => (t i : Residue d))) =
      Hybrid.inds 8 (fun _ => PKE.encCoins (residueLaw d μ) n) := by
  rw [← enc_law (residueLaw d μ) n,residueLaw,← block_map (slots n) μ (fun x : ℤ => (x : Residue d)) _,PMF.map_comp]
  rfl

end
end Frodo.Security.Figure5FreshMatrix
