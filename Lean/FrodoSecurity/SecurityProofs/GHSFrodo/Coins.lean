import SecurityProofs.GHSFrodo.Model

/-! A concrete fresh-coin realization of the laws used in the GHS reduction.
The sampler takes one uniform word per coefficient. These are full random
tapes, so this module does not assert that expanding a short seed has the
same law. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE
noncomputable section

variable {d n : ℕ}

private theorem flat_pair {A B : Type} [Fintype A] [Nonempty A] [Fintype B] [Nonempty B] :
    PMF.uniformOfFintype (A × B) =
      (PMF.uniformOfFintype A).bind fun a => (PMF.uniformOfFintype B).map fun b => (a,b) := by
  classical
  ext x
  rw [PMF.bind_apply, tsum_eq_single x.1]
  · rw [PMF.map_apply, tsum_eq_single x.2]
    · simp [PMF.uniformOfFintype_apply, Fintype.card_prod, ENNReal.mul_inv]
    · intro b hb
      exact ite_eq_right fun h => hb (congrArg Prod.snd h).symm
  · intro a ha
    have ne (b : B) : x ≠ (a,b) := fun h => ha (congrArg Prod.fst h).symm
    simp [PMF.map_apply, ne]

variable {W : Type}

abbrev Coins (W : Type) (n : ℕ) := Fin 8 → (Fin n → W) × (Fin n → W) × (Fin 8 → W)

/-- Form the rows of [S' A + E' | S' B + E''] before the message is added. -/
def rowsOf (sample : W → Residue d) (X : Design d n) (coins : Coins W n) : Raw d n :=
  fun i => rowFrom X (sample ∘ (coins i).1) (sample ∘ (coins i).2.1) (sample ∘ (coins i).2.2)

abbrev KeyCoins (W : Type) (n : ℕ) := Fin 8 → (Fin n → W) × (Fin n → W)

/-- Store B by columns, along with the private secret matrix S. -/
def keyPair (sample : W → Residue d) (A : Mat d n n) (k : KeyCoins W n) :
    Design d n × Mat d n 8 :=
  let s := fun i => sample ∘ (k i).1
  let e := fun i => sample ∘ (k i).2
  ((A, fun i => colFrom A (s i) (e i)), columns s)

theorem keyPair_matrix (sample : W → Residue d) (A : Mat d n n) (k : KeyCoins W n) :
    columns (keyPair sample A k).1.2 =
      A * (keyPair sample A k).2 + columns (fun i => sample ∘ (k i).2) :=
  real_public_matrix A _ _

variable [Fintype W] [Nonempty W]

private theorem word_vector (sample : W → Residue d) (t : ℕ) :
    noiseVec ((PMF.uniformOfFintype W).map sample) t =
      (PMF.uniformOfFintype (Fin t → W)).map (fun f => sample ∘ f) := by
  rw [← Hybrid.inds_uniform]
  exact (Hybrid.inds_map t (fun _ => PMF.uniformOfFintype W) (fun _ => sample)).symm

private theorem one_row (sample : W → Residue d) (X : Design d n) :
    (PMF.uniformOfFintype ((Fin n → W) × (Fin n → W) × (Fin 8 → W))).map
      (fun z => rowFrom X (sample ∘ z.1) (sample ∘ z.2.1) (sample ∘ z.2.2)) =
      lweRow ((PMF.uniformOfFintype W).map sample) X := by
  simp only [flat_pair, PMF.map_bind, PMF.map_comp, lweRow, word_vector, PMF.bind_map,
    Function.comp_def]

theorem rowsOf_law (sample : W → Residue d) (X : Design d n) :
    (PMF.uniformOfFintype (Coins W n)).map (rowsOf sample X) =
      rowLaw ((PMF.uniformOfFintype W).map sample) X := by
  unfold Coins rowsOf rowLaw
  rw [← Hybrid.inds_uniform]
  exact (Hybrid.inds_map 8 (fun _ => PMF.uniformOfFintype ((Fin n → W) × (Fin n → W) × (Fin 8 → W)))
    (fun _ z => rowFrom X (sample ∘ z.1) (sample ∘ z.2.1) (sample ∘ z.2.2))).trans
      (by simp only [one_row])

def keyLaw (sample : W → Residue d) (n : ℕ) : PMF (Design d n × Mat d n 8) :=
  (drawA d n).bind fun A => (PMF.uniformOfFintype (KeyCoins W n)).map (keyPair sample A)

private theorem one_column (sample : W → Residue d) (A : Mat d n n) :
    (PMF.uniformOfFintype ((Fin n → W) × (Fin n → W))).map
      (fun z => colFrom A (sample ∘ z.1) (sample ∘ z.2)) =
      lweCol ((PMF.uniformOfFintype W).map sample) A := by
  simp only [flat_pair, PMF.map_bind, PMF.map_comp, lweCol, word_vector, PMF.bind_map,
    Function.comp_def]

theorem keyLaw_pub (sample : W → Residue d) (n : ℕ) :
    (keyLaw sample n).map Prod.fst = publicLaw ((PMF.uniformOfFintype W).map sample) n := by
  rw [keyLaw, PMF.map_bind, publicLaw]
  apply congrArg (drawA d n).bind
  funext A
  have h := Hybrid.inds_map 8 (fun _ => PMF.uniformOfFintype ((Fin n → W) × (Fin n → W)))
    (fun _ z => colFrom A (sample ∘ z.1) (sample ∘ z.2))
  simp only [Hybrid.inds_uniform, one_column] at h
  rw [← h, PMF.map_comp, PMF.map_comp]
  rfl

end
end Frodo.Security.GHSFrodo
