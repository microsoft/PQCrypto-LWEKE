import SecurityProofs.Shared.PMFLaws
import SecurityProofs.PKE.Theorem3
import SecurityProofs.PKE.PivotInverse

/-! Compare Frodo's representation of both decision-LWE instances with
the matrix-vector games used in the uniform-secret reduction. -/
namespace Frodo.Security.LWEBridge
open Frodo.Algebraic Frodo.Security.NormalGame Matrix
noncomputable section

abbrev Z (d : ℕ) := ZMod (2^d)
def residue (d : ℕ) : Z d ≃+* Residue d := (ZMod.finEquiv _).symm
def vec (d t : ℕ) : Col (Z d) t ≃ PKE.Vec d t :=
  Equiv.piCongrRight fun _ => (residue d).toEquiv

def design (d n : ℕ) : Mtx (Z d) n n ≃ Mat d n n :=
  Equiv.piCongrRight fun _ => vec d n

def splitVec (α : Type) (n m : ℕ) :
    (Fin (n+m) → α) ≃ ((Fin n → α) × (Fin m → α)) where
  toFun v := (v ∘ Fin.castAdd m, v ∘ Fin.natAdd n)
  invFun p := Fin.addCases p.1 p.2
  left_inv v := funext <| Fin.addCases (by simp) (by simp)
  right_inv p := by simp [Function.comp_def]

def blocks (d n : ℕ) : Mtx (Z d) (n+8) n ≃ PKE.Design d n where
  toFun X := (fun i j => residue d (X (Fin.castAdd 8 j) i),
    fun j i => residue d (X (Fin.natAdd n j) i))
  invFun X := Fin.addCases (fun j i => (residue d).symm (X.1 i j))
    (fun j i => (residue d).symm (X.2 j i))
  left_inv X := funext <| Fin.addCases (by simp) (by simp)
  right_inv X := by ext1 <;> funext i j <;> simp

def labels (d n : ℕ) : Col (Z d) (n+8) ≃ PKE.Row d n :=
  (splitVec _ n 8).trans ((vec d n).prodCongr (vec d 8))

private theorem dot_sum (x y : PKE.Vec d n) :
    PKE.dot x y = ∑ i, x i * y i := by
  unfold PKE.dot
  induction n with
  | zero => simp
  | succ n ih => rw [Fin.foldl_succ_last, Fin.sum_univ_castSucc, ih]

theorem column_label (X : Mtx (Z d) n n) (s e : Col (Z d) n) :
    vec d n (X *ᵥ s + e) = PKE.colFrom (design d n X) (vec d n s) (vec d n e) := by
  funext i
  change residue d ((∑ j, X i j * s j) + e i) = PKE.dot _ _ + _
  simp [dot_sum, map_sum, vec, design]
  rfl

theorem row_label (X : Mtx (Z d) (n+8) n) (s : Col (Z d) n) (e : Col (Z d) (n+8)) :
    labels d n (X *ᵥ s + e) = PKE.rowFrom (blocks d n X) (vec d n s)
      ((labels d n e).1) ((labels d n e).2) := by
  apply Prod.ext <;> funext i
  · change residue d ((∑ j, X (Fin.castAdd 8 i) j * s j) + e (Fin.castAdd 8 i)) =
      PKE.dot (fun j => residue d (s j)) (fun j => residue d (X (Fin.castAdd 8 i) j)) +
        residue d (e (Fin.castAdd 8 i))
    simp [dot_sum, map_sum, mul_comm]
  · change residue d ((∑ j, X (Fin.natAdd n i) j * s j) + e (Fin.natAdd n i)) =
      PKE.dot (fun j => residue d (s j)) (fun j => residue d (X (Fin.natAdd n i) j)) +
        residue d (e (Fin.natAdd n i))
    simp [dot_sum, map_sum, mul_comm]

/-- Keep the original statement representation of `noise_cast_row`. -/
private def prodPMF (p : PMF α) (q : PMF β) := PMFLaws.independent p q

private theorem flat_prod {α β : Type} [Fintype α] [Fintype β] [Nonempty α] [Nonempty β] :
    flat (α × β) = PMFLaws.independent (flat α) (flat β) := PMFLaws.uniform_product

private theorem map_flat {α β : Type} [Fintype α] [Fintype β] [Nonempty α] [Nonempty β]
    (e : α ≃ β) : (flat α).map e = flat β := PMFLaws.uniform_map_equiv e

private theorem move {α β : Type} (p : PMF α) (q : PMF β) (e : α → β)
    (h : p.map e = q) (f : α → PMF γ) (g : β → PMF γ)
    (k : ∀ x, f x = g (e x)) : p.bind f = q.bind g := by
  rw [←h, PMF.bind_map]
  exact congrArg p.bind (funext k)

def law (χ : PMF (Z d)) := χ.map (residue d)

theorem noise_cast (χ : PMF (Z d)) (t : ℕ) :
    (noise χ t).map (vec d t) = PKE.noiseVec (law χ) t := by
  exact Hybrid.inds_map _ _ (fun _ => residue d)

private theorem split_noise {α : Type} (χ : PMF α) (n m : ℕ) :
    (Hybrid.inds (n+m) (fun _ => χ)).map (splitVec _ n m) =
      PMFLaws.independent (Hybrid.inds n (fun _ => χ)) (Hybrid.inds m (fun _ => χ)) := by
  ext e
  rw [PMFLaws.map_equiv_apply, PMFLaws.independent_apply, Hybrid.inds_apply, Hybrid.inds_apply, Hybrid.inds_apply,
    Fin.prod_univ_add]
  simp [splitVec]

theorem noise_cast_row (χ : PMF (Z d)) (n : ℕ) :
    (noise χ (n+8)).map (labels d n) =
      prodPMF (PKE.noiseVec (law χ) n) (PKE.noiseVec (law χ) 8) := by
  change PMF.map ((Prod.map (vec d n) (vec d 8)) ∘ (splitVec _ n 8)) _ = _
  rw [← PMF.map_comp, noise, split_noise, PMFLaws.map_independent]
  rw [← noise_cast χ n, ← noise_cast χ 8]
  rfl

private instance instMatFintype (d r c : ℕ) : Fintype (Mat d r c) :=
  inferInstanceAs (Fintype (Fin r → Fin c → Residue d))
private instance instMatInh (d r c : ℕ) : Inhabited (Mat d r c) := ⟨fun _ _ => 0⟩

def columnTest (d n : ℕ) (B : Mat d n n → PKE.Vec d n → PMF Bool) :
    Mtx (Z d) n n × Col (Z d) n → PMF Bool := fun pair =>
  B (design d n pair.1) (vec d n pair.2)

def rowTest (d n : ℕ) (B : PKE.Design d n → PKE.Row d n → PMF Bool) :
    Mtx (Z d) (n+8) n × Col (Z d) (n+8) → PMF Bool := fun pair =>
  B (blocks d n pair.1) (labels d n pair.2)

private theorem cast_real {X L : Type} (χ : PMF (Z d)) (pX : PMF X) (pE : PMF L)
    (fX : Mtx (Z d) m n → X) (fL : Col (Z d) m → L) (gen : X → PKE.Vec d n → L → L)
    (uX : (flat _).map fX = pX) (uE : (noise χ m).map fL = pE)
    (lawful : ∀ x s e, fL (x *ᵥ s + e) = gen (fX x) (vec d n s) (fL e))
    (test : X → L → PMF Bool) :
    normalReal χ (fun z => test (fX z.1) (fL z.2)) =
      pX.bind fun x => (PKE.noiseVec (law χ) n).bind fun s =>
        pE.bind fun e => test x (gen x s e) := by
  rw [normalReal_eq]
  rw [PMF.bind_comm]
  apply move _ _ _ uX
  intro x
  apply move _ _ _ (noise_cast χ n)
  intro s
  apply move _ _ _ uE
  intro e
  exact congrArg (test (fX x)) (lawful x s e)

private theorem cast_ideal {X L : Type} (pX : PMF X) (pL : PMF L)
    (fX : Mtx (Z d) m n → X) (fL : Col (Z d) m → L)
    (uX : (flat _).map fX = pX) (uL : (flat _).map fL = pL) (test : X → L → PMF Bool) :
    normalIdeal (fun z => test (fX z.1) (fL z.2)) =
      pX.bind fun x => pL.bind (test x) := by
  rw [normalIdeal_eq]
  rw [flat_prod]
  simp only [PMFLaws.independent, PMF.bind_bind, PMF.bind_map, Function.comp_def]
  apply move _ _ _ uX
  intro x
  apply move _ _ _ uL
  intro; rfl

theorem column_real (χ : PMF (Z d)) (B : Mat d n n → PKE.Vec d n → PMF Bool) :
    normalReal χ (columnTest d n B) =
      Hybrid.single (PKE.drawA d n) (PKE.lweCol (law χ)) B := by
  have hB : columnTest d n B = fun z => B (design d n z.1) (vec d n z.2) := by
    funext ⟨X, y⟩; rfl
  rw [hB]
  have h := cast_real χ (PKE.drawA d n) (PKE.noiseVec (law χ) n) (design d n) (vec d n)
      PKE.colFrom (map_flat (design d n)) (noise_cast χ n) column_label B
  simpa only [Hybrid.single, PKE.lweCol, PMF.bind_bind, PMF.bind_map, Function.comp_def] using h

theorem column_ideal (B : Mat d n n → PKE.Vec d n → PMF Bool) :
    normalIdeal (columnTest d n B) =
      Hybrid.single (PKE.drawA d n) (PKE.flatCol d n) B :=
  cast_ideal _ _ (design d n) (vec d n) (map_flat _) (map_flat _) B

theorem row_real (χ : PMF (Z d)) (B : PKE.Design d n → PKE.Row d n → PMF Bool) :
    normalReal χ (rowTest d n B) =
      Hybrid.single (PKE.drawDesign d n) (PKE.lweRow (law χ)) B := by
  have hB : rowTest d n B = fun z => B (blocks d n z.1) (labels d n z.2) := by
    funext ⟨X, y⟩; rfl
  rw [hB]
  have uX : (flat _).map (blocks d n) = PKE.drawDesign d n := by
    rw [PKE.drawDesign_uniform]
    exact map_flat _
  have h := cast_real χ (PKE.drawDesign d n)
    (PMFLaws.independent (PKE.noiseVec (law χ) n) (PKE.noiseVec (law χ) 8))
    (blocks d n) (labels d n) (fun X s e => PKE.rowFrom X s e.1 e.2)
    uX (noise_cast_row χ n) row_label B
  simpa only [Hybrid.single, PKE.lweRow, PMFLaws.independent, PMF.bind_bind, PMF.bind_map,
    Function.comp_def] using h

theorem row_ideal (B : PKE.Design d n → PKE.Row d n → PMF Bool) :
    normalIdeal (rowTest d n B) = Hybrid.single (PKE.drawDesign d n) (PKE.flatRow d n) B := by
  have uX : (flat _).map (blocks d n) = PKE.drawDesign d n := by
    rw [PKE.drawDesign_uniform]; exact map_flat _
  exact cast_ideal _ _ (blocks d n) (labels d n) uX (map_flat _) B

/-- Both presentation changes preserve the exact advantage, including the row
challenge's n+8 noise samples and the single shared normal-form secret. -/
theorem column_adv (χ : PMF (Z d)) (B : Mat d n n → PKE.Vec d n → PMF Bool) :
    PKE.colAdv (law χ) B =
      |Hybrid.win (normalReal χ (columnTest d n B)) - Hybrid.win (normalIdeal (columnTest d n B))| := by
  rw [column_real, column_ideal, PKE.colAdv]

theorem row_adv (χ : PMF (Z d)) (B : PKE.Design d n → PKE.Row d n → PMF Bool) :
    PKE.rowAdv (law χ) B =
      |Hybrid.win (normalReal χ (rowTest d n B)) - Hybrid.win (normalIdeal (rowTest d n B))| := by
  rw [row_real, row_ideal, PKE.rowAdv]

/-- Combine the two LWE hybrids with the normal-form reduction for the very
same distributions. Prefix length t and the pivot selector are shared as
parameters; each source distinguisher runs in its own decision experiment. -/
def uniformSecretAdv {R : Type} [CommRing R] [Fintype R] {n m t : ℕ} (χ : PMF R)
    (choose : Selector R n t) (B : Mtx R m n × Col R m → PMF Bool) :=
  |Hybrid.win (sourceReal χ (reduce choose B)) - Hybrid.win (sourceIdeal (reduce choose B))|

theorem indCPA_to_uniform_secret (χ : PMF (Z d)) (A : PKE.Adversary d n Msg St)
    (encode : Msg → Mat d 8 8) (choose : Selector (Z d) n t) :
    let Bc := columnTest d n (PKE.columnDistinguisher (law χ) A encode)
    let Br := rowTest d n (PKE.rowDistinguisher (law χ) A encode)
    2 * |Hybrid.win (PKE.indCpaGame (law χ) A encode) - 1/2| ≤
      16 * uniformSecretAdv χ choose Bc + 16 * uniformSecretAdv χ choose Br + 32 * abort choose := by
  dsimp only
  have hk := PKE.normalized_classical_bound (law χ) A encode
  rw [column_adv, row_adv] at hk
  have hc := reduction_bound χ choose (columnTest d n (PKE.columnDistinguisher (law χ) A encode))
  have hr := reduction_bound χ choose (rowTest d n (PKE.rowDistinguisher (law χ) A encode))
  unfold uniformSecretAdv
  linarith

/-- The two ordinary decision-LWE games use uniform secrets and respectively
n and n+8 challenge rows after the n+k prefix. The explicit exceptional
probability is bounded by the rank-counting theorem for the power-of-two ring. -/
theorem indCPA_to_uniform_secret_powerTwo (d k : ℕ) (χ : PMF (Z (d+1)))
    (A : PKE.Adversary (d+1) n Msg St) (encode : Msg → Mat (d+1) 8 8) :
    let choose := NormalForm.PivotInverse.select d n (n+k)
    let Bc := columnTest (d+1) n (PKE.columnDistinguisher (law χ) A encode)
    let Br := rowTest (d+1) n (PKE.rowDistinguisher (law χ) A encode)
    2 * |Hybrid.win (PKE.indCpaGame (law χ) A encode) - 1/2| ≤
      16 * uniformSecretAdv χ choose Bc + 16 * uniformSecretAdv χ choose Br + 32 / (2:ℝ)^k := by
  dsimp only
  have h := indCPA_to_uniform_secret χ A encode (NormalForm.PivotInverse.select d n (n+k))
  dsimp only at h
  have hp := NormalForm.PivotInverse.select_abort d n k
  change _ ≤ _ + _ + 32 * ((2:ℝ)^k)⁻¹
  rw [one_div] at hp
  linarith

end
end Frodo.Security.LWEBridge
