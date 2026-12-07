import SecurityProofs.PKE.LWEBridge

/-! The ordinary uniform-matrix PKE game samples a public seed independently
of the matrix and retains it between the adversary's stages. Replacing the
generated matrix with that independent matrix has an explicit game cost. -/
namespace Frodo.Security.Figure5FreshMatrix
open Frodo Algebraic
noncomputable section
variable {Seed Msg St : Type} {d n : ℕ}

/-- The IND success distribution conditional on the public matrix. -/
def matrixGame (χ : PMF (Residue d)) (A : PKE.Adversary d n Msg St)
    (encode : Msg → Mat d 8 8) (a : Mat d n n) : PMF Bool :=
  (Hybrid.inds 8 (fun _ => PKE.lweCol χ a)).bind (PKE.columnTest χ A encode a)

/-- Sample the visible seed during message selection, then carry it with
the private state so the same participant guesses the challenge bit. -/
def retainSeed (D : PMF Seed) (A : Seed → PKE.Adversary d n Msg St) :
    PKE.Adversary d n Msg (Seed × St) where
  choose a b := D.bind fun s => ((A s).choose a b).map fun t => (t.1,t.2.1,s,t.2.2)
  guess s c := (A s.1).guess s.2 c

private theorem judge_retain (D : PMF Seed) (A : Seed → PKE.Adversary d n Msg St)
    (enc : Msg → Mat d 8 8) (X : PKE.Design d n) (rs : Fin 8 → PKE.Row d n) :
    D.bind (fun s => PKE.judge (A s) enc X rs) = PKE.judge (retainSeed D A) enc X rs := by
  simp only [PKE.judge,retainSeed,PMF.bind_bind,PMF.bind_map,Function.comp_def]

private theorem matrix_retain (χ : PMF (Residue d)) (D : PMF Seed)
    (A : Seed → PKE.Adversary d n Msg St) (enc : Msg → Mat d 8 8) (a : Mat d n n) :
    D.bind (fun s => matrixGame χ (A s) enc a) = matrixGame χ (retainSeed D A) enc a := by
  unfold matrixGame
  rw [PMF.bind_comm D]
  apply congrArg (Hybrid.inds 8 (fun _ => PKE.lweCol χ a)).bind
  funext cols
  unfold PKE.columnTest
  rw [PMF.bind_comm D]
  apply congrArg (Hybrid.inds 8 (fun _ => PKE.lweRow χ (a,cols))).bind
  exact funext (judge_retain D A enc (a,cols))

/-- Equality of the full winning-bit laws with an independently uniform
matrix. The seed can have any distribution and need not be finite. -/
theorem independent_eq (χ : PMF (Residue d)) (D : PMF Seed)
    (A : Seed → PKE.Adversary d n Msg St) (encode : Msg → Mat d 8 8) :
    (D.bind fun s => (PKE.drawA d n).bind fun a => matrixGame χ (A s) encode a) =
      PKE.indCpaGame χ (retainSeed D A) encode := by
  rw [PMF.bind_comm D (PKE.drawA d n),←PKE.real_eq_indCpaGame]
  exact congrArg (PKE.drawA d n).bind (funext (matrix_retain χ D A encode))

/-- Success-probability gap of the specific real and independent-matrix
experiments. Both experiments give the participant the same public seed. -/
def replacement (χ : PMF (Residue d)) (D : PMF Seed) (gen : Seed → Mat d n n)
    (A : Seed → PKE.Adversary d n Msg St) (encode : Msg → Mat d 8 8) : ℝ :=
  |Hybrid.win (D.bind fun s => matrixGame χ (A s) encode (gen s)) -
    Hybrid.win (D.bind fun s => (PKE.drawA d n).bind fun a => matrixGame χ (A s) encode a)|

private theorem replacement_bound (χ : PMF (Residue d)) (D : PMF Seed) (gen : Seed → Mat d n n)
    (A : Seed → PKE.Adversary d n Msg St) (encode : Msg → Mat d 8 8) :
    2 * |Hybrid.win (D.bind fun s => matrixGame χ (A s) encode (gen s)) - 1/2| ≤
      2 * replacement χ D gen A encode +
        2 * |Hybrid.win (PKE.indCpaGame χ (retainSeed D A) encode) - 1/2| := by
  unfold replacement
  rw [independent_eq]
  have h := abs_sub_le (Hybrid.win (D.bind fun s => matrixGame χ (A s) encode (gen s)))
    (Hybrid.win (PKE.indCpaGame χ (retainSeed D A) encode)) (1/2 : ℝ)
  linarith

/-- Ordinary normal-form LWE decision games with the estimator's public
seed retained. The normalized convention doubles the matrix-replacement gap. -/
theorem normalized_uniform_bound (χ : PMF (Residue d)) (D : PMF Seed) (gen : Seed → Mat d n n)
    (A : Seed → PKE.Adversary d n Msg St) (encode : Msg → Mat d 8 8) :
    2 * |Hybrid.win (D.bind fun s => matrixGame χ (A s) encode (gen s)) - 1/2| ≤
      2 * replacement χ D gen A encode +
        16 * PKE.colAdv χ (PKE.columnDistinguisher χ (retainSeed D A) encode) +
        16 * PKE.rowAdv χ (PKE.rowDistinguisher χ (retainSeed D A) encode) := by
  linarith [replacement_bound χ D gen A encode,PKE.normalized_classical_bound χ (retainSeed D A) encode]

/-- With determinant-pivot normalization over the power-of-two residue ring,
the two decision problems have uniform secrets and abort costs at most 32/2^k. -/
theorem uniform_secret_bound (d k : ℕ) (χ : PMF (LWEBridge.Z (d+1))) (D : PMF Seed)
    (gen : Seed → Mat (d+1) n n) (A : Seed → PKE.Adversary (d+1) n Msg St)
    (encode : Msg → Mat (d+1) 8 8) :
    let ψ := LWEBridge.law χ
    let Bc := LWEBridge.columnTest (d+1) n (PKE.columnDistinguisher ψ (retainSeed D A) encode)
    let Br := LWEBridge.rowTest (d+1) n (PKE.rowDistinguisher ψ (retainSeed D A) encode)
    ∃ choose : NormalGame.Selector (LWEBridge.Z (d+1)) n (n+k),
    2 * |Hybrid.win (D.bind fun s => matrixGame ψ (A s) encode (gen s)) - 1/2| ≤
      2 * replacement ψ D gen A encode +
        16 * LWEBridge.uniformSecretAdv χ choose Bc +
        16 * LWEBridge.uniformSecretAdv χ choose Br + 32 / (2:ℝ)^k := by
  dsimp only
  have h := LWEBridge.indCPA_to_uniform_secret_powerTwo d k χ (retainSeed D A) encode
  dsimp only at h
  have combined := (replacement_bound (LWEBridge.law χ) D gen A encode).trans (add_le_add le_rfl h)
  simp only [←add_assoc] at combined
  exact ⟨_,combined⟩

end
end Frodo.Security.Figure5FreshMatrix
