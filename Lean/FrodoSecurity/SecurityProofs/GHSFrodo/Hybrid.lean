import SecurityProofs.GHSFrodo.Model

/-! A multi-user version of the raw-sample hybrid in Frodo Theorem 3.
First pick a user, replacing a complete public key and its ciphertexts.
Within this user, replace eight key columns once, then c sets of eight
ciphertext rows under the same uniform design. Each distinguisher runs
the supplied test once and chooses its own indices uniformly. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE Hybrid
noncomputable section
variable {d n c u : ℕ} [NeZero u] [NeZero c]

/-- The selected user is supplied by the caller. All other users are
simulated as whole blocks, preserving reuse of their respective keys. -/
def userTest (χ : PMF (Residue d)) (T : (Fin u → Block d n c) → PMF Bool) :
    Block d n c → PMF Bool :=
  randomReduce u (fun _ : Unit => realBlock χ n c)
    (fun _ => idealBlock d n c) (fun _ => T) ()

private def withKey (χ : PMF (Residue d)) (B : Block d n c → PMF Bool)
    (a : Mat d n n) (b : Cols d n) : PMF Bool :=
  (inds c (fun _ => rowLaw χ (a,b))).bind fun rs => B ((a,b),rs)

private def withCiphertext (χ : PMF (Residue d)) (B : Block d n c → PMF Bool) :
    Design d n → Raw d n → PMF Bool :=
  randomReduce c (rowLaw χ) uniformRows (fun X rs => B (X,rs))

/-- One n-sample normal-form decision instance, embedded as a column. -/
def colTest (χ : PMF (Residue d)) (T : (Fin u → Block d n c) → PMF Bool) :
    Mat d n n → Vec d n → PMF Bool :=
  randomReduce 8 (lweCol χ) (flatCol d n) (withKey χ (userTest χ T))

/-- One (n+8)-sample normal-form decision instance, embedded as a row.
The other ciphertexts for this user are simulated under its given design. -/
def rowTest (χ : PMF (Residue d)) (T : (Fin u → Block d n c) → PMF Bool) :
    Design d n → Row d n → PMF Bool :=
  randomReduce 8 (lweRow χ) (flatRow d n) (withCiphertext χ (userTest χ T))

omit [NeZero c] in
private theorem user_gap (χ : PMF (Residue d)) (T : (Fin u → Block d n c) → PMF Bool) :
    win (batch (realBlock χ n c) T) - win (batch (idealBlock d n c) T) =
      (u:ℝ) * (win ((realBlock χ n c).bind (userTest χ T)) -
               win ((idealBlock d n c).bind (userTest χ T))) := by
  simpa only [game, single, PMF.pure_bind, batch, userTest] using
    random_reduction u (PMF.pure ()) (fun _ => realBlock χ n c)
      (fun _ => idealBlock d n c) (fun _ => T)

omit [NeZero c] in
private theorem col_gap (χ : PMF (Residue d)) (T : (Fin u → Block d n c) → PMF Bool) :
    win ((realBlock χ n c).bind (userTest χ T)) -
      win (game c (drawDesign d n) (rowLaw χ) (fun X rs => userTest χ T (X,rs))) =
    8 * (win (single (drawA d n) (lweCol χ) (colTest χ T)) -
         win (single (drawA d n) (flatCol d n) (colTest χ T))) := by
  have h := random_reduction 8 (drawA d n) (lweCol χ) (flatCol d n)
    (withKey χ (userTest χ T))
  change _ = (8:ℝ) * _ at h
  simp only [realBlock, publicLaw, game, drawDesign, PMF.bind_bind, PMF.bind_map, Function.comp_def]
  exact h

private theorem row_gap (χ : PMF (Residue d)) (T : (Fin u → Block d n c) → PMF Bool) :
    win (game c (drawDesign d n) (rowLaw χ) (fun X rs => userTest χ T (X,rs))) -
      win ((idealBlock d n c).bind (userTest χ T)) =
    (c:ℝ) * (8 * (win (single (drawDesign d n) (lweRow χ) (rowTest χ T)) -
                  win (single (drawDesign d n) (flatRow d n) (rowTest χ T)))) := by
  have hc := random_reduction c (drawDesign d n) (rowLaw χ) uniformRows
    (fun X rs => userTest χ T (X,rs))
  have hr := random_reduction 8 (drawDesign d n) (lweRow χ) (flatRow d n)
    (withCiphertext χ (userTest χ T))
  change _ = (8:ℝ) * _ at hr
  simp only [idealBlock, game, PMF.bind_bind, PMF.bind_map]
  exact hc.trans (congrArg (fun r : ℝ => (c:ℝ) * r) hr)

/-- The signed identity holds for any randomized test, including one that
uses a quantum computation on its classical input. -/
theorem block_identity (χ : PMF (Residue d)) (T : (Fin u → Block d n c) → PMF Bool) :
    win (batch (realBlock χ n c) T) - win (batch (idealBlock d n c) T) =
      8*(u:ℝ) * (win (single (drawA d n) (lweCol χ) (colTest χ T)) -
                 win (single (drawA d n) (flatCol d n) (colTest χ T))) +
      8*((u*c:ℕ):ℝ) * (win (single (drawDesign d n) (lweRow χ) (rowTest χ T)) -
                       win (single (drawDesign d n) (flatRow d n) (rowTest χ T))) := by
  have h := congrArg₂ (· + ·) (col_gap χ T) (row_gap χ T)
  rw [sub_add_sub_cancel] at h
  rw [user_gap, h, Nat.cast_mul]
  ring

/-- Decision gaps use the absolute difference of acceptance probabilities.
This bound charges one column hybrid per key and one row hybrid per slot,
with eight coordinates in each. -/
theorem block_bound (χ : PMF (Residue d)) (T : (Fin u → Block d n c) → PMF Bool) :
    |win (batch (realBlock χ n c) T) - win (batch (idealBlock d n c) T)| ≤
      8*(u:ℝ)*colAdv χ (colTest χ T) + 8*((u*c:ℕ):ℝ)*rowAdv χ (rowTest χ T) := by
  rw [block_identity]
  apply (abs_add_le _ _).trans
  simp [abs_mul, colAdv, rowAdv]

end
end Frodo.Security.GHSFrodo
