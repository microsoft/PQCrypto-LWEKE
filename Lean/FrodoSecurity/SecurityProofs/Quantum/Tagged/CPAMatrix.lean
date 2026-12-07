import SecurityProofs.Quantum.Tagged.CPAMonitor
import SecurityProofs.Quantum.Figure5.ExpansionTransfer.SeededLabels

/-! Connect the tagged QROM CPA event to the ordinary uniform-design
algebraic FrodoPKE, with independent exact Table 3 noise. The full design
is part of the public key in this experiment; this is not a replacement
proof for fixed AES/SHAKE Gen or for shared seeded noise expansion. -/
namespace Frodo.Security.QuantumTagged.CPA.Matrix
open Frodo Figure5Profile Figure5MixtureSecurity QROM QuantumPuncture
open PKE.Rectangular Theorem3MultiUser
open SHAKEMatrix (flat)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 7500
set_option maxHeartbeats 850000
open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure Figure5QuantumCPA.atom_bind
  from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private Theorem3MultiUser.blinded_multi_guess from SecurityProofs.PKE.Theorem3MultiUser
open Figure5MeasuredCCA (mean_switch)

variable {p : Profile} {S K W : Type} {u cap lanes w : ℕ}
variable [Fintype S] [Nonempty S] [Fintype K] [Nonempty K] [Fintype W]
local instance : NeZero (2 ^ p.d) := ⟨pow_ne_zero p.d (by norm_num)⟩

abbrev Pub (p : Profile) := Design (2^p.d) p.n 8
abbrev Ctxt (p : Profile) := PKE.Rectangular.Body (2^p.d) p.n 8 8
abbrev Raw (p : Profile) := Figure5Expansion.Row p .enc
abbrev Labels (p : Profile) (cap : ℕ) := UserRows (2^p.d) p.n 8 8 cap
local notation "AType" => Attack (Pub p) (Field p) S (Ctxt p) K W u cap lanes w
local notation "MT" => Tape (Field p) S u cap
local notation "χ" => Figure5SharedRows.table3 p

/-- Honest independent uniform matrix designs, with exact Table 3 public
label noise, then algebraic FrodoPKE using finite independent raw coins. -/
def keys (p : Profile) (u : ℕ) : PMF (Fin u → Pub p) :=
  Hybrid.inds u (fun _ => realDesign (Figure5SharedRows.table3 p) p.n 8)

def enc (base : Ietf.Primitives) (x : Pub p) (m : Field p) (r : Raw p) : Ctxt p :=
  body (Figure5SharedRows.rowsFrom p x r) (Figure5MultiParallelCPA.encodeZ p base m)

/-- Independent uniform byte rows really are the exact raw PMF assumed by
`rows_law`, not ideal independent Gaussian coefficients. -/
theorem rawLaw (p : Profile) : Figure5SharedRows.rowLaw p .enc = flat (Raw p) := by
  unfold Figure5SharedRows.rowLaw SeededEncryption.coins SHAKEMatrix.flat
  exact PMFLaws.uniform_map_equiv _

private theorem curry_coins {T : Type} [Fintype T] [Nonempty T] :
    (flat (Slot u cap → T)).map (fun t j k => t (j,k)) =
      Hybrid.inds u (fun _ => Hybrid.inds cap (fun _ => flat T)) := by
  let E : (Slot u cap → T) ≃ (Fin u → Fin cap → T) :=
    ⟨fun f j k => f (j,k), fun g s => g s.1 s.2, by intro f; funext i; cases i; rfl, by intro f; rfl⟩
  change (flat (Slot u cap → T)).map E = _
  rw [SHAKEMatrix.flat_equiv E]
  simp only [SHAKEMatrix.flat,Hybrid.inds_uniform]

private theorem labels_from_tape (pk : Fin u → Pub p) :
    (flat (Slot u cap → Raw p)).map (fun t j k => Figure5SharedRows.rowsFrom p (pk j) (t (j,k))) =
      Hybrid.inds u (fun j => realUserRows χ 8 cap (pk j)) := by
  let Cur := fun (t : Slot u cap → Raw p) j k => t (j,k)
  let Fn := fun (j : Fin u) (t : Fin cap → Raw p) k => Figure5SharedRows.rowsFrom p (pk j) (t k)
  change (flat (Slot u cap → Raw p)).map ((fun a j => Fn j (a j)) ∘ Cur) = _
  rw [←PMF.map_comp,curry_coins,Hybrid.inds_map]
  apply congrArg (Hybrid.inds u); funext j
  unfold realUserRows
  rw [Hybrid.inds_map]
  apply congrArg (Hybrid.inds cap); funext k
  change (flat (Raw p)).map (Figure5SharedRows.rowsFrom p (pk j)) = _
  rw [←rawLaw p]
  exact Figure5SharedRows.rows_law p (pk j)

def publish (base : Ietf.Primitives) (ms : MT) (rows : Fin u → Labels p cap) : Slot u cap → Ctxt p :=
  fun i => body (rows i.1 i.2) (Figure5MultiParallelCPA.encodeZ p base (ms i).1)

/-- One column/row pair of testers, using the same monitored bit. -/
def kernel (base : Ietf.Primitives) (eg : Raw p → Word w) (ef : K → Word w) (A : AType)
    (pk : Fin u → Pub p) (rows : Fin u → Labels p cap) : PMF Bool :=
  (flat MT).bind fun ms => monitorTest eg ef A pk ms (publish base ms rows)

/-- The score of the real label game is literally the first-hit term of
`game_gap_by_monitor`, not just another PKE adversary's advantage. -/
theorem real_score (base : Ietf.Primitives) (eg : Raw p → Word w) (ef : K → Word w) (A : AType) :
    Hybrid.win (realMulti χ (kernel base eg ef A)) = expectedHit (keys p u) (enc base) eg ef A := by
  unfold realMulti kernel expectedHit keys
  simp only [Hybrid.win,Figure5QuantumCPA.atom_bind]
  apply congrArg (mean (Hybrid.inds u fun _ => realDesign χ p.n 8)); funext pk
  rw [mean_switch]
  apply congrArg (mean (flat MT)); funext ms
  have e := labels_from_tape (cap:=cap) pk
  rw [←e]
  have bit (rows : Fin u → Labels p cap) : Hybrid.win (monitorTest eg ef A pk ms (publish base ms rows)) =
      monitor eg ef A pk ms (publish base ms rows) := monitorTest_win eg ef A pk ms _
  change mean _ (fun rows => Hybrid.win (monitorTest eg ef A pk ms (publish base ms rows))) = _
  simp only [bit]
  simp only [PMF.map,Figure5QuantumCPA.mean_bind,Figure5QuantumCPA.mean_pure,Function.comp_apply]
  rfl

/-- Ideal row responses mask out every challenge message before averaging
its hidden tape. The controller is identical to the ordinary CPA monitor. -/
theorem ideal_score (base : Ietf.Primitives) (eg : Raw p → Word w) (ef : K → Word w) (A : AType) :
    Hybrid.win (idealMulti (kernel base eg ef A)) =
      mean (Hybrid.inds u fun _ => drawDesign (2^p.d) p.n 8) (fun pk =>
        mean (Hybrid.inds u (fun j => flatUserRows (2^p.d) p.n 8 8 cap (pk j))) (fun rows =>
          mean (flat MT) (fun ms => monitor eg ef A pk ms (fun i => body (rows i.1 i.2) 0)))) := by
  unfold idealMulti kernel
  simp only [Hybrid.win,Figure5QuantumCPA.atom_bind]
  apply congrArg (mean _); funext pk
  let μ := Hybrid.inds u (fun j => flatUserRows (2^p.d) p.n 8 8 cap (pk j))
  change (mean μ (fun rows => mean (flat MT) (fun ms =>
    ((monitorTest eg ef A pk ms (publish base ms rows)) true).toReal))) = _
  rw [mean_switch μ (flat MT)]
  have blind (ms : MT) : mean μ (fun rows => ((monitorTest eg ef A pk ms (publish base ms rows)) true).toReal) =
      mean μ (fun rows => monitor eg ef A pk ms (fun i => body (rows i.1 i.2) 0)) := by
    let G := fun (ct : Fin u → Fin cap → Ctxt p) => monitorTest eg ef A pk ms (fun i => ct i.1 i.2)
    let T := fun (j : Fin u) (k : Fin cap) => Figure5MultiParallelCPA.encodeZ p base (ms (j,k)).1
    let idealCt (rs : Fin u → Labels p cap) (j : Fin u) (k : Fin cap) : Ctxt p :=
      (fun i a => (rs j k i).1 a, fun i a => (rs j k i).2 a)
    have mask : μ.bind (fun rows => G (fun j k => body (rows j k) (T j k))) =
        μ.bind (fun rows => G (idealCt rows)) :=
      Theorem3MultiUser.blinded_multi_guess (q:=2^p.d) (n:=p.n) (nb:=8) (mb:=8) (u:=u) (c:=cap) pk G T
    calc
      _ = ((μ.bind (fun rows => G (fun j k => body (rows j k) (T j k)))) true).toReal :=
        (Figure5QuantumCPA.atom_bind μ (fun rows => G (fun j k => body (rows j k) (T j k))) true).symm
      _ = ((μ.bind (fun rows => G (idealCt rows))) true).toReal :=
        congrArg (fun (test : PMF Bool) => (test true).toReal) mask
      _ = _ := by
        rw [Figure5QuantumCPA.atom_bind μ (fun rows => G (idealCt rows)) true]
        apply congrArg (mean μ); funext rows
        change Hybrid.win (monitorTest eg ef A pk ms (fun i => idealCt rows i.1 i.2)) = _
        rw [monitorTest_win]
        have zero : (fun i : Slot u cap => idealCt rows i.1 i.2) = fun i => body (rows i.1 i.2) 0 := by
          funext i; apply Prod.ext
          · rfl
          · funext a b
            change (rows i.1 i.2 a).2 b = (rows i.1 i.2 a).2 b + 0
            rw [add_zero]
        rw [zero]
  simp only [blind]
  exact mean_switch (flat MT) μ _

/-- A single real-minus-ideal PKE monitor gap is bounded by two matrix
experiments with coefficient one each; no extra user or slot factor. -/
theorem game_gap_matrix (base : Ietf.Primitives) (eg : Raw p → Word w) (ef : K → Word w)
    (A : AType) (D Q : ℕ) (fit : ∀ pk ct s z, QuantumParallel.Controlled.Fits (A.tree pk ct s z) D Q)
    (L : ℝ) (ideal : Hybrid.win (idealMulti (kernel base eg ef A)) ≤ L) :
    |game (keys p u) (enc base) eg ef A true-game (keys p u) (enc base) eg ef A false| ≤
    2*Real.sqrt ((D:ℝ)*(multiMatrixColAdv u 8 χ (matrixColTest χ (kernel base eg ef A)) +
      multiMatrixRowAdv u cap 8 χ (kernel base eg ef A) + L)) +
      ((u*cap).choose 2:ℝ)/((Fintype.card (Field p):ℝ)*(Fintype.card S:ℝ)) := by
  have h := (le_abs_self _).trans (Theorem3MultiUser.event_gap_matrix χ (kernel base eg ef A))
  rw [real_score] at h
  have upper : expectedHit (keys p u) (enc base) eg ef A ≤
    multiMatrixColAdv u 8 χ (matrixColTest χ (kernel base eg ef A)) + multiMatrixRowAdv u cap 8 χ (kernel base eg ef A) + L := by
    linarith only [h,ideal]
  exact (game_gap_by_monitor (keys p u) (enc base) eg ef A D Q fit).trans
    (add_le_add (mul_le_mul_of_nonneg_left (Real.sqrt_le_sqrt (mul_le_mul_of_nonneg_left upper (Nat.cast_nonneg D)))
      (by norm_num : (0:ℝ)≤2)) le_rfl)

end
end Frodo.Security.QuantumTagged.CPA.Matrix
