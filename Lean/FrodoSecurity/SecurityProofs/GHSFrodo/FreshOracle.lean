import SecurityProofs.GHSFrodo.FixedTape

/-! The retained key and encryption words of a uniform tape implement the
ordinary fresh-coins right branch, with no conditioning on the tester. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE
noncomputable section
set_option synthInstance.maxSize 3000
set_option maxHeartbeats 600000

variable {d n u c : ℕ} {W M Z : Type} [Fintype W] [Nonempty W]

theorem fresh_oracle (sample : W → Residue d) (encode : M → Mat d 8 8)
    (choose : Select d n u c M Z) (guess : Read d n u c Z) :
    oracleBranch (publicBatch ((PMF.uniformOfFintype W).map sample) n u)
      (encrypt sample encode) choose guess true =
      (PMF.uniformOfFintype (Tape W n u c)).bind (fixedTape sample encode choose guess) := by
  let run := fun (k : Fin u → KeyCoins W n) (r : Slots u c → Coins W n)
      (a : Fin u → Mat d n n) =>
    (choose (fun j => (keyPair sample (a j.1) (k j.1)).1)).bind fun t =>
      guess t.2.2 fun j => encrypt sample encode
        (keyPair sample (a j.1) (k j.1)).1 (t.2.1 j) (r j)
  let matrices := Hybrid.inds u (fun _ => drawA d n)
  let use := fun v : (Fin u → KeyCoins W n) × (Slots u c → Coins W n) =>
    matrices.bind (run v.1 v.2)
  have h := congrArg (fun p => PMF.bind p use) (tape_projection W n u c)
  rw [PMF.bind_map, PMF.bind_bind] at h
  simp only [PMF.bind_map, Function.comp_def] at h
  refine Eq.trans ?_ h.symm
  unfold oracleBranch
  rw [← setup_public sample n u, ← independent_keys, PMF.bind_map, PMF.bind_bind]
  simp only [PMF.bind_map, Function.comp_def, ite_true, use]
  rw [PMF.bind_comm matrices (PMF.uniformOfFintype (Fin u → KeyCoins W n))]
  apply congrArg (PMF.uniformOfFintype (Fin u → KeyCoins W n)).bind
  funext k
  rw [PMF.bind_comm (PMF.uniformOfFintype (Slots u c → Coins W n)) matrices]
  apply congrArg matrices.bind
  funext a
  rw [PMF.bind_comm]

end
end Frodo.Security.GHSFrodo
