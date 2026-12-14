import SecurityProofs.GHSFrodo.Setup
import Mathlib.Data.Fintype.Sum

/-! Each position uses only one field of its sampled cell. Rearranging the
other fields into an unused tape makes their marginalization exact. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE
noncomputable section
set_option synthInstance.maxSize 3000

abbrev Cell (W : Type) (n : ℕ) := KeyCoins W n × Coins W n
abbrev Tape (W : Type) (n u c : ℕ) := (Fin u ⊕ Slots u c) → Cell W n

private def rearrangeTape (W : Type) (n u c : ℕ) :
    Tape W n u c ≃ ((Fin u → KeyCoins W n) × (Slots u c → Coins W n)) ×
      ((Fin u → Coins W n) × (Slots u c → KeyCoins W n)) where
  toFun v := (((fun i => (v (.inl i)).1), (fun j => (v (.inr j)).2)),
              ((fun i => (v (.inl i)).2), (fun j => (v (.inr j)).1)))
  invFun t := Sum.elim (fun i => (t.1.1 i, t.2.1 i)) (fun j => (t.2.2 j, t.1.2 j))
  left_inv v := by funext i; cases i <;> rfl
  right_inv t := rfl

private theorem uniform_pair_tape {A B : Type} [Fintype A] [Nonempty A] [Fintype B] [Nonempty B] :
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

private theorem uniform_project {D A B : Type} [Fintype D] [Nonempty D]
    [Fintype A] [Nonempty A] [Fintype B] [Nonempty B] (e : D ≃ A × B) :
    (PMF.uniformOfFintype D).map (fun x => (e x).1) = PMF.uniformOfFintype A := by
  classical
  have h : (PMF.uniformOfFintype D).map e = PMF.uniformOfFintype (A × B) := by
    ext x
    rw [PMF.map_apply, tsum_eq_single (e.symm x)]
    · simp [PMF.uniformOfFintype_apply, Fintype.card_congr e]
    · intro a ha
      exact ite_eq_right fun he => ha (e.injective (by simp [← he]))
  have p := congrArg (fun x : PMF (A × B) => x.map Prod.fst) h
  rw [PMF.map_comp, uniform_pair_tape] at p
  have const (a : A) : (PMF.uniformOfFintype B).map (fun _ => a) = PMF.pure a :=
    PMF.map_const _ _
  simpa only [PMF.map_bind, PMF.map_comp, Function.comp_def, const,
    PMF.bind_pure] using p

/-- On a tape of independent cells the retained key and encryption
words are independent and uniform, including when an index set is empty. -/
theorem tape_projection (W : Type) [Fintype W] [Nonempty W] (n u c : ℕ) :
    (PMF.uniformOfFintype (Tape W n u c)).map
      (fun v => ((fun i => (v (.inl i)).1), (fun j => (v (.inr j)).2))) =
    (PMF.uniformOfFintype (Fin u → KeyCoins W n)).bind fun k =>
      (PMF.uniformOfFintype (Slots u c → Coins W n)).map fun r => (k,r) := by
  exact (uniform_project (rearrangeTape W n u c)).trans uniform_pair_tape

/-- Generating all public matrices first and then sampling the tape of
all key words gives the independent setup used by the GHS reduction. -/
theorem independent_keys {W : Type} [Fintype W] [Nonempty W] {d : ℕ}
    (sample : W → Residue d) (n u : ℕ) :
    ((Hybrid.inds u fun _ => PKE.drawA d n).bind fun a =>
      (PMF.uniformOfFintype (Fin u → KeyCoins W n)).map fun k i => keyPair sample (a i) (k i)) =
    setup sample n u := by
  have h := congrArg (fun p : PMF (Fin u → Mat d n n × KeyCoins W n) =>
    p.map (fun y i => keyPair sample (y i).1 (y i).2))
    (inds_pair u (PKE.drawA d n) (fun _ => PMF.uniformOfFintype (KeyCoins W n)))
  rw [Hybrid.inds_map u _ (fun _ (t : Mat d n n × KeyCoins W n) => keyPair sample t.1 t.2),
      Hybrid.inds_uniform] at h
  simpa only [PMF.map_bind, PMF.map_comp, Function.comp_def, setup, keyLaw] using h.symm

end
end Frodo.Security.GHSFrodo
