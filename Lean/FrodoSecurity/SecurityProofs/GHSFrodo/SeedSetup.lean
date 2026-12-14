import SecurityProofs.GHSFrodo.FixedTape
import SecurityProofs.GHSFrodo.SeedBounds

/-! Seeded Frodo noise with independent uniform public matrices. Fixing
the expansion table does not make the resulting noise rows independent.
Both key generation and encryption read this same table. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE
open private flat_pair from SecurityProofs.GHSFrodo.Coins
noncomputable section
set_option maxHeartbeats 500000
set_option synthInstance.maxSize 3000
variable {d n u c : ℕ} {W K L M Z : Type}

abbrev Table (W K L : Type) (n : ℕ) := (K ⊕ L) → Cell W n

def shortEnc (sample : W → Residue d) (encode : M → Mat d 8 8)
    (T : Table W K L n) (X : Design d n) (m : M) (r : L) : Body d n :=
  encrypt sample encode X m (T (.inr r)).2

variable [Fintype K] [Nonempty K]

def shortKeys (sample : W → Residue d) (T : Table W K L n) (u : ℕ) :=
  Hybrid.inds u fun _ => (drawA d n).bind fun a =>
    (PMF.uniformOfFintype K).map fun k => keyPair sample a (T (.inl k)).1

def shortScheme (sample : W → Residue d) (encode : M → Mat d 8 8)
    (decode : Mat d 8 8 → M) (T : Table W K L n) :
    STU.Base (Design d n) (Mat d n 8) (Body d n) M L where
  keygen := do
    let a ← STU.draw (Mat d n n)
    let k ← STU.draw K
    return keyPair sample a (T (.inl k)).1
  encrypt := shortEnc sample encode T
  decrypt sk ct := some (decode (ct.C - ct.B' * sk))

private theorem separate_seeds (sample : W → Residue d) (T : Table W K L n) (u : ℕ) :
    shortKeys sample T u =
    ((Hybrid.inds u fun _ => drawA d n).bind fun a =>
      (PMF.uniformOfFintype (Fin u → K)).map fun k i =>
        keyPair sample (a i) (T (.inl (k i))).1) := by
  let f := fun t : Mat d n n × K => keyPair sample t.1 (T (.inl t.2)).1
  have h := congrArg (fun p : PMF (Fin u → Mat d n n × K) =>
    p.map (fun y i => f (y i))) (inds_pair u (drawA d n) (fun _ => PMF.uniformOfFintype K))
  rw [Hybrid.inds_map u _ (fun _ => f), Hybrid.inds_uniform] at h
  simpa only [PMF.map_bind, PMF.map_comp, Function.comp_def, shortKeys, f] using h

variable [Fintype L] [Nonempty L]

/-- The actual seeded right-branch law is the fixed-tape test averaged
over hidden seeds. This equality includes every pattern of seed reuse. -/
theorem seeded_oracle (sample : W → Residue d) (encode : M → Mat d 8 8)
    (T : Table W K L n) (choose : Select d n u c M Z) (guess : Read d n u c Z) :
    oracleBranch ((shortKeys sample T u).map (fun ks i => (ks i).1))
        (shortEnc sample encode T) choose guess true =
      (PMF.uniformOfFintype ((Fin u → K) × (Slots u c → L))).bind fun s =>
        fixedTape sample encode choose guess (T ∘ SeedBounds.address s) := by
  rw [oracleBranch, PMF.bind_map, separate_seeds, PMF.bind_bind, flat_pair, PMF.bind_bind]
  simp only [PMF.bind_map, Function.comp_def, fixedTape, ite_true]
  rw [PMF.bind_comm (Hybrid.inds u (fun _ => drawA d n)) (PMF.uniformOfFintype (Fin u → K))]
  apply congrArg (PMF.uniformOfFintype (Fin u → K)).bind
  funext k
  rw [PMF.bind_comm (PMF.uniformOfFintype (Slots u c → L)) (Hybrid.inds u (fun _ => drawA d n))]
  apply congrArg (Hybrid.inds u (fun _ => drawA d n)).bind
  funext a
  rw [PMF.bind_comm _ (PMF.uniformOfFintype (Slots u c → L))]
  rfl

end
end Frodo.Security.GHSFrodo
