import SecurityProofs.GHSFrodo.Game
import SecurityProofs.AppendixC.STU

/-! A full-tape Frodo instantiation. The public key is (A, columns of B).
The input words of the noise sampler are mutually independent. This is
the explicit uniform-matrix model, not the short-seed implementation. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE
noncomputable section

variable {d n u : ℕ} {M W : Type} [Fintype W] [Nonempty W]

scoped instance matFinite (d m n : ℕ) : Fintype (Mat d m n) :=
  inferInstanceAs (Fintype (Fin m → Fin n → Residue d))
scoped instance matPoint (d m n : ℕ) : Inhabited (Mat d m n) := ⟨fun _ _ => 0⟩
scoped instance bodyPoint (d n : ℕ) : Inhabited (Body d n) := ⟨⟨default, default⟩⟩
scoped instance bodyFinite (d n : ℕ) : Fintype (Body d n) :=
  Fintype.ofEquiv (Mat d 8 n × Mat d 8 8)
    ⟨fun t => ⟨t.1,t.2⟩,fun t => (t.B',t.C),fun _ => rfl,fun _ => rfl⟩

/-- One word per coefficient, with the same sampler in key generation
and encryption. Encoding and decoding can be chosen per parameter set. -/
def scheme (n : ℕ) (sample : W → Residue d)
    (encode : M → Mat d 8 8) (decode : Mat d 8 8 → M) :
    STU.Base (Design d n) (Mat d n 8) (Body d n) M (Coins W n) where
  keygen := do
    let a ← STU.draw (Mat d n n)
    let k ← STU.draw (KeyCoins W n)
    return keyPair sample a k
  encrypt := encrypt sample encode
  decrypt sk ct := some (decode (ct.C - ct.B' * sk))

def setup (sample : W → Residue d) (n u : ℕ) :=
  Hybrid.inds u fun _ => keyLaw sample n

theorem setup_public (sample : W → Residue d) (n u : ℕ) :
    (setup sample n u).map (fun k i => (k i).1) =
    publicBatch ((PMF.uniformOfFintype W).map sample) n u := by
  have h := Hybrid.inds_map u (fun _ => keyLaw sample n) (fun _ => Prod.fst)
  simp only [keyLaw_pub] at h
  exact h

omit [Fintype W] [Nonempty W] in
/-- The concrete fresh-word ciphertext is the Frodo matrix formula. -/
theorem cipher_formula (sample : W → Residue d) (encode : M → Mat d 8 8)
    (X : Design d n) (m : M) (r : Coins W n) :
    let s : Mat d 8 n := fun i => sample ∘ (r i).1
    let e : Mat d 8 n := fun i => sample ∘ (r i).2.1
    let f : Mat d 8 8 := fun i => sample ∘ (r i).2.2
    encrypt sample encode X m r =
      (⟨s * X.1 + e, s * columns X.2 + f + encode m⟩ : Body d n) :=
  real_ciphertext X _ _ _ _

end
end Frodo.Security.GHSFrodo
