import SecurityProofs.Figure5.ExpansionFailure
import SecurityProofs.Shared.NoiseTapeLaw

/-! Figure 5 FrodoPKE with explicit queries to a shared coefficient table.
The matrix generator and master-seed derivation retain their supplied byte
primitive. Only the two domain-separated noise rows use the oracle. -/
namespace Frodo.Security.Figure5CoeffPKE
open Frodo Ietf Games OracleComp AdaptiveNoise SampleBudget Figure5Profile
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] bytesSampler
local instance (d : ℕ) : CommRing (Algebraic.Residue d) := Fin.instCommRing (2 ^ d)

abbrev SK (p : Profile) := Algebraic.Mat p.d p.n 8

def keyAt (p : Profile) (base : Primitives) (z : Bytes 16) (row : KeySlot p.n → ℤ) : Pub p × SK p :=
  let o := AlgebraicIetf.ops p base
  let a := o.matrixSeed z
  let S : SK p := fun i j => (row (keyS i j) : Algebraic.Residue p.d)
  let E : SK p := fun i j => (row (keyE i j) : Algebraic.Residue p.d)
  (⟨a,o.gen a * S + E⟩,S)

def encAt (p : Profile) (base : Primitives) (pk : Pub p) (m : Field p) (row : EncSlot p.n → ℤ) : Body p :=
  let o := AlgebraicIetf.ops p base
  let S : Algebraic.Mat p.d 8 p.n := fun i j => (row (encS' i j) : Algebraic.Residue p.d)
  let E : Algebraic.Mat p.d 8 p.n := fun i j => (row (encE' i j) : Algebraic.Residue p.d)
  let E₂ : Algebraic.Mat p.d 8 8 := fun i j => (row (encE'' i j) : Algebraic.Residue p.d)
  ⟨S * o.gen pk.seedA + E, S * pk.B + E₂ + o.encode m⟩

/-- The same public interface as the seeded algebraic PKE for any fixed
integer assignment to all key and encryption expansion rows. -/
def frozen (p : Profile) (base : Primitives) (T : NoiseTape.Tables p) :
    ExplicitPKE (Pub p) (SK p) (Body p) (Field p) (Seed p) where
  keygen := do
    let (s,z) ← coins p
    return keyAt p base z (T .key s)
  encrypt pk m s := encAt p base pk m (T .enc s)
  decrypt := Algebraic.decrypt (AlgebraicIetf.ops p base)

def model (p : Profile) (base : Primitives) : NoiseTape.Model p (Bytes 16) (Pub p) (SK p) (Body p) (Field p) where
  keyCoins := do let (s,z) ← coins p; return (z,s)
  key := keyAt p base
  enc := encAt p base
  dec sk c := some (Algebraic.decrypt (AlgebraicIetf.ops p base) sk c)

def keygen (p : Profile) (base : Primitives) := NoiseTape.keygen (model p base)
def encrypt (p : Profile) (base : Primitives) (pk : Pub p) (m : Field p) (s : Seed p) :=
  NoiseTape.encrypt (model p base) pk m s

theorem fixed_keygen (p : Profile) (base : Primitives) (T : NoiseTape.Tables p) :
    NoiseTape.fixed T (keygen p base) = (frozen p base T).keygen := by
  rw [keygen,NoiseTape.fixed_keygen]
  simp only [NoiseTape.base,model,frozen,bind_assoc,pure_bind]

theorem base_eq (p : Profile) (base : Primitives) (T : NoiseTape.Tables p) :
    NoiseTape.base (model p base) T = STU.ofFrodo (frozen p base T) := by
  simp only [NoiseTape.base,model,STU.ofFrodo,frozen,bind_assoc,pure_bind]

theorem fixed_encrypt (p : Profile) (base : Primitives) (T : NoiseTape.Tables p)
    (pk : Pub p) (m : Field p) (s : Seed p) :
    NoiseTape.fixed T (encrypt p base pk m s) = pure ((frozen p base T).encrypt pk m s) :=
  NoiseTape.fixed_encrypt T (model p base) pk m s

theorem keygen_budget (p : Profile) (base : Primitives) (k e : ℕ) :
    USimulation.Within (NoiseTape.weight k e) (keygen p base) k :=
  NoiseTape.keygen_budget (model p base) k e

theorem encrypt_budget (p : Profile) (base : Primitives) (pk : Pub p) (m : Field p) (s : Seed p) (k e : ℕ) :
    USimulation.Within (NoiseTape.weight k e) (encrypt p base pk m s) e :=
  NoiseTape.encrypt_budget (model p base) pk m s k e

theorem total (p : Profile) (base : Primitives) (T : NoiseTape.Tables p) :
    probFailure (frozen p base T).keygen = 0 := by
  simp [frozen,coins,Games.uniform,probFailure_bind_eq_tsum,bind_assoc]

private theorem key_raw (p : Profile) (base : Primitives) (raw : Figure5Expansion.Table p)
    (r : Seed p) (z : Bytes 16) :
    let o := AlgebraicIetf.ops p (Figure5Expansion.primitives p base raw)
    Algebraic.pkeKeygen o (o.matrixSeed z) r = keyAt p base z (readSlots p .key (raw .key r)) := by
  dsimp only
  unfold Algebraic.pkeKeygen
  rw [Figure5Expansion.keyNoise_rows]
  simp only [Figure5Expansion.sampled_table,keyAt,AlgebraicIetf.ops,
    Figure5Expansion.master_seed,Figure5Expansion.matrix]

private theorem enc_raw (p : Profile) (base : Primitives) (raw : Figure5Expansion.Table p)
    (pk : Pub p) (m : Field p) (r : Seed p) :
    Algebraic.encrypt (AlgebraicIetf.ops p (Figure5Expansion.primitives p base raw)) pk m r =
      encAt p base pk m (readSlots p .enc (raw .enc r)) := by
  unfold Algebraic.encrypt
  rw [Figure5Expansion.encNoise_rows]
  simp only [Figure5Expansion.sampled_table,encAt,AlgebraicIetf.ops]
  erw [Figure5Expansion.matrix p base raw pk.seedA]

private theorem pke_ext {P Q : ExplicitPKE PK SK₀ C M R} (hk : P.keygen = Q.keygen)
    (he : P.encrypt = Q.encrypt) (hd : P.decrypt = Q.decrypt) : P = Q := by
  cases P; cases Q; congr

/-- Sampling each row through the actual IETF sampler yields the original
Figure 5 PKE under the same frozen expansion bytes. -/
theorem frozen_raw (p : Profile) (base : Primitives) (raw : Figure5Expansion.Table p) :
    frozen p base (fun d s => readSlots p d (raw d s)) =
      Figure5Profile.pke p (Figure5Expansion.primitives p base raw) := by
  apply pke_ext
  · apply congrArg ((coins p).bind ·)
    funext ⟨r,z⟩
    exact congrArg pure (key_raw p base raw r z).symm
  · funext pk m r
    exact (enc_raw p base raw pk m r).symm
  · rfl

theorem frozen_concrete (p : Profile) (base : Primitives) :
    frozen p base (NoiseOWProfile.table p base) = Figure5Profile.pke p base :=
  (frozen_raw p base (Figure5Expansion.ofPrimitives p base)).trans (Figure5Expansion.restore_pke p base)

end
end Frodo.Security.Figure5CoeffPKE
