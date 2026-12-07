import SecurityProofs.Classical.Figure5.FreshGenPrimitives
import SecurityProofs.Classical.Figure5.FreshGenAES
import SecurityProofs.Classical.Figure5.FreshAESOracle
import SecurityProofs.Classical.Figure5.FreshSetup

/-! Ideal matrix generation in the full Figure 4 source experiment. Every
user, challenge, decapsulation and participant uses the same decoded Gen
table. The tagged expansion buffers are sampled independently of Gen. -/
namespace Frodo.Security.Figure5FreshGenSource
open Frodo Ietf Games OracleComp Figure5Profile
open Figure5FreshMatrixOracle (Table)
open Figure5CoeffHybrid (Att)
open SeededEncryption (bytesEquiv)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section

private theorem aes_of_not_shake (p : Profile) (h : ¬p.generator = .shake) : p.generator = .aes := by
  cases eq : p.generator <;> simp_all

/-- All Gen matrices are jointly uniform for ideal SHAKE. For ideal AES,
each public seed has its own uniform permutation and its IETF counter layout. -/
def law (p : Profile) : PMF (Table p) :=
  if p.generator = .shake then SHAKEMatrix.flat (Table p) else Figure5FreshAESOracle.tableLaw p

/-- Canonical byte primitives realizing the given complete decoded Gen table. -/
def family (p : Profile) (base : Primitives) (G : Table p) : Primitives :=
  if h : p.generator = .shake then Figure5FreshGenPrimitives.baseOf p h base G
  else Figure5FreshGenAES.baseOf p (aes_of_not_shake p h) base G

theorem gen_eq (p : Profile) (base : Primitives) (G : Table p) (s : SHAKEMatrix.Seed) :
    (AlgebraicIetf.ops p (family p base G)).gen (bytesEquiv 16 s) = G s := by
  unfold family
  split
  · exact Figure5FreshGenPrimitives.gen p _ base G s
  · exact Figure5FreshGenAES.gen p _ base G s

theorem matrixSeed_eq (p : Profile) (base : Primitives) (G : Table p) (z : Bytes 16) :
    (AlgebraicIetf.ops p (family p base G)).matrixSeed z = (AlgebraicIetf.ops p base).matrixSeed z := by
  unfold family
  split
  · exact Figure5FreshGenPrimitives.matrixSeed p _ base G z
  · exact Figure5FreshGenAES.matrixSeed p _ base G z

theorem encode_eq (p : Profile) (base : Primitives) (G : Table p) (m : Field p) :
    (AlgebraicIetf.ops p (family p base G)).encode m = (AlgebraicIetf.ops p base).encode m := by
  unfold family
  split
  · exact Figure5FreshGenPrimitives.encode p _ base G m
  · exact Figure5FreshGenAES.encode p _ base G m

/-- The outer setup contains either raw SHAKE row answers or an ideal AES
permutation for every key. The CCA observer gets the decoded Gen table and
its ordinary transform and coefficient-query interfaces. -/
def rawGame (p : Profile) (base : Primitives) (u c : ℕ) (A : Table p → Att p u) : PMF (Option Bool) :=
  if p.generator = .shake then
    (SHAKEMatrix.flat (SHAKEMatrix.RawOracle p)).bind fun t =>
      Figure5CoeffMultiCCA.game p (Figure5FreshGenPrimitives.rawBase p base t) u c
        (A (SHAKEMatrix.expanded p t))
  else
    (SHAKEMatrix.flat Figure5FreshAESOracle.Cipher).bind fun σ =>
      Figure5CoeffMultiCCA.game p (Figure5FreshGenAES.rawBase base σ) u c (A (Figure5FreshAESOracle.decoded p σ))

private theorem game_congr (p : Profile) (left right : Primitives) (u c : ℕ) (A : Att p u)
    (same : ∀ T, pke p (Figure5Expansion.primitives p left T) = pke p (Figure5Expansion.primitives p right T)) :
    Figure5CoeffMultiCCA.game p left u c A = Figure5CoeffMultiCCA.game p right u c A := by
  simp only [Figure5CoeffMultiCCA.game,Figure5MixtureSecurity.game,NoiseMixture.mixture,same]

set_option maxRecDepth 6000 in
set_option maxHeartbeats 1000000 in
/-- Equality of the entire CCA outcome law, including aborts. Only the byte
representation of the public Gen setup is eliminated. -/
theorem raw_eq (p : Profile) (base : Primitives) (u c : ℕ) (A : Table p → Att p u) :
    rawGame p base u c A = Figure5FreshSetup.game (law p) p (family p base) u c A := by
  by_cases h : p.generator = .shake
  · simp only [rawGame,if_pos h,Figure5FreshSetup.game,law,family,dif_pos h]
    let R := SHAKEMatrix.flat (SHAKEMatrix.RawOracle p)
    let f := fun G : Table p => Figure5CoeffMultiCCA.game p (Figure5FreshGenPrimitives.baseOf p h base G) u c (A G)
    have law_eq : R.map (SHAKEMatrix.expanded p) = SHAKEMatrix.flat (Table p) := SHAKEMatrix.oracle_law p h
    change R.bind (fun t => Figure5CoeffMultiCCA.game p (Figure5FreshGenPrimitives.rawBase p base t) u c
      (A (SHAKEMatrix.expanded p t))) = (SHAKEMatrix.flat (Table p)).bind f
    calc
      _ = R.bind (fun t => f (SHAKEMatrix.expanded p t)) := by
        apply congrArg R.bind
        funext t
        exact game_congr p _ _ u c _ (Figure5FreshGenPrimitives.pke_expansion_raw p h base t)
      _ = (R.map (SHAKEMatrix.expanded p)).bind f := (PMF.bind_map R _ f).symm
      _ = _ := congrArg (fun ν : PMF (Table p) => ν.bind f) law_eq
  · simp only [rawGame,if_neg h,Figure5FreshSetup.game,law,family,dif_neg h,Figure5FreshAESOracle.tableLaw,PMF.bind_map]
    apply congrArg (SHAKEMatrix.flat Figure5FreshAESOracle.Cipher).bind
    funext σ
    exact game_congr p _ _ u c _ (Figure5FreshGenAES.pke_raw_noise p (aes_of_not_shake p h) base σ)

end
end Frodo.Security.Figure5FreshGenSource
