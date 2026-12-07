import SecurityProofs.Quantum.Figure5.ExpansionTransfer.SharedTransfer
import SecurityProofs.Quantum.Figure5.MultiParallelCPA

/-! Concrete independent tester on rectangular matrix-LWE samples. Matrix
seeds must label their own matrices: giving all users the same dummy seed
(as in a CPA-only tester) would not support genuine re-encryption. -/
namespace Frodo.Security.Figure5SharedExpansion.LWE
open Frodo Figure5Profile Figure5QuantumCPA SHAKEMatrix Figure5MixtureSecurity
open Figure5SharedRows (rowLaw)
open Theorem3MultiUser
open Figure5MultiParallelCPA (designToPub bodyToAlg encodeZ)
open Figure5FreshGenSource (family)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 1200000
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
open private Figure5SharedExpansion.Reference.eval_mem from SecurityProofs.Quantum.Figure5.ExpansionTransfer.SharedTransfer
open private Theorem3MultiUser.blinded_multi_guess from SecurityProofs.PKE.Theorem3MultiUser

variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)] {u c a d : ℕ}

abbrev Design (p : Profile) := PKE.Rectangular.Design (2 ^ p.d) p.n 8
abbrev Rows (p : Profile) (c : ℕ) := UserRows (2 ^ p.d) p.n 8 8 c
abbrev View (p : Profile) (u c : ℕ) := (Fin u → Pub p) × (Fin u → Fin c → Body p)

/-- Insert the public design matrices under the same public seeds that are
placed in the KEM keys. The existing ambient setup is unchanged elsewhere. -/
def install (p : Profile) (G : Figure5FreshMatrixOracle.Table p)
    (s : Fin u → SHAKEMatrix.Seed) (X : Fin u → Design p) : Figure5FreshMatrixOracle.Table p :=
  fun x => if h : ∃ j, s j = x then LWEBridge.design p.d p.n (X (Classical.choose h)).1 else G x

theorem install_at (p : Profile) (G : Figure5FreshMatrixOracle.Table p)
    (s : Fin u → SHAKEMatrix.Seed) (inj : Function.Injective s) (X : Fin u → Design p) (j : Fin u) :
    install p G s X (s j) = LWEBridge.design p.d p.n (X j).1 := by
  let h : ∃ i, s i = s j := ⟨j,rfl⟩
  have e : Classical.choose h = j := inj (Classical.choose_spec h)
  unfold install; rw [dif_pos h,e]

theorem install_gen (p : Profile) (base : Ietf.Primitives) (G : Figure5FreshMatrixOracle.Table p)
    (s : Fin u → SHAKEMatrix.Seed) (inj : Function.Injective s) (X : Fin u → Design p) (j : Fin u) :
    (AlgebraicIetf.ops p (family p base (install p G s X))).gen
      ((designToPub p (SeededEncryption.bytesEquiv 16 (s j)) (X j)).seedA) =
        LWEBridge.design p.d p.n (X j).1 := by
  rw [show (designToPub p (SeededEncryption.bytesEquiv 16 (s j)) (X j)).seedA =
    SeededEncryption.bytesEquiv 16 (s j) from rfl, Figure5FreshGenSource.gen_eq]
  exact install_at p G s inj X j

def bodies (p : Profile) (base : Ietf.Primitives) (m : Fin u → Fin c → Field p) (rs : Fin u → Rows p c) :
    Fin u → Fin c → Body p := fun j k => bodyToAlg p (PKE.Rectangular.body (rs j k) (encodeZ p base (m j k)))

/-- Independent score as a Boolean kernel. `θ` supplies salts, candidate
keys, hidden monitor labels, fallbacks and independent public oracle coins.
These coins are separate from both the ideal expansion table and LWE rows. -/
def tester {Θ : Type} (base : Ietf.Primitives) (G : Figure5FreshMatrixOracle.Table p)
    (s : Fin u → SHAKEMatrix.Seed) (θ : PMF Θ) (msg : Θ → Fin u → Fin c → Field p)
    (R : Θ → Reference p Z (View p u c) a d) (X : Fin u → Design p) (rs : Fin u → Rows p c) : PMF Bool :=
  θ.bind fun w => (Figure5Expansion.tableLaw p).bind fun T =>
    let y : View p u c := (fun j => designToPub p (SeededEncryption.bytesEquiv 16 (s j)) (X j), bodies p base (msg w) rs)
    let score := (R w).eval (family p base (install p G s X)) T y
    PMF.bernoulliENNReal (ENNReal.ofReal score) (by
      rw [←ENNReal.ofReal_one]
      exact ENNReal.ofReal_le_ofReal (Figure5SharedExpansion.Reference.eval_mem (R w) (family p base (install p G s X)) T y).2)

/-- Ideal matrix rows erase the encoded messages even with an adaptive
extracted tester. All public and private monitor coins remain unchanged in
the coupling; in particular the marks may still use their original labels. -/
theorem ideal_blind {Θ : Type} (base : Ietf.Primitives) (G : Figure5FreshMatrixOracle.Table p)
    (s : Fin u → SHAKEMatrix.Seed) (θ : PMF Θ) (m m' : Θ → Fin u → Fin c → Field p)
    (R : Θ → Reference p Z (View p u c) a d) :
    haveI : NeZero (2 ^ p.d) := ⟨pow_ne_zero p.d (by norm_num)⟩
    idealMulti (q:=2^p.d) (tester base G s θ m R) = idealMulti (q:=2^p.d) (tester base G s θ m' R) := by
  haveI : NeZero (2 ^ p.d) := ⟨pow_ne_zero p.d (by norm_num)⟩
  unfold idealMulti tester
  apply congrArg (Hybrid.inds u _).bind; funext X
  rw [PMF.bind_comm _ θ,PMF.bind_comm _ θ]
  apply congrArg θ.bind; funext w
  let guess (cs : Fin u → Fin c → PKE.Rectangular.Body (2 ^ p.d) p.n 8 8) : PMF Bool :=
    (Figure5Expansion.tableLaw p).bind fun T =>
      let y : View p u c := (fun j => designToPub p (SeededEncryption.bytesEquiv 16 (s j)) (X j),
        fun j k => bodyToAlg p (cs j k))
      PMF.bernoulliENNReal (ENNReal.ofReal ((R w).eval (family p base (install p G s X)) T y)) (by
        rw [←ENNReal.ofReal_one]
        exact ENNReal.ofReal_le_ofReal (Figure5SharedExpansion.Reference.eval_mem (R w) _ T y).2)
  exact (Theorem3MultiUser.blinded_multi_guess X guess (fun j k => encodeZ p base (m w j k))).trans
    (Theorem3MultiUser.blinded_multi_guess X guess (fun j k => encodeZ p base (m' w j k))).symm

/-- The extracted reference is a valid direct test of the two multi-instance
matrix-LWE games. The computational loss has coefficient one for each game. -/
theorem tester_event_gap {Θ : Type} (base : Ietf.Primitives) (G : Figure5FreshMatrixOracle.Table p)
    (s : Fin u → SHAKEMatrix.Seed) (θ : PMF Θ) (msg : Θ → Fin u → Fin c → Field p)
    (R : Θ → Reference p Z (View p u c) a d) (χ : PMF (LWEBridge.Z p.d)) :
    haveI : NeZero (2 ^ p.d) := ⟨pow_ne_zero p.d (by norm_num)⟩
    let F := tester base G s θ msg R
    |Hybrid.win (realMulti (q:=2^p.d) χ F) - Hybrid.win (idealMulti (q:=2^p.d) F)| ≤
      multiMatrixColAdv u 8 χ (matrixColTest χ F) + multiMatrixRowAdv u c 8 χ F := by
  intro F
  exact event_gap_matrix χ F

/-- The signed coefficient product law emitted by the transfer; this does
not switch the scanner's independent ambient Table-3 raw-byte law. -/
theorem fresh_coefficients (p : Profile) (d : AdaptiveNoise.Domain) (n : ℕ) :
    (Hybrid.inds n (fun _ => rowLaw p d)).map (fun rs j => AdaptiveNoise.readSlots p d (rs j)) =
      Hybrid.inds n (fun _ => NoiseFull.blockLaw (AdaptiveNoise.slots p.n) (AdaptiveNoise.signedLaw p) d) := by
  rw [Hybrid.inds_map]
  apply congrArg (Hybrid.inds n); funext j
  exact AdaptiveNoise.ideal_buffer_law p d

end
end Frodo.Security.Figure5SharedExpansion.LWE
