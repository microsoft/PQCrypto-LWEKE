import SecurityProofs.Quantum.Figure5.QuantumCPA
import SecurityProofs.Quantum.O2H

/-! Quantum address-extraction hybrids for one post-challenge circuit.
Only the ciphertext, salt and displayed key are used by the circuit. -/
namespace Frodo.Security.Figure5QuantumCPA
open Frodo Figure5Profile QROM QuantumHybrid SHAKEMatrix
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] bodyFinite Figure5Profile.finitePub
set_option maxHeartbeats 600000

abbrev Space (p : Profile) (W : Type) [Fintype W] := Ket (Addr p) W (width p)
abbrev Gate (p : Profile) (W : Type) [Fintype W] := Space p W ≃ₗᵢ[ℂ] Space p W

structure Circuit (p : Profile) (W : Type) [Fintype W] (q : ℕ) where
  input : Space p W
  unit : ‖input‖ = 1
  gates : List (Gate p W)
  count : gates.length = q
  finalGate : Gate p W
  accept : Finset (Basis (Addr p) W (width p))

abbrev Attack (p : Profile) (W : Type) [Fintype W] (q : ℕ) :=
  Pub p → Body p → Salt p → Field p → Circuit p W q

variable {p : Profile} {W : Type} [Fintype W] {q : ℕ}

def score (C : Circuit p W q) (H : Addr p → Word (width p)) : ℝ :=
  acceptMass C.accept (C.finalGate (run H C.gates C.input))

def readout (C : Circuit p W q) (H : Addr p → Word (width p)) : PMF Bool :=
  PMF.bernoulliENNReal (ENNReal.ofReal (score C H)) (by
    rw [← ENNReal.ofReal_one]
    apply ENNReal.ofReal_le_ofReal
    exact acceptMass_le_one _ _ (by simp [run_norm,C.unit]))

@[simp] theorem win_readout (C : Circuit p W q) (H : Addr p → Word (width p)) :
    Hybrid.win (readout C H) = score C H := by
  exact ENNReal.toReal_ofReal (acceptMass_nonneg _ _)

def measureAt (C : Circuit p W q) (positive : 0 < q) (H : Addr p → Word (width p)) : PMF (Addr p) :=
  findLaw H C.gates (C.count.symm ▸ positive) C.input C.unit

theorem score_change (C : Circuit p W q) (positive : 0 < q) (a : Addr p) (H H' : Addr p → Word (width p))
    (agree : ∀ x, x ≠ a → H x = H' x) :
    |score C H - score C H'| ≤ 2*q*Real.sqrt (measureAt C positive H a).toReal := by
  have e := accept_diff_le_find a H H' agree C.gates (C.count.symm ▸ positive) C.finalGate C.accept C.input C.unit
  simpa only [score,measureAt,C.count] using e

private theorem agree_g (g : G₁ p) (h : G₂ p) (f : F p) (x : Derive p) (v : Pair p)
    (a : Addr p) (ha : a ≠ .inr (.inl x)) :
    oracle p g h f a = oracle p g (Function.update h x v) f a := by
  rcases a with a | a
  · rfl
  rcases a with a | a
  · have n : a ≠ x := fun e => ha (congrArg (fun z => Sum.inr (Sum.inl z)) e)
    simp only [oracle,Function.update_of_ne n]
  · rfl

private theorem agree_f (g : G₁ p) (h : G₂ p) (f : F p) (x : Final p) (z : Field p)
    (a : Addr p) (ha : a ≠ .inr (.inr x)) :
    oracle p g h f a = oracle p g h (Function.update f x z) a := by
  rcases a with a | a
  · rfl
  rcases a with a | a
  · rfl
  · have n : a ≠ x := fun e => ha (congrArg (fun y => Sum.inr (Sum.inr y)) e)
    simp only [oracle,Function.update_of_ne n]

def plaintext {p : Profile} : Addr p → Option (Field p)
  | .inr (.inl x) => some x.2.1
  | _ => none

def prekey {p : Profile} : Addr p → Option (Field p)
  | .inr (.inr x) => some x.2.2
  | _ => none

/-- A one-ciphertext extraction measurement. The original plaintext and
encryption coins are absent from its argument list. All other values can
be sampled by the recovery experiment itself. -/
def extract (A : Attack p W q) (positive : 0 < q) (pk : Pub p) (c : Body p) (s : Salt p)
    (z k : Field p) (g : G₁ p) (h : G₂ p) (f : F p) (install : Bool) : PMF (Option (Field p)) :=
  let f' := if install then Function.update f (c,s,k) z else f
  (measureAt (A pk c s z) positive (oracle p g h f')).map plaintext

def extractKey (A : Attack p W q) (positive : 0 < q) (pk : Pub p) (c : Body p) (s : Salt p)
    (z : Field p) (g : G₁ p) (h : G₂ p) (f : F p) : PMF (Option (Field p)) :=
  (measureAt (A pk c s z) positive (oracle p g h f)).map prekey

private theorem atom_map {α β : Type} (μ : PMF α) (v : α → β) (x : α) :
    (μ x).toReal ≤ (μ.map v (v x)).toReal := by
  apply ENNReal.toReal_mono ((μ.map v).apply_ne_top _)
  rw [PMF.map_apply]
  simpa using (ENNReal.le_tsum (f := fun a => if v x = v a then μ a else 0) x)

/-- Conditional three-hop comparison. Each plaintext term is the success
probability of an explicitly stopped simulation given only the ciphertext.
The prekey experiment is independent of the hidden prekey. -/
theorem programmed_gap (A : Attack p W q) (positive : 0 < q) (base : Ietf.Primitives)
    (pk : Pub p) (m : Field p) (s : Salt p) (g : G₁ p) (h : G₂ p) (f : F p) (v : Pair p) (z : Field p) :
    let c := (pke p base).encrypt pk m v.1
    let C := A pk c s z
    let h' := Function.update h (g pk,m,s) v
    let f' := Function.update f (c,s,v.2) z
    |score C (oracle p g h' f') - score C (oracle p g h' f)| ≤
      2*q*(Real.sqrt (extract A positive pk c s z v.2 g h f true (some m)).toReal +
        Real.sqrt (extractKey A positive pk c s z g h f (some v.2)).toReal +
        Real.sqrt (extract A positive pk c s z v.2 g h f false (some m)).toReal) := by
  dsimp only
  let c := (pke p base).encrypt pk m v.1
  let C := A pk c s z
  let x : Derive p := (g pk,m,s)
  let y : Final p := (c,s,v.2)
  let h' := Function.update h x v
  let f' := Function.update f y z
  have hd (F₀ : F p) := score_change C positive (.inr (.inl x)) _ _ (agree_g g h F₀ x v)
  have hf := score_change C positive (.inr (.inr y)) _ _ (agree_f g h f y z)
  have a (F₀ : F p) := Real.sqrt_le_sqrt (atom_map (measureAt C positive (oracle p g h F₀)) plaintext (.inr (.inl x)))
  have b := Real.sqrt_le_sqrt (atom_map (measureAt C positive (oracle p g h f)) prekey (.inr (.inr y)))
  have tri := abs_sub_le (score C (oracle p g h' f')) (score C (oracle p g h f')) (score C (oracle p g h' f))
  have tri' := abs_sub_le (score C (oracle p g h f')) (score C (oracle p g h f)) (score C (oracle p g h' f))
  have factor : 0 ≤ 2*(q:ℝ) := by positivity
  have da := (hd f').trans (mul_le_mul_of_nonneg_left (a f') factor)
  have db := hf.trans (mul_le_mul_of_nonneg_left b factor)
  have dc := (hd f).trans (mul_le_mul_of_nonneg_left (a f) factor)
  rw [abs_sub_comm] at da db
  have chain := tri.trans (add_le_add da (tri'.trans (add_le_add db dc)))
  simp only [mul_add,add_assoc]
  exact chain

end
end Frodo.Security.Figure5QuantumCPA
