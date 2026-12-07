import SecurityProofs.Quantum.ExtractDatabase
import SecurityProofs.Figure5.CipherAtom

/-! At a fixed user's public key and a fixed target ciphertext and salt, a
Figure 5 G₂ answer holds an encryption seed and a prekey. Only the seed is
used to check the re-encryption. Addresses outside the encoded digest/salt
slice have an empty extraction fiber. -/
namespace Frodo.Security.QuantumExtract
open Games Figure5CipherAtom Figure5Profile
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
variable {X PK SK C M R K A E W : Type} [LinearOrder X] [Fintype X]
  [Fintype R] [Nonempty R] [Fintype K] [Nonempty K] [DecidableEq C]
  [Fintype A] [Fintype E] [Fintype W]
set_option linter.unusedSectionVars false

def decapFiber (PKE : ExplicitPKE PK SK C M R) (pk : PK) (c : C) (decode : X → Option M)
    (x : X) : Finset (R × K) :=
  (decode x).elim ∅ fun m => Finset.univ.filter (fun y => PKE.encrypt pk m y.1 = c)

theorem decap_mass (PKE : ExplicitPKE PK SK C M R) (pk : PK) (c : C) (decode : X → Option M)
    (x : X) : ((decapFiber (K:=K) PKE pk c decode x).card:ℝ)/Fintype.card (R × K) =
      (decode x).elim 0 (fun m => atom PKE pk m c) := by
  cases h : decode x with
  | none => simp [decapFiber,h]
  | some m =>
    let s := Finset.univ.filter (fun r => PKE.encrypt pk m r = c)
    have eq : decapFiber (K:=K) PKE pk c decode x = s.product Finset.univ := by
      ext y
      simp [s,decapFiber,h]
    have k0 : (Fintype.card K:ℝ)≠0 := by exact_mod_cast Fintype.card_ne_zero
    rw [eq,show (s.product (Finset.univ : Finset K)).card = s.card*Finset.univ.card from Finset.card_product _ _,Fintype.card_prod]
    simp only [Finset.card_univ,Nat.cast_mul]
    rw [mul_div_mul_right _ _ k0]
    simp [atom,DeferredSampling.mean,eqScore,←Finset.sum_filter,s]

/-- The exact finite G₂ input encoding for one user's digest and one salt. -/
def parseSlice (p : Profile) (d : Field p) (s : Salt p) (input : List Bool) : Option (Field p) :=
  if h : ∃ m, (wire p).digest d ++ (wire p).msg m ++ (wire p).salt s = input then
    some h.choose else none

theorem parseSlice_valid (p : Profile) (d : Field p) (s : Salt p) (m : Field p) :
    parseSlice p d s ((wire p).digest d ++ (wire p).msg m ++ (wire p).salt s) = some m := by
  have h : ∃ m', (wire p).digest d ++ (wire p).msg m' ++ (wire p).salt s =
      (wire p).digest d ++ (wire p).msg m ++ (wire p).salt s := ⟨m,rfl⟩
  rw [parseSlice,dif_pos h]
  apply congrArg some
  have e := h.choose_spec
  have em : (wire p).msg h.choose = (wire p).msg m := List.append_cancel_left (List.append_cancel_right e)
  exact Figure5Wire.field_inj p.secBytes em

/-- The conditional collision cap is proved separately in the Figure 5 PKE
model. It is valid for any fixed seeded encryption generator. -/
theorem frodo_extraction (p : Profile) (pr : Frodo.Ietf.Primitives) (pk : Pub p) (d : Field p)
    (s : Salt p) (c : Body p) (m₀ : Field p) (input : X → List Bool)
    (answer : Seed p × Field p → Equiv.Perm A) (out : Option X → Equiv.Perm E)
    (v : World X (Seed p × Field p) A E W) :
    let S := decapFiber (pke p pr) pk c (parseSlice p d s ∘ input)
    ‖readRO answer (readExt S out v) - readExt S out (readRO answer v)‖ ≤
      (8*Real.sqrt 2 * Real.sqrt (cap (pke p pr) pk m₀))*‖v‖ := by
  intro S
  apply query_extraction_prob
  intro x
  dsimp only [S]
  rw [decap_mass]
  cases e : (parseSlice p d s ∘ input) x with
  | none => exact Real.sqrt_nonneg _
  | some m => exact profile_atom p pr pk m m₀ c

end
end Frodo.Security.QuantumExtract
