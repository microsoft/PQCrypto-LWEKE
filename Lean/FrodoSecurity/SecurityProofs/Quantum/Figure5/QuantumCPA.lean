import SecurityProofs.Quantum.Find
import SecurityProofs.Figure5.FreshMatrixOracle
import SecurityProofs.Figure5.G2Collision
import SecurityProofs.Figure5.KeyTypes

/-! Single challenge with the public key already supplied and all quantum
queries after the challenge. The three ideal channels of Figure 5 are
addressed coherently in a single tagged register. -/
namespace Frodo.Security.Figure5QuantumCPA
open Frodo Figure5Profile QROM QuantumHybrid SHAKEMatrix
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section

abbrev Derive (p : Profile) := Field p × Field p × Salt p
abbrev Final (p : Profile) := Body p × Salt p × Field p
abbrev Addr (p : Profile) := Pub p ⊕ (Derive p ⊕ Final p)
abbrev Pair (p : Profile) := Seed p × Field p
abbrev G₁ (p : Profile) := Pub p → Field p
abbrev G₂ (p : Profile) := Derive p → Pair p
abbrev F (p : Profile) := Final p → Field p

local instance bodyFinite (p : Profile) : Fintype (Body p) :=
  Fintype.ofEquiv ((Fin 8 → Fin p.n → Fin (2^p.d)) × (Fin 8 → Fin 8 → Fin (2^p.d)))
    ⟨fun v => ⟨v.1,v.2⟩,fun c => (c.B',c.C),fun _ => rfl,fun _ => rfl⟩
attribute [local instance] Figure5Profile.finitePub

abbrev width (p : Profile) := 8 * (p.seedSEBytes + p.secBytes)
def pad (w : ℕ) (bits : List Bool) : Word w := fun i => bits[i.val]?.getD false

/-- Each read uses the same value as the challenge and the response is
XORed into a common response register. Shorter fields are zero-padded. -/
def oracle (p : Profile) (g : G₁ p) (h : G₂ p) (f : F p) : Addr p → Word (width p)
  | .inl a => pad _ (Figure5Wire.field (g a))
  | .inr (.inl x) => pad _ (Figure5Wire.field (h x).1 ++ Figure5Wire.field (h x).2)
  | .inr (.inr y) => pad _ (Figure5Wire.field (f y))

def encaps (p : Profile) (base : Ietf.Primitives) (g : G₁ p) (h : G₂ p) (f : F p)
    (pk : Pub p) (m : Field p) (s : Salt p) : (Body p × Salt p) × Field p :=
  let v := h (g pk,m,s)
  let c := (pke p base).encrypt pk m v.1
  ((c,s),f (c,s,v.2))

/-- Reading the actual serialized addresses of the fixed Figure 5 oracle
gives exactly the ciphertext and shared secret used by this experiment. -/
theorem fixed_encaps (p : Profile) (base : Ietf.Primitives)
    (T : Games.Tables (Field p) (Seed p) (Field p) (Field p))
    (pk : Pub p) (m : Field p) (s : Salt p) :
    Games.fixedTable T (Games.sfoEncAt (pke p base) (wire p) pk m s) =
      pure (encaps p base (fun a => T.G₁ ((wire p).pk a))
        (fun x => T.G₂ ((wire p).digest x.1 ++ (wire p).msg x.2.1 ++ (wire p).salt x.2.2))
        (fun y => T.F ((wire p).ct y.1 ++ (wire p).salt y.2.1 ++ (wire p).key y.2.2)) pk m s) := by
  rw [Figure5G2Collision.point_enc]
  rfl

/-- Opaque continuation can observe the complete tables and challenge. -/
abbrev Observe (p : Profile) (X : Type) := G₁ p → G₂ p → F p → Body p → Field p → PMF X

def actual (p : Profile) (base : Ietf.Primitives) (pk : Pub p) (m : Field p) (s : Salt p)
    (real : Bool) {X : Type} (obs : Observe p X) : PMF X :=
  (flat (G₁ p)).bind fun g => (flat (G₂ p)).bind fun h => (flat (F p)).bind fun f =>
    let e := encaps p base g h f pk m s
    if real then obs g h f e.1.1 e.2 else (flat (Field p)).bind (obs g h f e.1.1)

def programmed (p : Profile) (base : Ietf.Primitives) (pk : Pub p) (m : Field p) (s : Salt p)
    (real : Bool) {X : Type} (obs : Observe p X) : PMF X :=
  (flat (G₁ p)).bind fun g => (flat (Pair p)).bind fun v => (flat (G₂ p)).bind fun h =>
    (flat (Field p)).bind fun z => (flat (F p)).bind fun f =>
      let c := (pke p base).encrypt pk m v.1
      let h' := Function.update h (g pk,m,s) v
      let f' := if real then Function.update f (c,s,v.2) z else f
      obs g h' f' c z

/-- Exact joint law, including the challenge and both programmed oracle
values. Only the genuine branch also programs the final hash. -/
theorem actual_eq_programmed (p : Profile) (base : Ietf.Primitives) (pk : Pub p)
    (m : Field p) (s : Salt p) (real : Bool) {X : Type} (obs : Observe p X) :
    actual p base pk m s real obs = programmed p base pk m s real obs := by
  unfold actual programmed encaps
  congr 1
  funext g
  let k (h : G₂ p) (v : Pair p) :=
    (flat (F p)).bind fun f =>
      let c := (pke p base).encrypt pk m v.1
      if real then obs g h f c (f (c,s,v.2)) else (flat (Field p)).bind (obs g h f c)
  change (flat (G₂ p)).bind (fun h => k h (h (g pk,m,s))) = _
  rw [Figure5FreshMatrixOracle.program]
  congr 1
  funext v
  congr 1
  funext h
  let c := (pke p base).encrypt pk m v.1
  let h' := Function.update h (g pk,m,s) v
  cases real
  · exact PMF.bind_comm (flat (F p)) (flat (Field p)) _
  · exact Figure5FreshMatrixOracle.program (c,s,v.2) (fun f z => obs g h' f c z)

end
end Frodo.Security.Figure5QuantumCPA
