import SecurityProofs.Quantum.Figure5.ExpansionTransfer.SeededLabels

/-! Exact all-slot connector for arbitrary fixed Gen. These are seeded-design
normal-form decision experiments, not independent-uniform-matrix LWE. -/
namespace Frodo.Security.Figure5SharedRows.Seeded
open Frodo Figure5Profile Figure5QuantumCPA AdaptiveNoise PKE.Rectangular
open Figure5MultiParallelCPA (designToPub bodyToAlg encodeZ)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option maxHeartbeats 750000
set_option maxRecDepth 6500

variable {p : Profile} {u c : ℕ}
local instance : NeZero (2 ^ p.d) := ⟨pow_ne_zero p.d (by norm_num)⟩

abbrev KeyDesign (p : Profile) := Design (2 ^ p.d) p.n 8
abbrev EncLabels (p : Profile) := Fin 8 → Row (2 ^ p.d) p.n 8

def seed (base : Ietf.Primitives) (z : Ietf.Bytes 16) : Ietf.Bytes 16 :=
  (AlgebraicIetf.ops p base).matrixSeed z

def matrix (base : Ietf.Primitives) (z : Ietf.Bytes 16) : Mat (2 ^ p.d) p.n p.n :=
  (LWEBridge.design p.d p.n).symm ((AlgebraicIetf.ops p base).gen (seed (p:=p) base z))

def pub (base : Ietf.Primitives) (z : Fin u → Ietf.Bytes 16) (X : Fin u → KeyDesign p) : Fin u → Pub p :=
  fun j => designToPub p (seed (p:=p) base (z j)) (X j)

def cts (base : Ietf.Primitives) (m : Fin c → Field p) (rs : Fin c → EncLabels p) : Fin c → Body p :=
  fun i => bodyToAlg p (body (rs i) (encodeZ p base (m i)))

def publicDesigns (base : Ietf.Primitives) (z : Fin u → Ietf.Bytes 16) (real : Bool) : PMF (Fin u → KeyDesign p) :=
  Hybrid.inds u fun j =>
    let A := matrix (p:=p) base (z j)
    (Hybrid.inds 8 fun _ => if real then lweCol (table3 p) A else flatCol (2 ^ p.d) p.n A).map (Prod.mk A)

def encLabels (recv : Fin c → Fin u) (X : Fin u → KeyDesign p) (real : Bool) : PMF (Fin c → EncLabels p) :=
  Hybrid.inds c fun i => Hybrid.inds 8 (fun _ => if real then lweRow (table3 p) (X (recv i))
    else flatRow (2 ^ p.d) p.n 8 (X (recv i)))

def event (base : Ietf.Primitives) (z : Fin u → Ietf.Bytes 16) (recv : Fin c → Fin u)
    (m : Fin c → Field p) (test : (Fin u → Pub p) → (Fin c → Body p) → PMF Bool)
    (keyReal encReal : Bool) : PMF Bool :=
  (publicDesigns (p:=p) base z keyReal).bind fun X => (encLabels recv X encReal).bind fun rs =>
    test (pub base z X) (cts base m rs)

def truePublic (base : Ietf.Primitives) (z : Fin u → Ietf.Bytes 16)
    (k : Fin u → Figure5Expansion.Row p .key) : Fin u → Pub p :=
  fun j => (Figure5CoeffPKE.keyAt p base (z j) (readSlots p .key (k j))).1

def trueBody (base : Ietf.Primitives) (recv : Fin c → Fin u) (m : Fin c → Field p)
    (pk : Fin u → Pub p) (e : Fin c → Figure5Expansion.Row p .enc) : Fin c → Body p :=
  fun i => Figure5CoeffPKE.encAt p base (pk (recv i)) (m i) (readSlots p .enc (e i))

/-- Exact independent-raw-row game in the two seeded LWE event games' notation.
A tester may allocate its own ambient raw table (or any extra independent
coins) inside `test`, after its public design and label inputs are known. -/
theorem real_eq_raw (base : Ietf.Primitives) (z : Fin u → Ietf.Bytes 16) (recv : Fin c → Fin u)
    (m : Fin c → Field p) (test : (Fin u → Pub p) → (Fin c → Body p) → PMF Bool) :
    event base z recv m test true true =
      (Hybrid.inds u (fun _ => rowLaw p .key)).bind fun rk =>
        (Hybrid.inds c (fun _ => rowLaw p .enc)).bind fun re =>
          let pk := truePublic base z rk
          test pk (trueBody base recv m pk re) := by
  let Mk := fun (rk : Fin u → Figure5Expansion.Row p .key) (j : Fin u) => let A := matrix (p:=p) base (z j); (A,columnsFrom p A (rk j))
  have keyLaw : (Hybrid.inds u (fun _ => rowLaw p .key)).map Mk = publicDesigns (p:=p) base z true := by
    refine (Hybrid.inds_map u (fun _ => rowLaw p .key) (fun j b => let A := matrix (p:=p) base (z j); (A,columnsFrom p A b))).trans ?_
    apply congrArg (Hybrid.inds u); funext j
    simp only [publicDesigns,if_true]
    rw [←columns_law,PMF.map_comp]; rfl
  unfold event
  rw [←keyLaw,PMF.bind_map]
  apply congrArg (Hybrid.inds u (fun _ => rowLaw p .key)).bind; funext rk
  let X : Fin u → KeyDesign p := Mk rk
  have pkLaw : pub base z X = truePublic base z rk := by
    funext j; exact key_publication p base (z j) (rk j)
  let Enc := fun (re : Fin c → Figure5Expansion.Row p .enc) (i : Fin c) => rowsFrom p (X (recv i)) (re i)
  have encLaw : (Hybrid.inds c (fun _ => rowLaw p .enc)).map Enc = encLabels recv X true := by
    refine (Hybrid.inds_map c (fun _ => rowLaw p .enc) (fun i r => rowsFrom p (X (recv i)) r)).trans ?_
    apply congrArg (Hybrid.inds c); funext i
    exact rows_law p (X (recv i))
  change (encLabels recv X true).bind (fun rs => test (pub base z X) (cts base m rs)) = _
  rw [←encLaw,PMF.bind_map]
  apply congrArg (Hybrid.inds c (fun _ => rowLaw p .enc)).bind; funext re
  change test (pub base z X) (cts base m (Enc re)) = _
  have ctLaw : cts base m (Enc re) = trueBody base recv m (pub base z X) re := by
    funext i
    apply enc_publication
    exact ((LWEBridge.design p.d p.n).apply_symm_apply _).symm
  rw [ctLaw,pkLaw]

/-- A tight `1+1` normal-form event reduction for the *given seeded design*.
Each term is an explicit matrix-sample experiment; standard uniform-A LWE
requires a separate change of Gen. -/
theorem event_gap (base : Ietf.Primitives) (z : Fin u → Ietf.Bytes 16) (recv : Fin c → Fin u)
    (m : Fin c → Field p) (test : (Fin u → Pub p) → (Fin c → Body p) → PMF Bool) :
    |Hybrid.win (event base z recv m test true true) - Hybrid.win (event base z recv m test false false)| ≤
      |Hybrid.win (event base z recv m test true true) - Hybrid.win (event base z recv m test false true)| +
      |Hybrid.win (event base z recv m test false true) - Hybrid.win (event base z recv m test false false)| :=
  abs_sub_le _ _ _

end
end Frodo.Security.Figure5SharedRows.Seeded
