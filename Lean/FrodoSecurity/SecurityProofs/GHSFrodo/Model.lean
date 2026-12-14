import SecurityProofs.PKE.Theorem3

/-! Independent-design FrodoPKE. One block contains the public key of
one user and c sets of ciphertext rows before addition of the message.
The construction never includes the secret key in the test's view. -/
namespace Frodo.Security.GHSFrodo
open Frodo.Algebraic PKE
noncomputable section

abbrev Raw (d n : ℕ) := Fin 8 → Row d n
abbrev Block (d n c : ℕ) := Design d n × (Fin c → Raw d n)

def publicLaw (χ : PMF (Residue d)) (n : ℕ) : PMF (Design d n) :=
  (drawA d n).bind fun a => (Hybrid.inds 8 (fun _ => lweCol χ a)).map fun b => (a,b)

def rowLaw (χ : PMF (Residue d)) (X : Design d n) : PMF (Raw d n) :=
  Hybrid.inds 8 (fun _ => lweRow χ X)

def uniformRows (X : Design d n) : PMF (Raw d n) :=
  Hybrid.inds 8 (fun _ => flatRow d n X)

def realBlock (χ : PMF (Residue d)) (n c : ℕ) : PMF (Block d n c) :=
  (publicLaw χ n).bind fun X =>
    (Hybrid.inds c (fun _ => rowLaw χ X)).map fun rs => (X,rs)

def idealBlock (d n c : ℕ) : PMF (Block d n c) :=
  (drawDesign d n).bind fun X =>
    (Hybrid.inds c (fun _ => uniformRows X)).map fun rs => (X,rs)

def batch {d n c u : ℕ} (D : PMF (Block d n c)) (T : (Fin u → Block d n c) → PMF Bool) :=
  (Hybrid.inds u (fun _ => D)).bind T

end
end Frodo.Security.GHSFrodo
