import SecurityProofs.Shared.SHAKEMatrix
import SecurityProofs.Figure5.FreshMatrixUniform

/-! Programming the public seed of an ideal matrix generator. The
continuation receives the complete decoded Gen table, so it can make more
matrix queries in either stage of an experiment. -/
namespace Frodo.Security.Figure5FreshMatrixOracle
open Frodo Algebraic SHAKEMatrix
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option maxRecDepth 6000
set_option maxHeartbeats 500000

open private SHAKEMatrix.flat_pair from SecurityProofs.Shared.SHAKEMatrix

/-- At a fixed seed, an independent matrix can be installed in a fresh
uniform auxiliary table, preserving the joint distribution of the
published matrix and all subsequent table reads. -/
theorem program {S M : Type} {X : Type*} [Fintype S] [inst : DecidableEq S] [Fintype M] [Nonempty M]
    (s : S) (K : (S → M) → M → PMF X) :
    (flat (S → M)).bind (fun G => K G (G s)) =
      (flat M).bind fun a => (flat (S → M)).bind fun G => K (Function.update G s a) a := by
  have hi : inst = Classical.typeDecidableEq S := Subsingleton.elim _ _
  subst inst
  have h := congrArg (fun D : PMF (M × (S → M)) => D.bind fun q => K q.2 q.1)
    (PublicMatrixROM.program (M:=M) s)
  change ((flat ((S → M) × M)).map _).bind _ = ((flat ((S → M) × M)).map _).bind _ at h
  rw [← SHAKEMatrix.flat_pair (S → M) M] at h
  simp only [PMF.bind_map,PMF.bind_bind,Function.comp_def,PMF.bind_const] at h
  exact h.trans (PMF.bind_comm ..)

abbrev Table (p : Profile) := SHAKEMatrix.Seed → Mat p.d p.n p.n

/-- The raw table supplies replies at the SHAKE128 row addresses used by
Gen. A continuation can inspect every decoded matrix, including queries at
seeds other than the one in the challenge. -/
theorem shake_at (p : Profile) (method : p.generator = .shake) (s : SHAKEMatrix.Seed)
    (K : Table p → Mat p.d p.n p.n → PMF X) :
    (flat (RawOracle p)).bind (fun t => K (expanded p t) (expanded p t s)) =
      (PKE.drawA p.d p.n).bind fun a => (flat (Table p)).bind fun G => K (Function.update G s a) a := by
  calc
    _ = ((flat (RawOracle p)).map (expanded p)).bind (fun G => K G (G s)) := by rw [PMF.bind_map]; rfl
    _ = _ := by rw [SHAKEMatrix.oracle_law p method]; exact program (M:=Mat p.d p.n p.n) s K

/-- Any independent public seed law may be used. The seeded experiment and
the programmed uniform-matrix experiment have equal full output laws. -/
theorem shake_publish (p : Profile) (method : p.generator = .shake) (D : PMF SHAKEMatrix.Seed)
    (K : SHAKEMatrix.Seed → Table p → Mat p.d p.n p.n → PMF X) :
    (D.bind fun s => (flat (RawOracle p)).bind fun t => K s (expanded p t) (expanded p t s)) =
      D.bind fun s => (PKE.drawA p.d p.n).bind fun a =>
        (flat (Table p)).bind fun G => K s (Function.update G s a) a :=
  congrArg D.bind (funext fun s => shake_at p method s (K s))

open Figure5FreshMatrix

/-- Ordinary IND-CPA for participants whose public generator input is the
seed and its matrix. The complete winning-bit distributions coincide. -/
theorem shake_indCPA (p : Profile) (method : p.generator = .shake)
    (χ : PMF (Residue p.d)) (D : PMF SHAKEMatrix.Seed)
    (A : SHAKEMatrix.Seed → PKE.Adversary p.d p.n Msg St) (enc : Msg → Mat p.d 8 8) :
    (D.bind fun s => (flat (RawOracle p)).bind fun t =>
      matrixGame χ (A s) enc (expanded p t s)) =
      PKE.indCpaGame χ (retainSeed D A) enc := by
  rw [← independent_eq]
  apply congrArg D.bind
  funext s
  rw [← matrix_law p method s,PMF.bind_map]
  rfl

/-- The participant can access every matrix in its Gen oracle. Carry the
challenger's public matrix into the guessing stage so both stages receive
the same programmed table. -/
def withOracle (p : Profile)
    (A : SHAKEMatrix.Seed → Table p → PKE.Adversary p.d p.n Msg St) (u : SHAKEMatrix.Seed × Table p) :
    PKE.Adversary p.d p.n Msg (Mat p.d p.n p.n × St) where
  choose a b := ((A u.1 (Function.update u.2 u.1 a)).choose a b).map fun t => (t.1,t.2.1,a,t.2.2)
  guess v c := (A u.1 (Function.update u.2 u.1 v.1)).guess v.2 c

def auxiliaryLaw (p : Profile) (D : PMF SHAKEMatrix.Seed) (π : PMF (Table p)) : PMF (SHAKEMatrix.Seed × Table p) :=
  D.bind fun s => π.map (Prod.mk s)

def auxiliary (p : Profile) (D : PMF SHAKEMatrix.Seed) : PMF (SHAKEMatrix.Seed × Table p) :=
  auxiliaryLaw p D (flat (Table p))

private theorem withOracle_game (p : Profile) (χ : PMF (Residue p.d))
    (A : SHAKEMatrix.Seed → Table p → PKE.Adversary p.d p.n Msg St) (s : SHAKEMatrix.Seed)
    (G : Table p) (a : Mat p.d p.n p.n) (enc : Msg → Mat p.d 8 8) :
    matrixGame χ (withOracle p A (s,G)) enc a =
      matrixGame χ (A s (Function.update G s a)) enc a := by
  unfold matrixGame
  apply congrArg (Hybrid.inds 8 (fun _ => PKE.lweCol χ a)).bind
  funext cols
  unfold PKE.columnTest
  apply congrArg (Hybrid.inds 8 (fun _ => PKE.lweRow χ (a,cols))).bind
  funext rows
  simp only [PKE.judge,withOracle,PMF.bind_map,Function.comp_def]

/-- Install the standard challenger's matrix in an auxiliary table drawn from
an arbitrary law. The same auxiliary table supplies all other answers in both stages. -/
theorem programmed_indCPA (p : Profile) (χ : PMF (Residue p.d)) (D : PMF SHAKEMatrix.Seed) (π : PMF (Table p))
    (A : SHAKEMatrix.Seed → Table p → PKE.Adversary p.d p.n Msg St) (enc : Msg → Mat p.d 8 8) :
    (D.bind fun s => (PKE.drawA p.d p.n).bind fun a =>
      π.bind fun G => matrixGame χ (A s (Function.update G s a)) enc a) =
      PKE.indCpaGame χ (retainSeed (auxiliaryLaw p D π) (withOracle p A)) enc := by
  rw [← independent_eq]
  simp only [auxiliaryLaw,PMF.bind_bind,PMF.bind_map,Function.comp_def]
  apply congrArg D.bind
  funext s
  erw [PMF.bind_comm (PKE.drawA p.d p.n) π]
  apply congrArg π.bind
  funext G
  apply congrArg (PKE.drawA p.d p.n).bind
  exact funext (fun a => (withOracle_game p χ A s G a enc).symm)

/-- Program a uniform matrix table inside the ordinary IND-CPA experiment,
retaining the complete table for both adversary stages. -/
theorem uniform_indCPA_shared (p : Profile)
    (χ : PMF (Residue p.d)) (D : PMF SHAKEMatrix.Seed)
    (A : SHAKEMatrix.Seed → Table p → PKE.Adversary p.d p.n Msg St) (enc : Msg → Mat p.d 8 8) :
    (D.bind fun s => (flat (Table p)).bind fun G => matrixGame χ (A s G) enc (G s)) =
      PKE.indCpaGame χ (retainSeed (auxiliary p D) (withOracle p A)) enc := by
  have atSeed (s : SHAKEMatrix.Seed) := program (M:=Mat p.d p.n p.n) s (fun G a => matrixGame χ (A s G) enc a)
  apply (congrArg D.bind (funext atSeed)).trans
  exact programmed_indCPA p χ D (flat (Table p)) A enc

/-- Standard IND-CPA with a simulated full decoded Gen oracle in both
adversary stages. An arbitrary independent seed law is supported. -/
theorem shake_indCPA_shared (p : Profile) (method : p.generator = .shake)
    (χ : PMF (Residue p.d)) (D : PMF SHAKEMatrix.Seed)
    (A : SHAKEMatrix.Seed → Table p → PKE.Adversary p.d p.n Msg St) (enc : Msg → Mat p.d 8 8) :
    (D.bind fun s => (flat (RawOracle p)).bind fun t =>
      matrixGame χ (A s (expanded p t)) enc (expanded p t s)) =
      PKE.indCpaGame χ (retainSeed (auxiliary p D) (withOracle p A)) enc := by
  rw [← uniform_indCPA_shared]
  apply congrArg D.bind
  funext s
  have hlaw : (flat (RawOracle p)).map (expanded p) = flat (Table p) := by
    convert SHAKEMatrix.oracle_law p method
  rw [← hlaw, PMF.bind_map]
  rfl

end
end Frodo.Security.Figure5FreshMatrixOracle
