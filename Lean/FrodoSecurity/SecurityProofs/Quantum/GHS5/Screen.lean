import SecurityProofs.Quantum.GHS5.Game
import SecurityProofs.Quantum.GHS5.Ordinary

/-! A user-indexed prohibition permits a replay under a different user with
the same public key. The reduction can stop on key collisions. This costs
at most half the collision probability in the fair-bit convention. -/
namespace Frodo.Security.GHS5
open QuantumDecapInstrument QuantumPuncture QuantumDecapInstrument.Sequence
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 550000
set_option maxRecDepth 5000

variable {PK SK M R C S K Z : Type} {u c : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]

open Figure5MixtureSecurity SHAKEMatrix

private theorem mass_split {I V : Type} [Fintype I] [NormedAddCommGroup V]
    (a : I → ℝ) (w : I → V) (v : V) (tot : ∑ i, ‖w i‖^2 = ‖v‖^2)
    (bounds : ∀ i, 0 ≤ a i ∧ a i ≤ ‖w i‖^2) :
    0 ≤ ∑ i, a i ∧ ∑ i, a i ≤ ‖v‖^2 :=
  ⟨Finset.sum_nonneg fun i _ => (bounds i).1,
    (Finset.sum_le_sum fun i _ => (bounds i).2).trans_eq tot⟩

private theorem real_mass {X : Type} [LinearOrder X] [Fintype X] (t : Tree X R Z)
    (v : Ket X R Z) : 0 ≤ t.real v ∧ t.real v ≤ ‖v‖^2 := by
  induction t generalizing v with
  | done E =>
    refine ⟨QROM.acceptMass_nonneg .., ?_⟩
    rw [Tree.real, PiLp.norm_sq_eq_of_L2 (fun _ : Z × DB X R => ℂ)]
    exact Finset.sum_le_sum_of_subset_of_nonneg (Finset.subset_univ _) fun _ _ _ => sq_nonneg _
  | gate U t ih => simpa only [Tree.real,compute_norm] using ih (compute U v)
  | read P t ih => simpa only [Tree.real,LinearIsometryEquiv.norm_map] using ih (Sequence.query P v)
  | observe l t ih =>
    rw [Tree.real]
    exact mass_split _ _ _ (Measured.visible_total l v) (fun i => ih i _)
  | draw x z t ih =>
    rw [Tree.real]
    exact mass_split _ _ _ (cut_total x (fun o => o.getD z) v) (fun i => ih i _)
  | decap r t ih =>
    rw [Tree.real]
    exact mass_split _ _ _ (cut_total r.x r.pred v) (fun b => ih (r.answer b) _)

theorem Plan.key_rule (P : STU.Base PK SK C M R) (pk : Fin u → PK) (sk : Fin u → SK)
    (inj : Function.Injective pk) (z : R) (salt : Slot u c → S) (w : Tape u c PK M C S K)
    (b : Bool) (a : Plan u c PK M R C S K Z) (l : History u C S) :
    a.compile P pk sk z salt w b false l = a.compile P pk sk z salt w b true l := by
  have rule (i : Fin u) (ct : C) (s : S) (h : History u C S) :
      forbidden false pk h i ct s = forbidden true pk h i ct s := by
    simp [forbidden,inj.eq_iff]
  induction a generalizing l <;> simp only [compile,rule, *]

def Tree.plain {X : Type} [LinearOrder X] [Fintype X] (t : Tree X R Z) (ψ : State Z) :=
  mean (flat (X → R)) fun f => t.ordinary f ψ

theorem Tree.plain_eq {X : Type} [LinearOrder X] [Fintype X] (t : Tree X R Z) (ψ : State Z) :
    t.plain ψ = t.real (uniformTable ψ) := (t.real_eq ψ).symm

namespace Adversary

def screen (A : Adversary u c PK M R C S K Z) : Adversary u c PK M R C S K Z where
  initial := A.initial
  unit := A.unit
  plan pk := if Function.Injective pk then A.plan pk else .done ∅

theorem screen_bounded (A : Adversary u c PK M R C S K Z) {g h d : ℕ} (cap : A.Bounded g h d) :
    A.screen.Bounded g h d := by
  intro pk
  simp only [screen]
  split
  · exact cap pk
  · trivial

/-- Ordinary QROM, with one sampled G table and one fixed H table.
byKey=false uses the original per-user exclusion list. -/
def trial (A : Adversary u c PK M R C S K Z) (P : STU.Base PK SK C M R)
    (pk : Fin u → PK) (sk : Fin u → SK) (z : R) (salt : Slot u c → S)
    (w : Tape u c PK M C S K) (b byKey : Bool) :=
  ((A.plan pk).compile P pk sk z salt w b byKey []).plain (A.initial pk)

theorem trial_range (A : Adversary u c PK M R C S K Z) (P : STU.Base PK SK C M R)
    (pk : Fin u → PK) (sk : Fin u → SK) (z : R) (salt : Slot u c → S)
    (w : Tape u c PK M C S K) (b byKey : Bool) :
    0 ≤ A.trial P pk sk z salt w b byKey ∧ A.trial P pk sk z salt w b byKey ≤ 1 := by
  unfold trial
  rw [Tree.plain_eq]
  have h := real_mass ((A.plan pk).compile P pk sk z salt w b byKey []) (uniformTable (A.initial pk))
  rwa [uniform_norm,A.unit,one_pow] at h

def margin (A : Adversary u c PK M R C S K Z) (P : STU.Base PK SK C M R)
    (pk : Fin u → PK) (sk : Fin u → SK) (z : R) (salt : Slot u c → S)
    (w : Tape u c PK M C S K) (byKey : Bool) :=
  A.trial P pk sk z salt w true byKey - A.trial P pk sk z salt w false byKey

theorem screen_gap (A : Adversary u c PK M R C S K Z) (P : STU.Base PK SK C M R)
    (pk : Fin u → PK) (sk : Fin u → SK) (z : R) (salt : Slot u c → S)
    (w : Tape u c PK M C S K) :
    |A.margin P pk sk z salt w false - A.screen.margin P pk sk z salt w true| ≤
      if Function.Injective pk then 0 else 1 := by
  by_cases inj : Function.Injective pk
  · simp only [margin,trial,screen,if_pos inj,Plan.key_rule P pk sk inj,sub_self,abs_zero,le_refl]
  · have zero (b : Bool) : A.screen.trial P pk sk z salt w b true = 0 := by
      simp [trial,screen,inj,Plan.compile,Tree.plain_eq,Tree.real,QROM.acceptMass]
    simp only [margin,zero,sub_self,sub_zero,if_neg inj]
    have pos := A.trial_range P pk sk z salt w true false
    have neg := A.trial_range P pk sk z salt w false false
    exact abs_le.mpr (by constructor <;> linarith)
end Adversary

end
end Frodo.Security.GHS5
