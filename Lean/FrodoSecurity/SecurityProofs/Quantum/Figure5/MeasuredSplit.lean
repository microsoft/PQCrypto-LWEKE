import SecurityProofs.Quantum.Figure5.MeasuredTag
import SecurityProofs.Quantum.Figure5.ExtractPinned
import SecurityProofs.Quantum.ChallengeRead
import SecurityProofs.Quantum.MeasuredScale
import SecurityProofs.Quantum.MeasuredQuerySwap

/-! Reading the initially uniform ordinary derivation table at the honest
challenge address pins that answer and preserves every other uniform cell.
The challenger's measured pair remains on a private scratch register. -/
namespace Frodo.Security.Figure5MeasuredCCA
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument
open QuantumDecapInstrument.Sequence QuantumExtract
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
local instance (priority := 2000) splitDeriveEq (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _
set_option maxHeartbeats 150000
set_option maxRecDepth 6500
set_option linter.unusedSectionVars false
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]
open private Sequence.update from SecurityProofs.Quantum.DecapCircuit

private theorem answer_at (a : Derive p) (ψ : State Z) (t : Option (Pair p)) (z : Z) (db : DB (Derive p) (Pair p)) :
    MeasNoRecord.applyPort (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) (challengePort (p:=p) (Z:=Z) a) (uniformTable (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) (fresh (p:=p) ψ)) ((t,z),db) =
      if t=db a then uniformTable (X:=Derive p) (Y:=Pair p) (Z:=Z) ψ (z,db) else 0 := by
  let call := challengePort (p:=p) (Z:=Z) a
  change uniformTable (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) (fresh (p:=p) ψ) (((Sequence.update call (db a)).symm (t,z)),db) = _
  cases e : db a with
  | none =>
    cases t <;> simp [Sequence.update,uniformTable,tensor,fresh]
  | some y =>
    have zero (t : Option (Pair p)) : Equiv.swap none (some y) t = none ↔ t=some y := by
      constructor
      · intro h; have v := congrArg (Equiv.swap none (some y)) h; simpa using v
      · rintro rfl; simp
    change (∏ x, QuantumExtract.flat (Pair p) (db x))*
      (if Equiv.swap none (some y) t = none then ψ z else 0) = _
    by_cases h : t=some y <;> simp [zero,h,uniformTable,tensor]

private theorem pin_at (a : Derive p) (y : Pair p) (ψ : State Z) (db : DB (Derive p) (Pair p)) (z : Z) :
    (if db a=some y then uniformTable (X:=Derive p) (Y:=Pair p) (Z:=Z) ψ (z,db) else 0) =
      QuantumChallengeCell.amplitude (Pair p)*Figure5ExtractReply.pinned a y ψ (z,db) := by
  let F := QuantumExtract.flat (Pair p)
  let s := Finset.univ.erase a
  have rest : (∏ i ∈ s, (if i=a then QuantumChallengeCell.stored y else F) (db i)) =
      ∏ i ∈ s, F (db i) := Finset.prod_congr rfl fun i m => by rw [if_neg (Finset.ne_of_mem_erase m)]
  change (if db a=some y then (∏ i, F (db i))*ψ z else 0) = QuantumChallengeCell.amplitude (Pair p)*((∏ i, (if i=a then QuantumChallengeCell.stored y else F) (db i))*ψ z)
  rw [←Finset.mul_prod_erase Finset.univ (fun i => F (db i)) (Finset.mem_univ a),
    ←Finset.mul_prod_erase Finset.univ (fun i => (if i=a then QuantumChallengeCell.stored y else F) (db i)) (Finset.mem_univ a),rest]
  by_cases eq : db a=some y
  · simp [s,eq,F,QuantumChallengeCell.stored,QuantumChallengeCell.amplitude,QuantumExtract.flat,mul_assoc]
  · simp [eq,QuantumChallengeCell.stored,PiLp.single_apply,Ne.symm eq]

/-- The joint Born amplitude of one honest private challenge measurement. -/
theorem pair_branch (a : Derive p) (y : Pair p) (w o : Z) (ψ : State Z) :
    Measured.visible (fun t : Work p Z => (t.1,w)) (MeasNoRecord.applyPort (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) (challengePort (p:=p) (Z:=Z) a) (uniformTable (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) (fresh (p:=p) ψ))) (some y,o) =
      if w=o then QuantumChallengeCell.amplitude (Pair p) • tag (p:=p) (Z:=Z) y (Figure5ExtractReply.pinned (p:=p) a y ψ) else 0 := by
  ext ⟨⟨t,z⟩,db⟩
  simp only [Measured.visible,WithLp.equiv_symm_apply,PiLp.toLp_apply]
  rw [answer_at]
  by_cases h : w=o
  · subst o
    simp only [if_true,Prod.mk.injEq,and_true,PiLp.smul_apply,smul_eq_mul,tag,WithLp.equiv_symm_apply,PiLp.toLp_apply]
    by_cases e : t=some y
    · subst t
      simpa only [if_true,eq_comm (a:=some y)] using pin_at a y ψ db z
    · simp [e]
  · simp [h,Prod.ext_iff]

private theorem amplitude_sq (Y : Type) [Fintype Y] : ‖QuantumChallengeCell.amplitude Y‖^2 = (Fintype.card Y : ℝ)⁻¹ := by
  simp [QuantumChallengeCell.amplitude,Complex.norm_real,Real.norm_eq_abs,sq_abs,inv_pow,Real.sq_sqrt]

theorem read_pair (mode : Measured.Mode) (pr : Ietf.Primitives)
    (a : Derive p) (w : Z) (ψ : State Z) (tail : Pair p → Measured.Tree p (Derive p) (Work p Z)) :
    Measured.run mode pr (.read (challengePort (p:=p) (Z:=Z) a)
      (.observe (fun t : Work p Z => (t.1,w)) (fun t => match t.1 with
        | none => .done ∅ | some y => tail y)))
      (uniformTable (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) (fresh (p:=p) ψ)) =
      Figure5MixtureSecurity.mean (PMF.uniformOfFintype (Pair p))
        (fun y => Measured.run mode pr (tail y) (tag y (Figure5ExtractReply.pinned a y ψ))) := by
  have zero (T : Measured.Tree p (Derive p) (Work p Z)) : Measured.run mode pr T 0=0 := by
    simpa using (Measured.run_smul mode pr T 0 0)
  rw [Measured.run,Measured.run,Fintype.sum_prod_type,Fintype.sum_option]
  have folded (v : Ket (Derive p) (Pair p) (Work p Z)) :
      query (challengePort (p:=p) (Z:=Z) a) v =
        MeasNoRecord.applyPort (challengePort (p:=p) (Z:=Z) a) v := rfl
  simp only [Measured.run,folded]
  simp only [QROM.acceptMass,Finset.sum_empty,Finset.sum_const_zero,zero_add,pair_branch,apply_ite,
    Measured.run_smul,zero,Finset.sum_ite_eq,Finset.mem_univ,if_true]
  simp only [Figure5MixtureSecurity.mean,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,ENNReal.toReal_natCast]
  simp only [amplitude_sq]

/-- For a challenge issued before any oracle call the program's measured
continuation has exactly the uniform mixture of pinned derivation tables. -/
theorem given_pair (pr : Ietf.Primitives) (u : Setup p) (real : Bool)
    (w : Z) (tail : Cipher p → Field p → Program p Z false) (ψ : State Z) :
    Measured.run .sim pr (lower pr u real w (.challenge tail) none)
        (uniformTable (X:=Derive p) (Y:=Pair p) (Z:=Work p Z) (fresh (p:=p) ψ)) =
      Figure5MixtureSecurity.mean (PMF.uniformOfFintype (Pair p)) (fun y =>
        let e := publication pr u real y
        Measured.run .sim pr (lower pr u real w (tail e.1 e.2) (some e.1))
          (tag (p:=p) y (Figure5ExtractReply.pinned (targetAddress u) y ψ))) := by
  let after := fun y => let e := publication pr u real y
                        lower pr u real w (tail e.1 e.2) (some e.1)
  apply Eq.trans _ (read_pair .sim pr (targetAddress u) w ψ after)
  rw [lower]
  apply congrArg (fun t => Measured.run .sim pr t (uniformTable (fresh (p:=p) ψ)))
  congr 2

end
end Frodo.Security.Figure5MeasuredCCA
