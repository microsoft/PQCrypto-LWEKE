import SecurityProofs.Quantum.MeasuredFreshPrefix

/-! Unitary prechallenge preparations of a shared compressed random oracle.
Coherent lookup can occupy one new address. Any operation controlled by the
compressed database, including a reversible extraction record, preserves
the support count. -/
namespace Frodo.Security.QuantumDecapInstrument.Sparse
open QuantumExtract QuantumPuncture Sequence
open scoped Classical
noncomputable section
set_option maxHeartbeats 600000
set_option linter.unusedSectionVars false
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

theorem compressed_twice (v : Ket X Y Z) : asCompressed (X:=X) (Y:=Y) (Z:=Z) (asCompressed v)=v := by
  ext ⟨z,db⟩
  exact congrFun (congrFun (change_twice Finset.univ.toList (amplitude v)) db) z

def controlled (U : DB X Y → Unitary Z) : Unitary (Z × DB X Y) :=
  let e := LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ (Equiv.prodComm Z (DB X Y))
  (e.trans (QuantumChallengeCell.act U)).trans e.symm

theorem controlled_at (U : DB X Y → Unitary Z) (v : Ket X Y Z) (z : Z) (db : DB X Y) :
    controlled U v (z,db)=U db ((WithLp.equiv 2 _).symm fun j => v (j,db)) z := by
  simp only [controlled,LinearIsometryEquiv.trans_apply,LinearIsometryEquiv.piLpCongrLeft_symm]; rfl

inductive Preparation (X Y Z : Type) [Fintype Z] where
  | start (ψ : State Z) (unit : ‖ψ‖=1)
  | read (prior : Preparation X Y Z) (P : Port X Y Z)
  | localGate (prior : Preparation X Y Z) (U : DB X Y → Unitary Z)

def prepared : Preparation X Y Z → Ket X Y Z
  | .start ψ _ => uniformTable ψ
  | .read pre P => MeasNoRecord.applyPort P (prepared pre)
  | .localGate pre U => asCompressed (X:=X) (Y:=Y) (Z:=Z) (controlled (X:=X) (Y:=Y) (Z:=Z) U (asCompressed (X:=X) (Y:=Y) (Z:=Z) (prepared pre)))

def cost : Preparation X Y Z → ℕ
  | .start _ _ => 0
  | .read t _ => cost t+1
  | .localGate t _ => cost t

theorem prepared_norm (T : Preparation X Y Z) : ‖prepared T‖=1 := by
  induction T with
  | start ψ unit => exact (uniform_norm (X:=X) (Y:=Y) ψ).trans unit
  | read pre P ih => exact ((Sequence.query P).norm_map _).trans ih
  | localGate pre U ih => simp only [prepared,compressed_norm,LinearIsometryEquiv.norm_map,ih]

theorem prepared_limited (T : Preparation X Y Z) : limited (cost T) (prepared T) := by
  induction T with
  | start ψ _ => exact uniform (X:=X) (Y:=Y) ψ
  | read pre P ih => exact read P _ _ ih
  | localGate pre U ih =>
    intro db z over
    change asCompressed (X:=X) (Y:=Y) (Z:=Z) (asCompressed (X:=X) (Y:=Y) (Z:=Z) (controlled (X:=X) (Y:=Y) (Z:=Z) U (asCompressed (X:=X) (Y:=Y) (Z:=Z) (prepared pre)))) (z,db)=0
    rw [compressed_twice,controlled_at]
    have zero : ((WithLp.equiv 2 _).symm (fun j => asCompressed (X:=X) (Y:=Y) (Z:=Z) (prepared pre) (j,db))) = (0 : State Z) := by
      ext j; exact ih db j over
    rw [zero,map_zero]; rfl

end
end Frodo.Security.QuantumDecapInstrument.Sparse
