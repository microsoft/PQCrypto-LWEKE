import SecurityProofs.Quantum.Figure5.MeasuredCompileLocal

/-! Source queries and visible measurements in the compressed basis. Outside
the queried hidden row, coherent G₂ lookup preserves and commutes with
planting the challenge. -/
namespace Frodo.Security.Figure5MeasuredCompiler
open Frodo Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA QuantumDecapInstrument
open QuantumPuncture QuantumChallengeCell Sequence
open QuantumExtract (Amplitudes basisChange compressedAt plainAt switch)
open private Sequence.update Sequence.fixed_inv Sequence.atTable from SecurityProofs.Quantum.DecapCircuit
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 70000
set_option maxRecDepth 6000
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
variable {X Y Z : Type} [Fintype X] [LinearOrder X] [Fintype Y] [Nonempty Y] [Fintype Z]

def compressedRead (P : Port X Y Z) (v : Ket X Y Z) : Ket X Y Z := changeDB (X:=X) (Y:=Y) (Z:=Z) (MeasNoRecord.applyPort P (changeDB (X:=X) (Y:=Y) (Z:=Z) v))

theorem compressedRead_at (P : Port X Y Z) (v : Ket X Y Z) (z : Z) (d : QuantumDecapInstrument.DB X Y) :
    compressedRead P v (z,d)=Growth.read P (Sequence.amplitude v) d z := by
  have k := Growth.compress_transform P (changeDB v) (MeasNoRecord.applyPort P (changeDB (X:=X) (Y:=Y) (Z:=Z) v)) (by rfl)
  have c : compress (changeDB v)=Sequence.amplitude v := by funext db j; exact congrArg (fun s : Ket X Y Z => s (j,db)) (change_twice_ket v)
  rw [c] at k
  exact congrFun (congrFun k d) z

theorem compressedRead_sum (P : Port X Y Z) (v : Ket X Y Z) (z : Z) (d : QuantumDecapInstrument.DB X Y) :
    let x := P.address z
    compressedRead P v (z,d)= ∑ i : Option Y, QuantumExtract.matrixEntry (QuantumExtract.decompress Y) (d x) i *
        ∑ j : Option Y, QuantumExtract.matrixEntry (QuantumExtract.decompress Y) i j *
          v (((Sequence.update P i).symm z),Function.update d x j) := by
  intro x
  rw [compressedRead_at]
  simp only [Growth.read,QuantumExtract.addressed,compressedAt,plainAt,switch,Sequence.amplitude,x]
  have same : (fun i j : X => Classical.propDecidable (i=j))=(inferInstance : LinearOrder X).toDecidableEq := Subsingleton.elim _ _
  have self (o : Option Y) : Function.update d (P.address z) o (P.address z)=o := Function.update_self .. 
  have idem (i j : Option Y) : Function.update (Function.update d (P.address z) i) (P.address z) j=Function.update d (P.address z) j := Function.update_idem ..
  apply Finset.sum_congr rfl;intro i _
  apply congrArg (_ * ·)
  apply Finset.sum_congr rfl; intro j _
  rw [Function.update_self,Function.update_idem]

theorem read_off (P : Port X Y Z) (a : X) (v : Ket X Y Z)
    (off : ∀ z, P.address z=a → ∀ d, v (z,d)=0) (z : Z) (eq : P.address z=a) (d) :
    compressedRead P v (z,d)=0 := by
  rw [compressedRead_sum]
  simp [off _ ((Sequence.fixed_inv P _ _).trans eq)]

theorem read_survives (P : Port X Y Z) (a : X) (y : Y) (v : Ket X Y Z) (vac : Vac a v)
    (off : ∀ z, P.address z=a → ∀ d, v (z,d)=0) :
    Vac a (compressedRead P v) ∧ compressedRead P (frame a y v)=frame a y (compressedRead P v) := by
  constructor
  · intro z d occ
    by_cases e : P.address z=a
    · exact read_off P a v off z e d
    · rw [compressedRead_sum]
      have zero (i j : Option Y) : v (((Sequence.update P i).symm z),Function.update d (P.address z) j)=0 := by
        apply vac
        rwa [Function.update_of_ne (Ne.symm e)]
      simp only [zero,mul_zero,Finset.sum_const_zero]
  · ext ⟨z,d⟩
    by_cases e : P.address z=a
    · rw [frame_at,read_off P a v off z e,read_off P a _ (fun z e d => off z e (swapDB a y d)) z e]
    · rw [frame_at,compressedRead_sum,compressedRead_sum]
      simp only [frame_at,swap_update a (P.address z) y e]
      have eq : swapDB a y d (P.address z)=d (P.address z) := @Function.update_of_ne _ _ (Classical.typeDecidableEq X) _ _ e _ _
      rw [eq]
      have same : (inferInstance : LinearOrder X).toDecidableEq=(fun i j : X => Classical.propDecidable (i=j)) := Subsingleton.elim _ _
      have comm (o : Option Y) : swapDB a y (Function.update d (P.address z) o)=Function.update (swapDB a y d) (P.address z) o := by
        have aux := swap_update a (P.address z) y e d o
        have upd (d₁ d₂ : DecidableEq X) (b : QuantumDecapInstrument.DB X Y) :
            @Function.update X (fun _ => Option Y) d₁ b (P.address z) o =
            @Function.update X (fun _ => Option Y) d₂ b (P.address z) o :=
          congrArg (fun q => @Function.update X (fun _ => Option Y) q b (P.address z) o) (Subsingleton.elim ..)
        convert aux using 1
        · exact congrArg (swapDB a y) (upd _ _ d)
        · exact upd _ _ _
      apply Finset.sum_congr rfl;intro i _
      apply congrArg (_ * ·)
      apply Finset.sum_congr rfl;intro j _
      apply congrArg (_ * ·)
      exact congrArg (fun db => v ((Sequence.update P i).symm z,db)) (comm j)

theorem compute_change (V : Unitary Z) (v : Ket X Y Z) : changeDB (compute V v)=compute V (changeDB v) := by
  ext ⟨z,d⟩;exact congrFun (congrFun (QuantumExtract.basisChange_gate Finset.univ.toList V (Sequence.amplitude v)) d) z

theorem compute_vac (V : Unitary Z) (a : X) (v : Ket X Y Z) (h : Vac a v) : Vac a (compute V v) := by
  intro z d e
  have zero : Sequence.atTable v d=0 := by ext j;exact h j d e
  change V (Sequence.atTable v d) z=0
  rw [zero,map_zero];rfl

theorem compute_frame (V : Unitary Z) (a : X) (y : Y) (v : Ket X Y Z) :
    compute V (frame a y v)=frame a y (compute V v) := by rfl

theorem observe_change (l : Z → Z) (v : Ket X Y Z) (o : Z) :
    changeDB (Measured.visible l v o)=Measured.visible l (changeDB v) o := by
  ext ⟨z,d⟩
  change basisChange Finset.univ.toList (fun d z => if l z=o then v (z,d) else 0) d z =
    if l z=o then basisChange Finset.univ.toList (Sequence.amplitude v) d z else 0
  generalize (Finset.univ : Finset X).toList=xs
  induction xs generalizing d with
  | nil => rfl
  | cons x xs ih => simp only [basisChange,switch,ih]; split <;> simp_all

theorem observe_vac (l : Z → Z) (a : X) (v : Ket X Y Z) (h : Vac a v) (o : Z) : Vac a (Measured.visible l v o) := by
  intro z d e; simp [Measured.visible,h z d e]

theorem observe_frame (l : Z → Z) (a : X) (y : Y) (v : Ket X Y Z) (o : Z) :
    Measured.visible l (frame a y v) o=frame a y (Measured.visible l v o) := by rfl

variable {p : Profile} [LinearOrder (Derive p)]
local instance (priority := 2000) eqDeriveQuery (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _

theorem hash_off (P : Port (Final p) (Field p) Z) (f : F p) (c : Final p) (z : Field p) (v : CState p Z)
    (off : ∀ w, P.address w=c → ∀d, v (w,d)=0) :
    compute (fixedQuery P (Function.update f c z)) v = compute (fixedQuery P f) v := by
  ext ⟨w,d⟩
  change v (((P.write (Function.update f c z (P.address w))).symm w),d) = v (((P.write (f (P.address w))).symm w),d)
  by_cases eq : P.address w=c
  · have inv (y : Field p) : P.address ((P.write y).symm w)=c := by
      exact (by simpa using (P.fixed y ((P.write y).symm w)).symm : P.address ((P.write y).symm w)=P.address w) |>.trans eq
    rw [off _ (inv _) d,off _ (inv _) d]
  · rw [Function.update_of_ne eq]

end
end Frodo.Security.Figure5MeasuredCompiler
