import SecurityProofs.Shared.PMFLaws
import SecurityProofs.PKE.Theorem3Rectangular
import SecurityProofs.PKE.NormalFormGame
import SecurityProofs.Shared.SHAKEMatrix

/-! Place the rectangular proof's two matrix blocks in the ordinary
sample-by-secret decision-LWE game. The last n̄ coordinates of its answer
share the same secret as its first n coordinates. -/
namespace Frodo.Security.PKE.Rectangular
open SHAKEMatrix
noncomputable section
set_option linter.unusedSectionVars false
variable {q n nb mb t : ℕ} [NeZero q] {Msg St : Type}

def ordinaryLWE (χ : PMF (ZMod q)) (a : Mat q t n) : PMF (Vec q t) :=
  (NoisyLearning.distr { NormalGame.normalProblem χ with sampleChallenge := PMF.pure a }).map Prod.snd

/-- Conditioning the imported normal-form kernel on a supplied design yields
exactly the earlier row-sampling law. -/
theorem ordinaryLWE_eq (χ : PMF (ZMod q)) (a : Mat q t n) :
    ordinaryLWE χ a = (noiseVec χ n).bind fun s => (noiseVec χ t).map fun e i => dot (a i) s + e i := by
  change (((PMF.pure a).bind fun A => (noiseVec χ n).bind fun s =>
    (noiseVec χ t).bind fun e => PMF.pure (A, Matrix.mulVec A s + e)).map Prod.snd) = _
  simp only [PMF.pure_bind, ← PMF.bind_pure_comp, PMF.bind_bind, Function.comp_apply]
  apply congrArg ((noiseVec χ n).bind)
  funext s
  apply congrArg ((noiseVec χ t).bind)
  funext e
  apply congrArg PMF.pure
  funext i
  simp [Matrix.mulVec, dotProduct, dot]

def ordinaryAdv (χ : PMF (ZMod q)) (D : Mat q t n → Vec q t → PMF Bool) :=
  let a := flat (Mat q t n)
  |Hybrid.win (Hybrid.single a (ordinaryLWE χ) D)-Hybrid.win (Hybrid.single a (fun _ => flat (Vec q t)) D)|

def joinRows (q n nb : ℕ) := Fin.appendEquiv (α:=ZMod q) n nb

private def transpose (q n : ℕ) : Mat q n n ≃ Mat q n n :=
  ⟨Matrix.transpose,Matrix.transpose,Matrix.transpose_transpose,Matrix.transpose_transpose⟩

def joinDesign (q n nb : ℕ) : Design q n nb ≃ Mat q (n+nb) n :=
  ((transpose q n).prodCongr (Equiv.refl _)).trans (Fin.appendEquiv (α:=Vec q n) n nb)

private theorem append_noise (χ : PMF (ZMod q)) :
    ((noiseVec χ n).bind fun a => (noiseVec χ nb).map (Prod.mk a)).map (joinRows q n nb)=noiseVec χ (n+nb) := by
  ext y
  rw [PMFLaws.map_equiv_apply,PMFLaws.independent_apply]
  simp only [noiseVec,Hybrid.inds_apply,Fin.prod_univ_add]
  rfl

private theorem append_response (x : Design q n nb) (s e : Vec q n) (f : Vec q nb) :
    joinRows q n nb (rowFrom x s e f) = fun j => dot ((joinDesign q n nb x) j) s+joinRows q n nb (e,f) j := by
  have lhs (i : Fin n) : joinDesign q n nb x (Fin.castAdd nb i)=fun k => x.1 k i := by
    change Fin.addCases (motive := fun _ => Vec q n) x.1.transpose x.2 (Fin.castAdd nb i) = _
    simp [Fin.addCases, i.isLt]; rfl
  have rhs (i : Fin nb) : joinDesign q n nb x (Fin.natAdd n i)=x.2 i := by
    change Fin.addCases (motive := fun _ => Vec q n) x.1.transpose x.2 (Fin.natAdd n i) = _
    simp [Fin.addCases]
  funext j;refine Fin.addCases (fun i => ?_) (fun i => ?_) j
  · simp [lhs,rhs,joinRows,Fin.appendEquiv,rowFrom,dot,mul_comm]
  · simp [lhs,rhs,joinRows,Fin.appendEquiv,rowFrom,dot,mul_comm]

theorem row_real (χ : PMF (ZMod q)) (x : Design q n nb) :
    (lweRow χ x).map (joinRows q n nb) = ordinaryLWE χ (joinDesign q n nb x) := by
  unfold lweRow
  rw [ordinaryLWE_eq, PMF.map_bind]
  apply congrArg (noiseVec χ n).bind;funext s
  rw [←append_noise (χ:=χ) (n:=n) (nb:=nb)]
  simp only [PMF.map_bind,PMF.map_comp,Function.comp_def,append_response]

def rowTester (D : Design q n nb → Row q n nb → PMF Bool) :
    Mat q (n+nb) n → Vec q (n+nb) → PMF Bool :=
  fun a y => D ((joinDesign q n nb).symm a) ((joinRows q n nb).symm y)

theorem row_ordinary (χ : PMF (ZMod q)) (D : Design q n nb → Row q n nb → PMF Bool) :
    rowAdv χ D = ordinaryAdv χ (rowTester D) := by
  have design : (drawDesign q n nb).map (joinDesign q n nb) = flat (Mat q (n+nb) n) := by
    rw [drawDesign_uniform];exact flat_equiv _
  unfold rowAdv ordinaryAdv Hybrid.single
  rw [←design]
  simp only [PMF.bind_map,Function.comp_def,←row_real,←flat_equiv (joinRows q n nb),rowTester,
    Equiv.symm_apply_apply]
  rfl

/-- Both witnesses receive an ordinary rectangular matrix with one sample
per row and precisely n secret coordinates. -/
theorem ordinary_bound [NeZero nb] [NeZero mb] (χ : PMF (ZMod q)) (A : Adversary q n nb mb Msg St)
    (encode : Msg → Mat q mb nb) :
    2*|Hybrid.win (indCpaGame χ A encode)-1/2| ≤
      (2*(nb:ℝ))*ordinaryAdv χ (columnDistinguisher χ A encode)+
      (2*(mb:ℝ))*ordinaryAdv χ (rowTester (rowDistinguisher χ A encode)) := by
  rw [←row_ordinary]
  have same : ordinaryLWE (t := n) χ = lweCol χ := by
    funext a
    rw [ordinaryLWE_eq]
    rfl
  have sameIdeal : flatCol q n = fun _ => SHAKEMatrix.flat (Vec q n) := rfl
  simpa only [ordinaryAdv, colAdv, same, drawA, sameIdeal, SHAKEMatrix.flat] using
    normalized_classical_bound χ A encode

end
end Frodo.Security.PKE.Rectangular
