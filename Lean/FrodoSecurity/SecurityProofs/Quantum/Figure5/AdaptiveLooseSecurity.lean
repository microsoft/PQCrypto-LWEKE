import SecurityProofs.Quantum.Figure5.AdaptiveLooseAverage
import SecurityProofs.Quantum.Figure5.AdaptiveLooseEarly
import SecurityProofs.Quantum.AdaptiveLooseFamily
import SecurityProofs.Quantum.Figure5.MeasuredCompilePoint

/-! A one-user adaptive one-challenge Figure 5 reduction. The challenge may
follow superposition queries, measurements and classical decapsulation. The
tester receives only the public key and the ordinary seeded PKE challenge. -/
namespace Frodo.Security.Figure5MeasuredCCA.Loose
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence
open Figure5MixtureSecurity SHAKEMatrix Figure5Expansion QuantumAdaptiveLoose
open Figure5MeasuredCompiler (changeDB patch)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance 2000] Figure5MeasuredCCA.deriveEq
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxHeartbeats 400000
set_option maxRecDepth 6500
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

def carryCost (q : ℕ) := 4*(1+Real.sqrt (q:ℝ))

theorem session_recovery (pr : Ietf.Primitives) (A : Strategy p Z) (B : QROM.Budget) (cap : boundedStrategy A B)
    (pk : Pub p) (fb : Field p) (g : G₁ p) (ms : Field p × Salt p) (r : Seed p) (z : Field p) (f : F p) (k : Field p) :
    let q := B.q+B.qF
    |answerCoins pr A true pk fb g ms r z f k-answerCoins pr A false pk fb g ms r z f k| ≤
       occCoins pr A (carryCost q) pk fb g ms r z f k+4*Real.sqrt ((q:ℝ)*hitCoins pr (Prefix.family pr A) pk fb g ms r z f k) := by
  intro q
  let u := cleanSetup pk fb g f
  let ch : Cipher p := ((pke p pr).encrypt pk ms.1 r,ms.2)
  let H := post (Z:=Z) pr (patch u ch k z) ch z ms.1 (r,k)
  let J := post (Z:=Z) pr u ch z ms.1 (r,k)
  let err := fun (_ : Continuation p Z) (v : Input p Z) => carryCost q*occ u ms v
  let tree := Prefix.suffix (Z:=Z) pr u ch z
  have point (t : Continuation p Z) (gf ff df : ℕ) (budget : Figure5MeasuredCCA.fits (t ch z) gf ff df)
      (qcap : gf+ff≤q) (v : Input p Z) :
      |H t v-J t v|≤ err t v + 4*‖v‖*Real.sqrt ((q:ℝ)*hit (tree t) (ms.1,k) (changeDB (X:=Derive p) (Y:=Pair p) (Z:=Z) v)) := by
    have h := Figure5MeasuredCompiler.point_carried pr u ms.1 ms.2 (r,k) z (t ch z) gf ff df q budget qcap
      (changeDB (X:=Derive p) (Y:=Pair p) (Z:=Z) v)
    dsimp only at h
    simpa only [H,J,post,bareLower,Figure5MeasuredCompiler.shifted,Measured.fromCompressed,Figure5MeasuredCompiler.changeDB,
      u,ch,tree,Prefix.suffix,err,carryCost,occ,Sparse.compressed_norm,mul_assoc] using! h
  have localGap := Prefix.reach_mono _ _ (A.play pk) (fun t (h : ∃ gf ff df,
      Figure5MeasuredCCA.fits (t ch z) gf ff df ∧ gf+ff≤q) => by
    rcases h with ⟨gf,ff,df,budget,qcap⟩;exact point t gf ff df budget qcap)
    (Prefix.reach_suffix (A.play pk) ch z B.q B.qF B.qD q (cap pk) (le_refl _))
  have e := Prefix.gap pr u D H J err tree q (ms.1,k) (A.play pk) (rooted u A) localGap
  have norm : ‖rooted u A‖=1 := (uniform_norm (A.initial pk)).trans (A.unit pk)
  rw [norm,mul_one] at e
  exact e

def recoveryAdv (base : Ietf.Primitives) (A : Strategy p Z) :=
  sharedAdv (tableLaw p) (primitives p base) (fun T => seededKeys p (primitives p base T))
    (fun T fb => extend (Prefix.family (primitives p base T) A fb))

def recoveryBound (p : Profile) (B : QROM.Budget) (ε : ℝ) : ℝ :=
  let q := B.q+B.qF
  carryCost q*occScale p (B.q+B.qD)+4*Real.sqrt ((q:ℝ)*(ε+blindLoss p q))+
    ((B.qF:ℝ)+B.qD)*PreHash.price p+2*plantCost p B.q B.qD+QROM.simulationLoss B+QROM.correctnessLoss B

private theorem register_inhabited (base : Ietf.Primitives) (A : Strategy p Z) : Nonempty Z := by
  by_contra empty
  letI : IsEmpty Z := ⟨fun z => empty ⟨z⟩⟩
  let pk : Pub p := Classical.choose (seededKeys p base).support_nonempty
  have zero : A.initial pk=0 := by ext i; exact isEmptyElim i
  simpa [zero] using A.unit pk

/-- Bound the authentic source distinguishing advantage by the advantage
of one explicit ordinary seeded-PKE tester and the finite query losses. -/
theorem source_security (base : Ietf.Primitives) (A : Strategy p Z) (B : QROM.Budget)
    (cap : boundedStrategy A B) (spread : B.gamma≤8*p.seedSEBytes) (delta : table4 p≤B.delta) :
    |sourceGame base A true-sourceGame base A false| ≤ recoveryBound p B (recoveryAdv base A) := by
  let pr := primitives p base
  let keys := fun T => seededKeys p (pr T)
  let C := carryCost (B.q+B.qF)
  have hc : 0≤C := by unfold C carryCost;positivity
  have late := coupled_recovery (tableLaw p) pr keys A B cap (fun T=>Prefix.family (pr T) A)
    (B.q+B.qF) C hc (fun T=>Prefix.family_cap (pr T) A B cap)
    (fun T=>session_recovery (pr T) A B cap)
  have source := source_to_late base A B cap (Classical.choice (register_inhabited base A)) spread delta
  unfold lateGame at source
  unfold recoveryBound recoveryAdv
  dsimp only
  linarith only [source,late]

end
end Frodo.Security.Figure5MeasuredCCA.Loose
