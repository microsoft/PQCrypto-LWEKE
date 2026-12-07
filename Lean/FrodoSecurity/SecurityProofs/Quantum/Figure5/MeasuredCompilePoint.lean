import SecurityProofs.Quantum.Figure5.MeasuredCompileTree
import SecurityProofs.Quantum.AdaptiveLooseMonitor
import SecurityProofs.Quantum.Figure5.MeasuredCompileCarry
import SecurityProofs.Quantum.Figure5.AdaptiveLooseVacant

/-! Pointwise adaptive postchallenge comparison. The same measured reference
tree handles both choices of the displayed-key bit. -/
namespace Frodo.Security.Figure5MeasuredCompiler
open Frodo Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA QuantumDecapInstrument
open QuantumPuncture QuantumChallengeCell Sequence QuantumAdaptiveLoose
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 250000
set_option maxRecDepth 7000
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
private abbrev sourceDB (p : Profile) : Fintype (Figure5ExtractQuery.Database p) := inferInstance
local instance (priority := 2100) eqDerivePoint (p : Profile) [o : LinearOrder (Derive p)] : DecidableEq (Derive p) := o.toDecidableEq
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]
open private Figure5MeasuredCCA.bareAux from SecurityProofs.Quantum.Figure5.MeasuredPost
open private Figure5MeasuredCompiler.keep_vac from SecurityProofs.Quantum.Figure5.MeasuredCompileTree

abbrev vacPred (a : Derive p) (v : EuclideanSpace ℂ (Basis p Z)) := Vac (Z:=Z) a v

theorem compatible (pr : Ietf.Primitives) (u : Setup p) (m : Field p) (s : Salt p) (y : Pair p)
    (z : Field p) {i : Bool} (P : Program p Z i) (spent : i=false) :
    let ch : Cipher p := ((pke p pr).encrypt u.pk m y.1,s)
    let a : Derive p := (u.g u.pk,m,s)
    Matches (m,y.2) (vacPred (Z:=Z) a) (treeAux pr u ch P spent) (shifted pr (patch u ch y.2 z) ch P spent a y) := by
  intro ch a
  let u' := patch u ch y.2 z
  let score := fun {i : Bool} (t : Program p Z i) (h : i=false) => shifted pr u' ch t h a y
  change Matches (m,y.2) (vacPred (Z:=Z) a) (treeAux pr u ch P spent) (score P spent)
  induction P with
  | done E =>
    intro v _
    dsimp only [State,Ket,CState] at v
    change QROM.acceptMass (E ×ˢ @Finset.univ _ (sourceDB p)) (changeDB (X:=Derive p) (Y:=Pair p) (Z:=Z) (frame (Z:=Z) a y v)) =
      QROM.acceptMass (E ×ˢ Finset.univ) v
    rw [show sourceDB p=(inferInstance : Fintype (Figure5ExtractQuery.Database p)) from Subsingleton.elim ..]
    exact terminalGen (X:=Derive p) (Y:=Pair p) (Z:=Z) E a y v
  | gate U t ih =>
    refine ⟨score t spent,?_,by intro v hv;dsimp only [State,Ket] at v;exact compute_vac U a v hv,ih spent⟩
    intro v _
    simp only [score,shifted,Figure5MeasuredCCA.bareAux,Measured.run,workMove,workMoveGen,←compute_change,compute_frame]
  | g1 port t ih =>
    refine ⟨score t spent,?_,by intro v hv;dsimp only [State,Ket] at v;exact compute_vac _ a v hv,ih spent⟩
    intro v _
    simp only [score,shifted,Figure5MeasuredCCA.bareAux,Measured.run,workMove,workMoveGen,←compute_change,compute_frame]
    rfl
  | g2 port t ih =>
    let α : Basis p Z → Addr p := fun j => .inr (.inl (port.address j.1))
    let S := Figure5ExtractMonitor.locus α (m,y.2)
    let kept (v : EuclideanSpace ℂ (Basis p Z)) : EuclideanSpace ℂ (Basis p Z) := keep S v
    have survive (v : EuclideanSpace ℂ (Basis p Z)) (hv : Vac (Z:=Z) a v) := read_survives port a y (kept v) (Figure5MeasuredCompiler.keep_vac S a v hv) (by
      intro w hw d
      apply if_pos
      change (w,d) ∈ Finset.univ.filter _
      erw [Finset.mem_filter]
      simp [α,Figure5QuantumMonitor.marksAddress,hw,a])
    refine ⟨score t spent,shifted_stable pr u' ch _ spent a y,?_,fun v hv => (survive v hv).1,ih spent⟩
    intro v hv
    change Measured.run .sim pr _ (MeasNoRecord.applyPort port (changeDB (frame (Z:=Z) a y (kept v)))) =
      Measured.run .sim pr _ (changeDB (frame a y (compressedRead port (kept v))))
    rw [←(survive v hv).2,compressedRead,change_twice_ket]
  | finalHash port t ih =>
    let α : Basis p Z → Addr p := fun j => .inr (.inr (port.address j.1))
    let S := Figure5ExtractMonitor.locus α (m,y.2)
    refine ⟨score t spent,shifted_stable pr u' ch _ spent a y,?_,fun v hv => compute_vac _ a _ (Figure5MeasuredCompiler.keep_vac S a v hv),ih spent⟩
    intro v _
    let v₀ : EuclideanSpace ℂ (Basis p Z) := keep S v
    have off : ∀ w, port.address w=(ch.1,ch.2,y.2) → ∀d : Figure5ExtractQuery.Database p, v₀ (w,d)=0 := by
      intro w hw d
      apply if_pos
      change (w,d) ∈ Finset.univ.filter _
      erw [Finset.mem_filter]
      simp [α,Figure5QuantumMonitor.marksAddress,hw]
    have e := hash_off port u.f (ch.1,ch.2,y.2) z v₀ off
    simp only [score,shifted,Figure5MeasuredCCA.bareAux,Measured.run,workMove,workMoveGen,←compute_change,compute_frame]
    exact congrArg (fun wv : CState p Z => Measured.run .sim pr _ (changeDB (frame a y wv))) e
  | observe l t ih =>
    refine ⟨fun o => score (t o) spent,?_,by intro v o hv;dsimp only [State,Ket] at v;exact observe_vac l a v hv o,fun o => ih o spent⟩
    intro v _
    simp only [score,shifted,Figure5MeasuredCCA.bareAux,Measured.run,observeInstr,observeInstrGen,←observe_change,observe_frame,id_eq]
  | decap ct t ih =>
    by_cases legal : some ch=some ct
    · rw [treeAux,if_pos legal]
      convert ih none spent using 1
      funext v
      simp only [score,shifted,Figure5MeasuredCCA.bareAux,if_pos legal]
    · have ne : ct≠ch := fun e => legal (congrArg some e.symm)
      have survive (v : CState p Z) (hv : Vac a v) (o : Option (Derive p) × Field p) :=
        decap_survives pr u m s y z ct v o ne hv
      rw [treeAux,if_neg legal]
      refine ⟨fun o => score (t (some o.2)) spent,?_,fun v o hv => (survive v hv o).1,fun o => ih (some o.2) spent⟩
      intro v hv
      simp only [score,shifted,Figure5MeasuredCCA.bareAux,if_neg legal,Measured.run,decapInstr,decapInstrGen]
      apply Finset.sum_congr rfl;intro o _
      dsimp only [State,Ket,CState] at v
      change Measured.run .sim pr _ (Measured.branch .sim pr (request u' ct) (changeDB (frame (Z:=Z) a y v)) o.1 o.2) =
        Measured.run .sim pr _ (changeDB (frame (Z:=Z) a y (decapBranch pr u ct v o)))
      rw [←(survive v hv o).2,decapBranch,change_twice_ket]
  | challenge => contradiction

/-- Independent of the encryption seed, the reference experiment can be
constructed from the public ciphertext, salt, displayed key and sampled oracle
tables. Its hit statistic can be tested in ordinary seeded PKE. -/
theorem point (pr : Ietf.Primitives) (u : Setup p) (m : Field p) (s : Salt p) (y : Pair p)
    (z : Field p) (P : Program p Z false) (g f d q : ℕ) (fit : Figure5MeasuredCCA.fits P g f d)
    (cap : g+f≤q) (v : CState p Z) (vac : Vac (u.g u.pk,m,s) v) :
    let ch := ((pke p pr).encrypt u.pk m y.1,s)
    let a : Derive p := (u.g u.pk,m,s)
    |shifted pr (patch u ch y.2 z) ch P rfl a y v-shifted pr u ch P rfl a y v| ≤
      4*‖v‖*Real.sqrt ((q:ℝ)*hit (tree pr u ch P) (m,y.2) v) := by
  intro ch a
  dsimp only [State,Ket,CState] at v
  have n := treeFits pr u ch P g f d q fit cap
  have e (z' : Field p) := comparison (m,y.2) (vacPred (Z:=Z) a) (tree pr u ch P) _ (compatible pr u m s y z' P rfl) q n v vac
  have left := e z
  have right := e (u.f (ch.1,ch.2,y.2))
  have id : patch u ch y.2 (u.f (ch.1,ch.2,y.2))=u := by simp [patch]
  rw [id] at right
  have h := abs_sub_le (shifted pr (patch u ch y.2 z) ch P rfl a y v) (survivor (tree pr u ch P) (m,y.2) v)
    (shifted pr u ch P rfl a y v)
  rw [abs_sub_comm (QuantumAdaptiveLoose.survivor (tree pr u ch P) (m,y.2) v)] at h
  linarith

open private QuantumChallengeCell.decompose_cell from SecurityProofs.Quantum.ChallengeFresh

/-- Arbitrary carried input, including a prefix that already occupied the hidden
cell. The monitoring experiment is evaluated on the incoming state itself. -/
theorem point_carried (pr : Ietf.Primitives) (u : Setup p) (m : Field p) (s : Salt p) (y : Pair p)
    (z : Field p) (P : Program p Z false) (g f d q : ℕ) (fit : Figure5MeasuredCCA.fits P g f d)
    (cap : g+f≤q) (v : CState p Z) :
    let ch := ((pke p pr).encrypt u.pk m y.1,s)
    let a : Derive p := (u.g u.pk,m,s)
    |shifted pr (patch u ch y.2 z) ch P rfl a y v-shifted pr u ch P rfl a y v| ≤
      4*(1+Real.sqrt (q:ℝ))*‖v‖*‖occupied a v‖ +
      4*‖v‖*Real.sqrt ((q:ℝ)*hit (tree pr u ch P) (m,y.2) v) := by
  intro ch a
  dsimp only [CState,Ket,State] at v
  let w := vacant (Z:=Z) a v
  have vacw : Vac a w := by intro j db occ;simp [w,vacant,occ]
  have th := point pr u m s y z P g f d q fit cap w vacw
  have sub : v-w=occupied a v := by
    ext ⟨j,db⟩;by_cases e : db a=none <;> simp [w,vacant,occupied,e]
  have nw0 := vacancy_norm (Z:=Z) a v
  have nw : ‖w‖ ≤ ‖v‖ := by
    rw [show (fun x y : Derive p => Classical.propDecidable (x=y))=eqDerivePoint p from Subsingleton.elim ..] at nw0
    exact nw0
  have result := carry_estimate (tree pr u ch P) (m,y.2) q v w nw
    (shifted pr (patch u ch y.2 z) ch P rfl a y) (shifted pr u ch P rfl a y)
    (shifted_stable pr (patch u ch y.2 z) ch P rfl a y) (shifted_stable pr u ch P rfl a y) th
  rwa [sub] at result

end
end Frodo.Security.Figure5MeasuredCompiler
