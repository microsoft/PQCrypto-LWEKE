import SecurityProofs.Quantum.Figure5.AdaptiveLoosePrefix
import SecurityProofs.Quantum.Figure5.ChallengeAverage

/-! Replacing the honest mid-interaction G₂ read by an independent seed and
prekey. The comparison starts from the serialized source simulator and executes
every prechallenge quantum operation and classical decapsulation. -/
namespace Frodo.Security.Figure5MeasuredCCA.Loose
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence
open QuantumDecapInstrument.Measured QuantumChallengeCell Figure5MixtureSecurity SHAKEMatrix Figure5Expansion
open Frodo.KEM (Profile)
open scoped Classical
open private QuantumDecapInstrument.Measured.diff_sum from SecurityProofs.Quantum.ClassicalDecapTree
open private Figure5MeasuredCCA.avg_pair from SecurityProofs.Quantum.Figure5.MeasuredPublic
noncomputable section
attribute [local instance 2000] Figure5MeasuredCCA.deriveEq
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxHeartbeats 300000
set_option maxRecDepth 6500
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]
theorem prefix_redraw (pr : Ietf.Primitives) (u : Setup p) (m : Field p) (s : Salt p)
    (D : Finset Z → Input p Z → ℝ) (H : Continuation p Z → Input p Z → ℝ)
    {b : Bool} (P : Program p Z b) (v : Input p Z) :
    prefixRun pr {u with message:=m,salt:=s} D H P v = prefixRun pr u D H P v := by
  induction P generalizing v with
  | done | challenge => rfl
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => exact ih _
  | observe _ _ ih => exact Finset.sum_congr rfl fun o _ => ih o _
  | decap ct t ih => exact Finset.sum_congr rfl fun o _ => ih (some o.2) _

theorem prefix_mean (pr : Ietf.Primitives) (u : Setup p) {I : Type} [Fintype I] (μ : PMF I)
    (D : Finset Z → Input p Z → ℝ) (H : I → Continuation p Z → Input p Z → ℝ) {b : Bool} (P : Program p Z b) (v : Input p Z) :
    mean μ (fun i => prefixRun pr u D (H i) P v) =
      prefixRun pr u D (fun t w => mean μ (fun i => H i t w)) P v := by
  induction P generalizing v with
  | done => exact const_mean μ _
  | challenge => rfl
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => exact ih _
  | observe l t ih =>
    simp only [prefixRun,mean_fintype_sum]
    exact Finset.sum_congr rfl fun o _ => ih o _
  | decap ct t ih =>
    simp only [prefixRun,mean_fintype_sum]
    exact Finset.sum_congr rfl fun o _ => ih (some o.2) _

theorem prefix_bound (pr : Ietf.Primitives) (u : Setup p)
    (H : Continuation p Z → Input p Z → ℝ) (Q : ℕ) (K : ℝ) (nn : 0 ≤ K)
    (point : ∀ t w, Sparse.limited Q w → H t w ≤ K*‖w‖^2)
    {b : Bool} (P : Program p Z b) (g f d : ℕ) (fit : fits P g f d)
    (n : ℕ) (cap : n+g+d ≤ Q) (v : Input p Z) (sparse : Sparse.limited n v) :
    prefixRun pr u (fun _ _ => 0) H P v ≤ K*‖v‖^2 := by
  induction P generalizing n g f d v with
  | done => exact mul_nonneg nn (sq_nonneg _)
  | challenge => exact point _ v (Sparse.mono v sparse (by omega))
  | gate U t ih =>
    apply (ih g f d fit n cap (compute U v) (Sparse.gate _ v n sparse)).trans_eq
    exact congrArg (fun x : ℝ => K*x^2) (compute_norm (X:=Derive p) (Y:=Pair p) U v)
  | g1 P t ih =>
    apply (ih (g-1) f d fit.2 n (by omega) (compute (fixedQuery P u.g) v) (Sparse.gate _ v n sparse)).trans_eq
    exact congrArg (fun x : ℝ => K*x^2) (compute_norm (X:=Derive p) (Y:=Pair p) (fixedQuery P u.g) v)
  | finalHash P t ih =>
    apply (ih g (f-1) d fit.2 n cap (compute (fixedQuery P u.f) v) (Sparse.gate _ v n sparse)).trans_eq
    exact congrArg (fun x : ℝ => K*x^2) (compute_norm (X:=Derive p) (Y:=Pair p) (fixedQuery P u.f) v)
  | g2 P t ih =>
    obtain ⟨pos,tail⟩ := fit
    have h := ih (g-1) f d tail (n+1) (by omega) (MeasNoRecord.applyPort (P) v) (Sparse.read _ v n sparse)
    simpa only [prefixRun,MeasNoRecord.applyPort,LinearIsometryEquiv.norm_map] using h
  | observe L t ih =>
    apply (Finset.sum_le_sum (fun o _ => ih o g f d (fit o) n cap
      (visible L v o) (Sparse.observe _ v o n sparse))).trans_eq
    rw [←Finset.mul_sum,visible_total]
  | decap ct t ih =>
    obtain ⟨pos,tail⟩ := fit
    apply (Finset.sum_le_sum (fun (o : Option (Derive p) × Field p) _ => ih (some o.2) g f (d-1) (tail _)
      (n+1) (by omega) (branch .sim pr (request u ct) v o.1 o.2) (Sparse.simulate pr _ v o.1 o.2 n sparse))).trans_eq
    rw [←Finset.mul_sum,branch_total]

theorem gap_prefix (pr : Ietf.Primitives) (u : Setup p) (D : Finset Z → Input p Z → ℝ)
    (H J : Continuation p Z → Input p Z → ℝ) {b : Bool} (P : Program p Z b) (v : Input p Z) :
    |prefixRun pr u D H P v-prefixRun pr u D J P v| ≤
      prefixRun pr u (fun _ _ => 0) (fun t w => |H t w-J t w|) P v := by
  induction P generalizing v with
  | done => simp only [prefixRun,sub_self,abs_zero,le_refl]
  | challenge => rfl
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => exact ih _
  | observe _ _ ih => exact (QuantumDecapInstrument.Measured.diff_sum ..).trans (Finset.sum_le_sum fun o _ => ih o _)
  | decap _ _ ih => exact (QuantumDecapInstrument.Measured.diff_sum ..).trans (Finset.sum_le_sum fun o _ => ih (some o.2) _)

def D (E : Finset Z) (v : Input p Z) : ℝ := QROM.acceptMass (E ×ˢ Finset.univ) v

private theorem exact_D (pr : Ietf.Primitives) (u : Setup p) (A : Strategy p Z) (bit : Bool) (w : Z) :
    simulator pr u A bit w = prefixRun pr u D (issue pr u bit) (A.play u.pk) (uniformTable (A.initial u.pk)) := by
  rw [simulator_exact]
  apply congrArg (fun h => prefixRun pr u h (issue pr u bit) (A.play u.pk) (uniformTable (A.initial u.pk)))
  funext E v
  unfold D QROM.acceptMass
  apply Finset.sum_congr _ (fun _ _=>rfl)
  ext i; simp

def postTree (pr : Ietf.Primitives) (u : Setup p) (bit : Bool) (t : Continuation p Z)
    (ms : Field p × Salt p) (y : Pair p) :=
  let setup := {u with message:=ms.1,salt:=ms.2}
  let header := publication pr setup bit y
  bareLower setup header.1 (t header.1 header.2)

def plantIssue (pr : Ietf.Primitives) (u : Setup p) (bit : Bool) (t : Continuation p Z) (v : Input p Z) : ℝ :=
  mean (flat (Field p × Salt p)) fun ms => ∑ y : Pair p,
    fromCompressed .sim pr (postTree pr u bit t ms y)
      (sampleFrame (u.g u.pk,ms) y (Sparse.asCompressed (X:=Derive p) (Y:=Pair p) (Z:=Z) v))

def averagedIssue (pr : Ietf.Primitives) (u : Setup p) (bit : Bool) (t : Continuation p Z) (v : Input p Z) : ℝ :=
  mean (flat (Field p × Salt p)) fun ms => issue pr {u with message:=ms.1,salt:=ms.2} bit t v

def plantCost (p : Profile) (g d : ℕ) : ℝ :=
  2*Real.sqrt (4/(Fintype.card (Pair p):ℝ)+8*((g+d:ℕ):ℝ)/Fintype.card (Field p × Salt p))

theorem issue_gap (pr : Ietf.Primitives) (u : Setup p) (bit : Bool) (t : Continuation p Z) (v : Input p Z)
    (g d : ℕ) (h : Sparse.limited (g+d) v) :
    |averagedIssue pr u bit t v-plantIssue pr u bit t v| ≤ plantCost p g d*‖v‖^2 := by
  let addr : Field p × Salt p ↪ Derive p := ⟨fun ms => (u.g u.pk,ms),fun _ _ e => congrArg Prod.snd e⟩
  have est := weighted_run addr (g+d) v h .sim pr (postTree pr u bit t)
  have eq : (fun a b : Derive p => (inferInstance : LinearOrder (Derive p)).toDecidableEq a b) =
      (fun a b : Derive p => Classical.propDecidable (a=b)) := Subsingleton.elim _ _
  simpa only [fromCompressed,Sparse.honest_project,averagedIssue,issue,postTree,plantIssue,addr,plantCost,
    targetAddress,Sparse.stateNorm,flat] using! est

def rooted (u : Setup p) (A : Strategy p Z) := uniformTable (X:=Derive p) (Y:=Pair p) (A.initial u.pk)

def plant (pr : Ietf.Primitives) (u : Setup p) (A : Strategy p Z) (bit : Bool) : ℝ :=
  prefixRun pr u D (plantIssue pr u bit) (A.play u.pk) (rooted u A)

theorem local_gap (pr : Ietf.Primitives) (u : Setup p) (A : Strategy p Z) (bit : Bool) (w : Z)
    (g f d : ℕ) (cap : fits (A.play u.pk) g f d) :
    |mean (flat (Field p × Salt p)) (fun ms => simulator pr {u with message:=ms.1,salt:=ms.2} A bit w) -
        plant pr u A bit| ≤ plantCost p g d := by
  let H := fun (ms : Field p × Salt p) (t : Continuation p Z) (v : Input p Z) => issue pr {u with message:=ms.1,salt:=ms.2} bit t v
  have redraw (ms : Field p × Salt p) : simulator pr {u with message:=ms.1,salt:=ms.2} A bit w =
      prefixRun pr u D (H ms) (A.play u.pk) (rooted u A) := by
    rw [exact_D]; exact prefix_redraw pr u ms.1 ms.2 D (H ms) _ _
  simp_rw [redraw]
  rw [prefix_mean]
  apply (gap_prefix pr u D _ _ (A.play u.pk) (rooted u A)).trans
  apply (prefix_bound pr u _ (g+d) (plantCost p g d) (by unfold plantCost;positivity)
    (fun t v h => issue_gap pr u bit t v g d h) _ g f d cap 0 (by omega) _ (Sparse.uniform _)).trans_eq
  simp [rooted,uniform_norm,A.unit]

end
end Frodo.Security.Figure5MeasuredCCA.Loose
