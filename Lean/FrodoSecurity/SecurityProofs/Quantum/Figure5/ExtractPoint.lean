import SecurityProofs.Quantum.Figure5.ExtractGates
import SecurityProofs.Quantum.ChallengeInitial

/-! Pointwise one-challenge comparison with extractable G₂. The legal
extractors are actual database measurements implemented by reversible
writes. Their number does not enter the cost of conditioning the cell. -/
namespace Frodo.Security.Figure5ExtractPoint
open Frodo Figure5Profile Figure5QuantumCPA QROM QuantumPuncture
open Figure5ExtractQuery (Basis Visible Database addr)
open Figure5ExtractGates (Cipher Op prep)
open QuantumChallengeCell (frame emptyInit conditioned)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
local instance (priority := 2000) deriveEq (p : Profile) : DecidableEq (Derive p) := Classical.typeDecidableEq _
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 850000
variable {p : Profile} {W : Type} [Fintype W] [LinearOrder (Derive p)]

structure Circuit (p : Profile) (W : Type) [Fintype W] where
  input : State (Visible p W)
  unit : ‖input‖=1
  steps : List (List (Op p W))
  lastGate : List (Op p W)
  accept : Finset (Visible p W)

def gates (base : Ietf.Primitives) (pk : Pub p) (d : Field p) (ct : Cipher p) (C : Circuit p W) :=
  C.steps.map (prep base pk d ct)

def execute {I : Type} [Fintype I] (H : Unitary I) : List (Unitary I) → State I → State I
  | [],v => v
  | U::us,v => execute H us (H (U v))

theorem execute_norm {I : Type} [Fintype I] (H : Unitary I) (us : List (Unitary I)) (v : State I) :
    ‖execute H us v‖ = ‖v‖ := by
  induction us generalizing v with
  | nil => rfl
  | cons U us ih => simp only [execute,ih,LinearIsometryEquiv.norm_map]

private theorem execute_dist {I : Type} [Fintype I] (H : Unitary I) (us : List (Unitary I)) (v w : State I) :
    dist (execute H us v) (execute H us w) = dist v w := by
  induction us generalizing v w with
  | nil => rfl
  | cons U us ih => simp only [execute,ih,LinearIsometryEquiv.dist_map]

def visibleEvent (E : Finset (Visible p W)) : Finset (Basis p W) := E.product Finset.univ

private theorem accept_frame (E : Finset (Visible p W)) (a : Derive p) (y : Pair p) (v : State (Basis p W)) :
    acceptMass (visibleEvent E) (frame a y v) = acceptMass (visibleEvent E) v := by
  unfold acceptMass visibleEvent
  simp only [Finset.product_eq_sprod,Finset.sum_product]
  simp only [QuantumChallengeCell.frame_at]
  exact Finset.sum_congr rfl fun b _ => Equiv.sum_comp (QuantumChallengeCell.permutation a y) (fun db => ‖v (b,db)‖^2)

/-- The private oracle access used by the reduction may additionally flag a
missing ordinary-basis cell when implementing a simulated decapsulation. -/
structure Access (p : Profile) (W : Type) [Fintype W] where
  call : G₁ p → F p → Unitary (Basis p W)
  off : ∀ (a : Derive p) (y : Pair p) (g : G₁ p) (f f' : F p)
    (_ : ∀ u : Final p, u.2.2 ≠ y.2 → f' u = f u) (v : State (Basis p W)),
    let s := keep (Figure5ExtractMonitor.locus addr (a.2.1,y.2)) v
    call g f' (frame a y s) = frame a y (call g f s)

def standard : Access p W := ⟨Figure5ExtractQuery.query,Figure5ExtractQuery.query_off⟩
def scoreWith (A : Access p W) (base : Ietf.Primitives) (pk : Pub p) (ct : Cipher p) (g : G₁ p) (f : F p)
    (C : Circuit p W) (v : State (Basis p W)) :=
  acceptMass (visibleEvent C.accept) (prep base pk (g pk) ct C.lastGate
    (execute (A.call g f) (gates base pk (g pk) ct C) v))

theorem scoreWith_mem (A : Access p W) (base : Ietf.Primitives) (pk : Pub p) (ct : Cipher p) (g : G₁ p) (f : F p)
    (C : Circuit p W) (v : State (Basis p W)) (unit : ‖v‖=1) :
    scoreWith A base pk ct g f C v ∈ Set.Icc (0:ℝ) 1 :=
  ⟨acceptMass_nonneg ..,acceptMass_le_one _ _ (by rw [LinearIsometryEquiv.norm_map,execute_norm,unit])⟩

private theorem rounded (A : Access p W) (base : Ietf.Primitives) (pk : Pub p) (ct : Cipher p) (g : G₁ p) (f : F p)
    (C : Circuit p W) (a : Derive p) (y : Pair p) :
    |scoreWith A base pk ct g f C (conditioned a y C.input) -
     scoreWith A base pk ct g f C (frame a y (emptyInit C.input))| ≤ Real.sqrt (2/(Fintype.card (Pair p):ℝ)) := by
  have u := QuantumChallengeCell.conditioned_unit a y C.input C.unit
  have w := (frame a y).norm_map (emptyInit C.input)
  have b := QuantumHybrid.acceptMass_diff_le (visibleEvent C.accept)
    (prep base pk (g pk) ct C.lastGate (execute (A.call g f) (gates base pk (g pk) ct C) (conditioned a y C.input)))
    (prep base pk (g pk) ct C.lastGate (execute (A.call g f) (gates base pk (g pk) ct C) (frame a y (emptyInit C.input))))
    (by rw [LinearIsometryEquiv.norm_map,execute_norm]; exact u)
    (by rw [LinearIsometryEquiv.norm_map,execute_norm]; exact w.trans (QuantumChallengeCell.emptyInit_unit _ C.unit))
  rw [←dist_eq_norm,LinearIsometryEquiv.dist_map,execute_dist,dist_eq_norm] at b
  exact b.trans (QuantumChallengeCell.conditioned_close a y C.input C.unit)

def score (base : Ietf.Primitives) (pk : Pub p) (ct : Cipher p) (g : G₁ p) (f : F p)
    (C : Circuit p W) (v : State (Basis p W)) :=
  scoreWith standard base pk ct g f C v

theorem score_mem (base : Ietf.Primitives) (pk : Pub p) (ct : Cipher p) (g : G₁ p) (f : F p)
    (C : Circuit p W) (v : State (Basis p W)) (unit : ‖v‖=1) :
    score base pk ct g f C v ∈ Set.Icc (0:ℝ) 1 :=
  scoreWith_mem standard base pk ct g f C v unit

private def conjugate (a : Derive p) (y : Pair p) (H : Unitary (Basis p W)) :=
  ((frame a y).trans H).trans (frame a y)

private theorem run_frame (base : Ietf.Primitives) (pk : Pub p) (a : Derive p) (y : Pair p)
    (ss : List (List (Op p W))) (H : Unitary (Basis p W)) (v : State (Basis p W)) :
    let ch : Cipher p := ((pke p base).encrypt pk a.2.1 y.1,a.2.2)
    let us := ss.map (prep base pk a.1 ch)
    execute H us (frame a y v) = frame a y (execute (conjugate a y H) us v) := by
  intro ch us
  dsimp only [us]
  induction ss generalizing v with
  | nil => rfl
  | cons o os ih =>
    simp only [List.map_cons,execute]
    rw [show prep base pk a.1 ch o (frame a y v) = frame a y (prep base pk a.1 ch o v) from Figure5ExtractGates.prep_frame base pk a y o v]
    apply Eq.trans _ (ih (conjugate a y H (prep base pk a.1 ch o v)))
    apply congrArg (execute H _)
    exact (QuantumChallengeCell.frame_twice a y (H (frame a y (prep base pk a.1 ch o v)))).symm

private def paired {I : Type} [Fintype I] (S : Finset I) (H H' : Unitary I)
    (eq : ∀ v, H (keep S v) = H' (keep S v)) (U : Unitary I) : Layer I := ⟨U,H,H',S,eq⟩

private theorem runs {I : Type} [Fintype I] (S : Finset I) (H H' : Unitary I)
    (eq : ∀ v, H (keep S v) = H' (keep S v)) (us : List (Unitary I)) (v : State I) (b : Bool) :
    run b (us.map (paired S H H' eq)) v = execute (if b then H' else H) us v := by
  induction us generalizing v with
  | nil => rfl
  | cons U us ih => cases b <;> exact ih _

private theorem hits (a : Derive p) (y : Pair p) (H J K : Unitary (Basis p W))
    (hJ : ∀ v, J (keep (Figure5ExtractMonitor.locus addr (a.2.1,y.2)) v) =
      H (keep (Figure5ExtractMonitor.locus addr (a.2.1,y.2)) v))
    (hK : ∀ v, K (keep (Figure5ExtractMonitor.locus addr (a.2.1,y.2)) v) =
      H (keep (Figure5ExtractMonitor.locus addr (a.2.1,y.2)) v))
    (us : List (Unitary (Basis p W))) (v : State (Basis p W)) :
    find (us.map (paired (Figure5ExtractMonitor.locus addr (a.2.1,y.2)) J K
      (fun z => (hJ z).trans (hK z).symm))) v =
      Figure5ExtractMonitor.hit addr us H v a.2.1 y.2 := by
  unfold Figure5ExtractMonitor.hit
  induction us generalizing v with
  | nil => rfl
  | cons U us ih =>
    simp only [List.map_cons,find_cons]
    simp only [paired,Figure5ExtractMonitor.layer,next]
    rw [hJ]
    exact congrArg (_ + ·) (ih _)

theorem pointWith (A : Access p W) (base : Ietf.Primitives) (pk : Pub p) (g : G₁ p) (f : F p) (m : Field p) (s : Salt p)
    (y : Pair p) (z : Field p) (C : Circuit p W) :
    let a : Derive p := (g pk,m,s)
    let c := (pke p base).encrypt pk m y.1
    let ch := (c,s)
    let ft := Function.update f (c,s,y.2) z
    let v := conditioned a y C.input
    |scoreWith A base pk ch g ft C v - scoreWith A base pk ch g f C v| ≤
      2*Real.sqrt (2/(Fintype.card (Pair p):ℝ)) +
      2*Real.sqrt ((C.steps.length:ℝ)*Figure5ExtractMonitor.hit addr (gates base pk (g pk) ch C)
        (A.call g f) (emptyInit C.input) m y.2) := by
  intro a c ch ft v
  let input : State (Basis p W) := emptyInit C.input
  let H := A.call g f
  let J := conjugate a y (A.call g ft)
  let K := conjugate a y H
  let L := Figure5ExtractMonitor.locus (addr (p:=p) (W:=W)) (m,y.2)
  have agree (f' : F p) (h : ∀ u : Final p, u.2.2 ≠ y.2 → f' u = f u) (w : State (Basis p W)) :
      conjugate a y (A.call g f') (keep L w) = H (keep L w) := by
    change frame a y (A.call g f' (frame a y (keep L w))) = _
    erw [A.off a y g f f' h w,QuantumChallengeCell.frame_twice]
  have hj : ∀ w, J (keep L w) = H (keep L w) := agree ft (fun u h =>
    Function.update_of_ne (fun (e : u=(c,s,y.2)) => h (congrArg (fun t : Final p => t.2.2) e)) _ _)
  have hk : ∀ w, K (keep L w) = H (keep L w) := agree f (fun _ _ => rfl)
  let us := gates base pk (g pk) ch C
  let last := prep base pk (g pk) ch C.lastGate
  have cmp := acceptance (us.map (paired L J K (fun w => (hj w).trans (hk w).symm))) input
    (QuantumChallengeCell.emptyInit_unit _ C.unit) last (visibleEvent C.accept)
  erw [hits a y H J K hj hk,runs,runs] at cmp
  have sc (f' : F p) : scoreWith A base pk ch g f' C (frame a y input) =
      acceptMass (visibleEvent C.accept) (last (execute (conjugate a y (A.call g f')) us input)) := by
    unfold scoreWith gates
    rw [run_frame base pk a y C.steps,Figure5ExtractGates.prep_frame base pk a y,accept_frame]
    rfl
  have trick := (abs_sub_le (scoreWith A base pk ch g ft C v) (scoreWith A base pk ch g ft C (frame a y input))
    (scoreWith A base pk ch g f C v)).trans (add_le_add_right (abs_sub_le _ (scoreWith A base pk ch g f C (frame a y input)) _) _)
  rw [sc,sc] at trick
  have r₁ := rounded A base pk ch g ft C a y
  have r₂ := rounded A base pk ch g f C a y
  rw [abs_sub_comm] at r₂
  rw [sc] at r₁ r₂
  erw [List.length_map, show us.length = C.steps.length from List.length_map _] at cmp
  simp only [Bool.false_eq_true,if_false,if_true] at cmp
  exact trick.trans ((add_le_add r₁ (add_le_add cmp r₂)).trans_eq (by ring))

theorem point (base : Ietf.Primitives) (pk : Pub p) (g : G₁ p) (f : F p) (m : Field p) (s : Salt p)
    (y : Pair p) (z : Field p) (C : Circuit p W) :
    let a : Derive p := (g pk,m,s)
    let c := (pke p base).encrypt pk m y.1
    let ch := (c,s)
    let ft := Function.update f (c,s,y.2) z
    let v := conditioned a y C.input
    |score base pk ch g ft C v - score base pk ch g f C v| ≤
      2*Real.sqrt (2/(Fintype.card (Pair p):ℝ)) +
      2*Real.sqrt ((C.steps.length:ℝ)*Figure5ExtractMonitor.hit addr (gates base pk (g pk) ch C)
        (Figure5ExtractQuery.query g f) (emptyInit C.input) m y.2) := by
  exact pointWith standard base pk g f m s y z C

theorem score_zero (base : Ietf.Primitives) (pk : Pub p) (ct : Cipher p) (g : G₁ p) (f f' : F p)
    (C : Circuit p W) (v : State (Basis p W)) (empty : C.steps.length=0) :
    score base pk ct g f' C v = score base pk ct g f C v := by
  simp only [score,scoreWith,gates,List.length_eq_zero_iff.mp empty,List.map_nil,execute]

end
end Frodo.Security.Figure5ExtractPoint
