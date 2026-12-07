import SecurityProofs.Quantum.SparseReply
import SecurityProofs.Quantum.AdaptiveLooseFamily

/-! The recovery tester's measured prefix and monitored suffix on one sparse
G₂ register. Sums implement the Born semantics of the indicated measurements. -/
namespace Frodo.Security.QuantumSparseStorage
open Frodo Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA Figure5MeasuredCompiler
open QuantumDecapInstrument QuantumExtract QuantumPuncture Sequence
open Figure5QuantumMonitor (Secrets marksAddress)
open QuantumAdaptiveLoose Figure5MeasuredCCA.Loose
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
attribute [local instance 2200] Figure5MeasuredCCA.deriveEq
set_option linter.unusedSectionVars false
set_option maxRecDepth 7000
set_option maxHeartbeats 630000
variable {p : Profile} [LinearOrder (Derive p)] {Z : Type} [Fintype Z]

abbrev Sim (p : Profile) [LinearOrder (Derive p)] (Z : Type) [Fintype Z] :=
  SparseKet (Derive p) (Pair p) Z

def onWork (U : Unitary Z) (v : Sim p Z) : Sim p Z :=
  (WithLp.equiv 2 _).symm fun ⟨z,r⟩ => U ((WithLp.equiv 2 _).symm fun w => v (w,r)) z

def selectWork (pred : Z → Prop) (v : Sim p Z) : Sim p Z :=
  (WithLp.equiv 2 _).symm fun ⟨z,r⟩ => if pred z then v (z,r) else 0

theorem work_eq (U : Unitary Z) (v : Sim p Z) :
    asTable (onWork U v) = compute U (asTable v) := rfl


def unmarked (a : Z → Addr p) (k : Secrets p) (v : Sim p Z) : Sim p Z :=
  selectWork (fun z => ¬ marksAddress (a z) k) v

theorem keep_eq (a : Z → Addr p) (k : Secrets p) (v : Sim p Z) :
    asTable (unmarked a k v) = keep (I:=Prefix.Basis p Z) (Figure5ExtractMonitor.locus (fun i : Prefix.Basis p Z => a i.1) k) (show EuclideanSpace ℂ (Prefix.Basis p Z) from asTable v) := by
  ext ⟨z,d⟩; by_cases h : marksAddress (a z) k <;>
    simp [unmarked,selectWork,asTable,keep,Figure5ExtractMonitor.locus,h]

private theorem sameNorm (v : Sim p Z) : ‖asTable v‖=‖v‖ := by
  let e := LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ ((Equiv.refl Z).prodCongr (tableEquiv (X:=Derive p) (Y:=Pair p)).symm)
  exact e.norm_map v

def check (a : Z → Addr p) (k : Secrets p) (v : Sim p Z) (next : Sim p Z → ℝ) : ℝ :=
  let rest := unmarked a k v
  ‖v-rest‖^2 + next rest

private def normAt {I : Type} [Fintype I] (v : EuclideanSpace ℂ I) := ‖v‖

private theorem removedAny {I : Type} [fin : Fintype I] (S : Finset I) (v : EuclideanSpace ℂ I)
    (fin' : Fintype I) : (@normAt I fin' (v-@keep I fin S v))^2 = @QROM.acceptMass I fin S v := by
  revert fin'
  have h : (@normAt I fin (v-@keep I fin S v))^2 = @QROM.acceptMass I fin S v := @removed_sq I fin S v
  intro f; rw [Subsingleton.elim f fin]; exact h

theorem check_mass (a : Z → Addr p) (k : Secrets p) (v : Sim p Z) :
    ‖v-unmarked a k v‖^2=QROM.acceptMass (ι:=Prefix.Basis p Z) (Figure5ExtractMonitor.locus (fun i : Prefix.Basis p Z => a i.1) k) (show EuclideanSpace ℂ (Prefix.Basis p Z) from asTable v) := by
  rw [←sameNorm]
  have e : asTable (v-unmarked a k v) = asTable v - asTable (unmarked a k v) := rfl
  rw [e,keep_eq]
  exact removedAny (I:=Prefix.Basis p Z) (Figure5ExtractMonitor.locus (fun i : Prefix.Basis p Z => a i.1) k)
    (show EuclideanSpace ℂ (Prefix.Basis p Z) from asTable v) _

/-- Uniform G₂ starts with zero occupied records. -/
def start (ψ : State Z) : Sim p Z :=
  (WithLp.equiv 2 _).symm fun ⟨z,r⟩ => if r=empty then ψ z else 0

open private Sequence.empty_tensor from SecurityProofs.Quantum.DecapUniform
theorem start_eq (ψ : State Z) : asTable (start (p:=p) ψ) = changeDB (uniformTable ψ) := by
  ext ⟨z,d⟩
  change (if encode d=empty then ψ z else 0) = compress (uniformTable ψ) d z
  rw [compress_uniform,Sequence.empty_tensor]
  have e : encode d = empty ↔ d=fun _ => none :=
    ⟨fun h => by rw [←decode_encode d,h]; rfl,fun h => h ▸ encode_empty⟩
  by_cases h : d=fun _ => none <;> simp [e,h]

/-- Both phases use exactly the same G₂ records. A challenge starts monitoring
future G₂ and F addresses without a global table operation. -/
def run (pr : Ietf.Primitives) (u : Setup p) (ch : Cipher p) (published : Field p) (k : Secrets p) :
    {b : Bool} → Program p Z b → Bool → Sim p Z → ℝ
  | _,.done _,_,_ => 0
  | _,.gate U t,watch,v => run pr u ch published k t watch (onWork U v)
  | _,.g1 P t,watch,v => run pr u ch published k t watch (onWork (fixedQuery P u.g) v)
  | _,.g2 P t,watch,v =>
    let next := fun w => run pr u ch published k t watch (sparseRead P w)
    if watch then check (fun z => .inr (.inl (P.address z))) k v next else next v
  | _,.finalHash P t,watch,v =>
    let next := fun w => run pr u ch published k t watch (onWork (fixedQuery P u.f) w)
    if watch then check (fun z => .inr (.inr (P.address z))) k v next else next v
  | _,.observe L t,watch,v => ∑ o, run pr u ch published k (t o) watch (selectWork (fun z => L z=o) v)
  | _,.decap ct t,watch,v =>
    if watch && decide (ch=ct) then run pr u ch published k (t none) watch v
    else ∑ o : Option (Derive p) × Field p, run pr u ch published k (t (some o.2)) watch (sparseBranch pr u ct v o.1 o.2)
  | _,.challenge t,_,v => run pr u ch published k (t ch published) true v

-- Explicit constructor equations avoid generating the large recursive equation table at each rewrite.
section RunEquations
variable (pr : Ietf.Primitives) (u : Setup p) (ch : Cipher p) (published : Field p) (k : Secrets p)
variable {b : Bool} (watch : Bool) (v : Sim p Z)

theorem run_done (E : Finset Z) :
    run pr u ch published k (.done E : Program p Z b) watch v = 0 := rfl

theorem run_gate (U : Unitary Z) (t : Program p Z b) :
    run pr u ch published k (.gate U t) watch v = run pr u ch published k t watch (onWork U v) := rfl

theorem run_g1 (P : Port (Pub p) (Field p) Z) (t : Program p Z b) :
    run pr u ch published k (.g1 P t) watch v = run pr u ch published k t watch (onWork (fixedQuery P u.g) v) := rfl

theorem run_g2 (P : Port (Derive p) (Pair p) Z) (t : Program p Z b) :
    run pr u ch published k (.g2 P t) watch v =
      let next := fun w => run pr u ch published k t watch (sparseRead P w)
      if watch then check (fun z => .inr (.inl (P.address z))) k v next else next v := rfl

theorem run_f (P : Port (Final p) (Field p) Z) (t : Program p Z b) :
    run pr u ch published k (.finalHash P t) watch v =
      let next := fun w => run pr u ch published k t watch (onWork (fixedQuery P u.f) w)
      if watch then check (fun z => .inr (.inr (P.address z))) k v next else next v := rfl

theorem run_observe (L : Z → Z) (t : Z → Program p Z b) :
    run pr u ch published k (.observe L t) watch v =
      ∑ o, run pr u ch published k (t o) watch (selectWork (fun z => L z=o) v) := rfl

theorem run_decap (ct : Cipher p) (t : Option (Field p) → Program p Z b) :
    run pr u ch published k (.decap ct t) watch v =
      if watch && decide (ch=ct) then run pr u ch published k (t none) watch v
      else ∑ o : Option (Derive p) × Field p,
        run pr u ch published k (t (some o.2)) watch (sparseBranch pr u ct v o.1 o.2) := rfl

theorem run_challenge (t : Continuation p Z) :
    run pr u ch published k (.challenge t) watch v = run pr u ch published k (t ch published) true v := rfl

end RunEquations

end
end Frodo.Security.QuantumSparseStorage
