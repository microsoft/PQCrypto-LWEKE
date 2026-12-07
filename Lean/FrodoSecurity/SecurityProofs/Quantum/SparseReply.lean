import SecurityProofs.Quantum.SparsePort
import SecurityProofs.Quantum.Figure5.MeasuredCompileOps

/-! Sparse implementation of each outcome of the measured simulator's reply.
The address lookup and the verification read act on the same sparse register. -/
namespace Frodo.Security.QuantumSparseStorage
open Frodo Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA Figure5MeasuredCompiler
open QuantumDecapInstrument QuantumExtract QuantumPuncture Sequence
open Frodo.KEM (Profile)
open scoped Classical
open private Sequence.update from SecurityProofs.Quantum.DecapCircuit
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxRecDepth 7000
set_option maxHeartbeats 380000
variable {p : Profile} [LinearOrder (Derive p)] {Z : Type} [Fintype Z]

def lookupTarget (pr : Ietf.Primitives) (u : Setup p) (ct : Cipher p)
    (r : Register (Derive p) (Pair p)) : Option (Derive p) × ℕ :=
  counted (fun x => decide (x.1=u.g u.pk ∧ x.2.2=ct.2))
    (fun x y => decide ((pke p pr).encrypt u.pk x.2.1 y.1 = ct.1)) r.val

theorem lookupTarget_spec (pr : Ietf.Primitives) (u : Setup p) (ct : Cipher p)
    (db : Figure5ExtractQuery.Database p) :
    (lookupTarget pr u ct (encode db)).1 = extraction (targetFiber pr (request u ct)) db ∧
    (lookupTarget pr u ct (encode db)).2 ≤ (Sparse.live db).card := by
  obtain ⟨out,le⟩ := counted_spec (rows db) (fun x => decide (x.1=u.g u.pk ∧ x.2.2=ct.2))
    (fun x y => decide ((pke p pr).encrypt u.pk x.2.1 y.1=ct.1))
  refine ⟨out.trans (scan_correct db _ _ ?_),le.trans_eq (rows_length db)⟩
  intro x y
  change _ ↔ y ∈ targetFiber pr (wireRequest p u.pk u.sk (u.g u.pk) u.fallback ct (rawFinal p u.f)) x
  rw [Figure5ExtractGates.wire_fiber]
  simp [Figure5ExtractGates.fiber,and_assoc]

/-- Initialize the reply to the implicit rejection key and write the selected
address into a fresh register. -/
def ready (pr : Ietf.Primitives) (u : Setup p) (ct : Cipher p) (v : SparseKet (Derive p) (Pair p) Z) :
    SparseKet (Derive p) (Pair p) (Next (Derive p) Z (Field p)) :=
  (WithLp.equiv 2 _).symm fun ⟨⟨z,t,k⟩,r⟩ =>
    if k=fallbackKey (request u ct) ∧ (lookupTarget pr u ct r).1=t then v (z,r) else 0

private theorem ready_at (pr : Ietf.Primitives) (u : Setup p) (ct : Cipher p)
    (v : SparseKet (Derive p) (Pair p) Z) :
    Sequence.amplitude (asTable (ready pr u ct v)) =
      Growth.prepare (fun _ => targetFiber pr (request u ct)) (fun _ => fallbackKey (request u ct))
        (Sequence.amplitude (asTable v)) := by
  funext db ⟨z,t,k⟩
  simp only [Sequence.amplitude,ready,asTable,Growth.prepare,recordBranch,WithLp.equiv_symm_apply,PiLp.toLp_apply]
  rw [(lookupTarget_spec pr u ct db).1]; by_cases eq : k=fallbackKey (request u ct) <;> simp [eq]

/-- The branch corresponding to the measured private address and public key reply. -/
def sparseBranch (pr : Ietf.Primitives) (u : Setup p) (ct : Cipher p)
    (v : SparseKet (Derive p) (Pair p) Z) (t : Option (Derive p)) (k : Field p) :
    SparseKet (Derive p) (Pair p) Z :=
  (WithLp.equiv 2 _).symm fun ⟨z,r⟩ =>
    sparseRead (Growth.simPort pr (fun _ => request u ct)) (ready pr u ct v) ((z,t,k),r)

theorem sparseBranch_refines (pr : Ietf.Primitives) (u : Setup p) (ct : Cipher p)
    (v : SparseKet (Derive p) (Pair p) Z) (t : Option (Derive p)) (k : Field p) :
    asTable (sparseBranch pr u ct v t k) =
      decapBranch pr u ct (asTable v) (t,k) := by
  let P := Growth.simPort pr (fun _ : Z => request u ct)
  let w := asTable v
  let v₀ := ready pr u ct v
  have cc : compress (changeDB (X:=Derive p) (Y:=Pair p) (Z:=Z) w) = Sequence.amplitude w := by
    funext db z; exact congrArg (fun s : Ket (Derive p) (Pair p) Z => s (z,db)) (change_twice_ket w)
  ext ⟨z,db⟩
  change asTable (sparseRead P v₀) ((z,t,k),db) = compress (Measured.branch .sim pr (request u ct) (changeDB w) t k) db z
  rw [sparseRead_refines,compressedRead_at,show Measured.branch .sim pr (request u ct) (changeDB w) t k = _ from
    Measured.branch_step true pr (request u ct) (changeDB w) t k,Measured.compress_slice,Growth.compress_step,cc]
  exact congrArg (fun a => Growth.read P a db (z,t,k)) (ready_at pr u ct v)

theorem sparseBranch_supported (pr : Ietf.Primitives) (u : Setup p) (ct : Cipher p)
    (v : SparseKet (Derive p) (Pair p) Z) (q : ℕ) (h : supported q v) (t : Option (Derive p)) (k : Field p) :
    supported (q+1) (sparseBranch pr u ct v t k) := by
  have readyOK : supported q (ready pr u ct v) := by
    rintro ⟨z,t',k'⟩ r big; simp [ready,h z r big]
  intro z r big
  exact sparseRead_supported _ _ q readyOK (z,t,k) r big

theorem lookupTarget_supported (pr : Ietf.Primitives) (u : Setup p) (ct : Cipher p)
    {q : ℕ} {v : SparseKet (Derive p) (Pair p) Z} (cap : supported q v)
    (r : Register (Derive p) (Pair p)) (z : Z) (active : v (z,r)≠0) :
    (lookupTarget pr u ct r).2 ≤ q := by
  have le := (counted_spec r.val (fun x => decide (x.1=u.g u.pk ∧ x.2.2=ct.2))
    (fun x y => decide ((pke p pr).encrypt u.pk x.2.1 y.1=ct.1))).2
  exact le.trans (le_of_not_gt (fun over => active (cap z r over)))

end
end Frodo.Security.QuantumSparseStorage
