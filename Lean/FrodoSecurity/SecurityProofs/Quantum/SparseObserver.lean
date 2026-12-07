import SecurityProofs.Quantum.SparseRun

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

private theorem post_eq (pr : Ietf.Primitives) (u : Setup p) (ch : Cipher p) (published : Field p) (k : Secrets p)
    {b : Bool} (P : Program p Z b) (hb : b=false) (v : Sim p Z) :
    run pr u ch published k P true v = hit (I:=Prefix.Basis p Z) (treeAux pr u ch P hb) k (show EuclideanSpace ℂ (Prefix.Basis p Z) from asTable v) := by
  induction P generalizing v with
  | done => rfl
  | gate U t ih => exact ih hb (onWork U v)
  | g1 P t ih => exact ih hb (onWork (fixedQuery P u.g) v)
  | g2 P t ih =>
    let a : Z → Addr p := fun z => .inr (.inl (P.address z))
    change check a k v (fun w => run pr u ch published k t true (sparseRead P w)) = _
    erw [treeAux.eq_5, hit.eq_4]
    unfold check
    dsimp only
    erw [check_mass a k v]
    congr 1
    rw [ih hb,sparseRead_refines,keep_eq] <;> rfl
  | finalHash P t ih =>
    let a : Z → Addr p := fun z => .inr (.inr (P.address z))
    change check a k v (fun w => run pr u ch published k t true (onWork (fixedQuery P u.f) w)) = _
    erw [treeAux.eq_4, hit.eq_4]
    unfold check
    dsimp only
    erw [check_mass a k v]
    congr 1
    rw [ih hb,work_eq,keep_eq] <;> rfl
  | observe L t ih =>
    exact Finset.sum_congr rfl fun o _ => ih o hb (selectWork (fun z => L z=o) v)
  | decap ct t ih =>
    change (if true && decide (ch = ct) then run pr u ch published k (t none) true v
      else ∑ o : Option (Derive p) × Field p,
        run pr u ch published k (t (some o.2)) true (sparseBranch pr u ct v o.1 o.2)) = _
    erw [treeAux.eq_7]
    by_cases e : ch=ct
    · subst ch
      simp only [decide_true,Bool.and_self,if_true,if_pos rfl]
      exact ih none hb v
    · simp only [e,decide_false,Bool.and_false,Bool.false_eq_true,if_false,Option.some.injEq]
      erw [hit.eq_3]
      apply Finset.sum_congr rfl; intro o _
      rw [ih _ hb,sparseBranch_refines] <;> rfl
  | challenge => contradiction

private abbrev ordinary (v : Sim p Z) : Input p Z :=
  changeDB (X:=Derive p) (Y:=Pair p) (Z:=Z) (asTable v)

private theorem ordinary_work (U : Unitary Z) (v : Sim p Z) :
    ordinary (onWork U v)=compute U (ordinary v) := compute_change U (asTable v)

private theorem ordinary_observe (L : Z→Z) (o : Z) (v : Sim p Z) :
    ordinary (selectWork (fun z => L z=o) v)=Measured.visible L (ordinary v) o :=
  observe_change L (asTable v) o

private theorem ordinary_read (P : Port (Derive p) (Pair p) Z) (v : Sim p Z) :
    ordinary (sparseRead P v)=MeasNoRecord.applyPort P (ordinary v) := by
  unfold ordinary; rw [sparseRead_prefix,change_twice_ket]

private theorem ordinary_reply (pr : Ietf.Primitives) (u : Setup p) (ct : Cipher p)
    (v : Sim p Z) (t : Option (Derive p)) (k : Field p) :
    ordinary (sparseBranch pr u ct v t k)=Measured.branch .sim pr (request u ct) (ordinary v) t k := by
  unfold ordinary; rw [sparseBranch_refines]; exact change_twice_ket _

private theorem pre_eq (pr : Ietf.Primitives) (u : Setup p) (ch : Cipher p) (published : Field p) (k : Secrets p)
    {b : Bool} (P : Program p Z b) (v : Sim p Z) :
    run pr u ch published k P false v =
      prefixRun (Z:=Z) pr u (fun _ _ => 0) (fun t w => hit (I:=Prefix.Basis p Z) (Prefix.suffix pr u ch published t) k
        (changeDB (X:=Derive p) (Y:=Pair p) (Z:=Z) w)) P (ordinary v) := by
  induction P generalizing v with
  | done => rfl
  | gate U t ih =>
    change run pr u ch published k t false (onWork U v) = _
    erw [prefixRun.eq_2, ← ordinary_work]
    exact ih (onWork U v)
  | g1 P t ih =>
    change run pr u ch published k t false (onWork (fixedQuery P u.g) v) = _
    erw [prefixRun.eq_3, ← ordinary_work]
    exact ih (onWork (fixedQuery P u.g) v)
  | finalHash P t ih =>
    change run pr u ch published k t false (onWork (fixedQuery P u.f) v) = _
    erw [prefixRun.eq_5, ← ordinary_work]
    exact ih (onWork (fixedQuery P u.f) v)
  | g2 P t ih =>
    change run pr u ch published k t false (sparseRead P v) = _
    erw [prefixRun.eq_4, ← ordinary_read]
    exact ih (sparseRead P v)
  | observe L t ih =>
    apply Finset.sum_congr rfl; intro o _
    simpa only [ordinary_observe] using ih o (selectWork (fun z => L z=o) v)
  | decap ct t ih =>
    change (∑ o : Option (Derive p) × Field p,
      run pr u ch published k (t (some o.2)) false (sparseBranch pr u ct v o.1 o.2)) = _
    erw [prefixRun.eq_7]
    apply Finset.sum_congr rfl; intro o _
    simpa only [ordinary_reply] using! ih (some o.2) (sparseBranch pr u ct v o.1 o.2)
  | challenge t =>
    change run pr u ch published k (t ch published) true v = _
    erw [prefixRun.eq_8]
    unfold ordinary; rw [change_twice_ket]; exact post_eq pr u ch published k (t ch published) rfl v

/-- Pointwise equality with the actual observer in the final PKE reduction,
for every attacker and fixed choice of all public data and monitor secrets. -/
theorem observer_refines (pr : Ietf.Primitives) (A : Strategy p Z) (fb : Field p) (pk : Pub p)
    (c : Body p) (s : Salt p) (g : G₁ p) (published : Field p) (f : F p) (k : Secrets p) :
    let u := cleanSetup pk fb g f
    let task := Prefix.family pr A fb pk c s g published f
    run pr u (c,s) published k (A.play pk) false (start (A.initial pk)) = hit task.tree k task.input := by
  intro u task
  rw [pre_eq]
  have observed := Prefix.observed pr u (Prefix.suffix pr u (c,s) published) k (A.play pk) (rooted (Z:=Z) u A)
  change _ = hit (I:=Prefix.Basis p Z) (Prefix.joined pr u (Prefix.suffix pr u (c,s) published) (A.play pk)) k
    (show EuclideanSpace ℂ (Prefix.Basis p Z) from rooted (Z:=Z) u A)
  rw [observed]
  have initial : ordinary (p:=p) (start (A.initial pk)) = rooted u A := by
    unfold ordinary; rw [start_eq,change_twice_ket]; rfl
  rw [initial]

end
end Frodo.Security.QuantumSparseStorage
