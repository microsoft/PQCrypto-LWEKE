import SecurityProofs.Quantum.RewindCircuit

/-! Defer the classical request measurement. The retained log separates the branches. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Online
open QuantumChallengeCell Finset
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 400000
set_option maxRecDepth 5000
set_option synthInstance.maxSize 2000
set_option pp.maxSteps 350
open Rewind.Frame (Address Target undo tag)
open Serial (Call Basis Coins Table Input)
open Public (Encrypt)
open QuantumDecapInstrument.Sequence (Port)
variable {Z J PK M S R C K : Type} [Fintype Z] [Fintype J] [Fintype PK]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype R] [Nonempty R]
  [Fintype C] [Fintype K] [Nonempty K] [LinearOrder (Address PK M S)]
attribute [local instance 2000] Classical.typeDecidableEq
variable {enc : Encrypt PK M R C} {pk : J → PK} {h : Z → Log J}

theorem Stable.onLog [Nonempty J] {U : Unitary (Basis Z PK M S R)}
    (hu : Stable h U) {l : Log J} {v : State (Basis Z PK M S R)} (hv : OnLog h l v) :
    OnLog h l (U v) := by
  let j : J := Classical.choice inferInstance
  let p := fun z => if h z = l then none else some j
  have hp : ∀ z z', h z = h z' → p z = p z' := by
    intro z z' eq
    simp only [p,eq]
  have eq : project p none v = v := by
    apply part_id
    exact fun i hi => hv _ _ fun e => hi (ite_eq_left e)
  have e := hu p none hp v
  rw [eq] at e
  intro z d hn
  exact (congrArg (fun w : State (Basis Z PK M S R) => w (z,d)) e).trans
    (by simp [project,p,hn])

namespace Circuit

private theorem undo_zero (x : J → Address PK M S) (r : J → R) (f : Z → List J) :
    undo x r f (0 : State (Basis Z PK M S R)) = 0 := by
  ext ⟨z,d⟩
  simp [Frame.undo_at]

private theorem run_zero (B : Circuit Z S K enc pk h) (x : J → Address PK M S) (r : J → R)
    (f : Table PK M C S K) (u : Tape J S K C) : B.run x r f u 0 = 0 := by
  induction B <;> simp only [run,undo_zero,map_zero, *]

private theorem undo_project (x : J → Address PK M S) (r : J → R)
    (p : Z → Option J) (j : Option J) (f : Z → List J) (v : State (Basis Z PK M S R)) :
    undo x r f (project p j v) = project p j (undo x r f v) := by
  ext ⟨z,d⟩
  simp only [Frame.undo_at,project,part_apply]
  rfl

private theorem project_request (x : J → Address PK M S) (r : J → R)
    (p : Z → Option J) (j : Option J) (v : State (Basis Z PK M S R)) :
    undo x r (fun z => (p z).toList) (project p j v) =
      undo x r (fun _ => j.toList) (project p j v) := by
  ext ⟨z,d⟩
  by_cases eq : p z = j <;> simp [project,eq]

theorem split_pay (B : Circuit Z S K enc pk h) (x : J → Address PK M S) (r : J → R)
    (f : Table PK M C S K) (u : Tape J S K C) (p : Z → Option J)
    (hp : ∀ z z', h z = h z' → p z = p z') (v : State (Basis Z PK M S R)) :
    B.pay x r f u v = ∑ j, B.pay x r f u (project p j v) := by
  induction B generalizing v with
  | done E =>
    simp only [pay,decision,run,project]
    exact (part_accept _ _ _).symm
  | localGate U rest ih =>
    simp only [pay,decision,run,U.stable u p _ hp]
    exact ih hp _
  | query o rest ih =>
    simp only [pay,decision,run,o.stable f p _ hp]
    exact ih hp _
  | request p' fresh rest ih =>
    have key : ∀ z z', extend _ p' z = extend _ p' z' → p z = p z' :=
      fun z z' e => hp z z' (List.cons.inj e).2
    simp only [pay,decision,run,undo_project]
    exact ih key _

private theorem on_branch {v : State (Basis Z PK M S R)} {l : Log J} (hv : OnLog h l v)
    (p : Z → Option J) (j : Option J) :
    OnLog (extend h p) (j::l) (project p j v) := by
  intro z d hn
  simp only [project,part_apply]
  split
  next eq => exact hv _ _ (fun e => hn (by simp only [extend,eq,e]))
  · rfl

private theorem on_swap {v : State (Basis Z PK M S R)} {l : Log J} (hv : OnLog h l v)
    (x : Address PK M S) (r : R) : OnLog h l (frame x r v) :=
  fun z d hn => hv z (swapDB x r d) hn

def addresses (pk : J → PK) (t : J → M × S) (j : J) := (pk j,t j)

def replies (enc : Encrypt PK M R C) (pk : J → PK) (w : Coins J PK M C S K)
    (b : Bool) (t : J → M × S) (r : J → R) : Tape J S K C :=
  fun j => answer enc pk w b j (t j) (r j)

/-- For a fixed slot tape the measured online controller and the physical
reversible script agree. The partial reply table only needs to be correct
on the recorded prefix. -/
theorem fixed_eq [Nonempty J] (B : Circuit Z S K enc pk h) (w : Coins J PK M C S K)
    (b : Bool) (t : J → M × S) (r : J → R) (l : Log J) (u : Tape J S K C)
    (v : State (Basis Z PK M S R)) (hv : OnLog h l v)
    (agree : ∀ j ∈ slots l, u j = replies enc pk w b t r j) :
    (B.tree w b l u).fixed pk t r v =
      B.pay (addresses pk t) r w.1 (replies enc pk w b t r) v := by
  let x := addresses pk t
  let full := replies enc pk w b t r
  induction B generalizing v l u with
  | done E => rfl
  | localGate U rest ih =>
    rw [tree,Tree.fixed,ih l u _ ((U.stable u).onLog hv) agree,U.local_data u full l v hv agree]
    rfl
  | query o rest ih =>
    rw [tree,Tree.fixed,ih l u _ ((o.stable w.1).onLog hv) agree]
    rfl
  | @request h p fresh rest ih =>
    have hp : ∀ z z', extend h p z = extend h p z' → p z = p z' :=
      fun _ _ eq => (List.cons.inj eq).1
    change _ = rest.pay x r w.1 full (undo x r (fun z => (p z).toList) v)
    rw [tree, Tree.fixed, split_pay rest x r w.1 full p hp]
    apply sum_congr rfl
    intro j _
    rw [← undo_project,project_request]
    cases j with
    | none =>
      simp only [Option.toList_none,Frame.undo_empty]
      exact ih (none::l) u _ (on_branch hv p none) agree
    | some j =>
      by_cases bad : j ∈ slots l
      · have zero : project p (some j) v = 0 := by
          ext ⟨z,d⟩
          simp only [project,part_apply,PiLp.zero_apply]
          split
          next hit =>
            exact hv _ _ fun eq => fresh z j hit (by rwa [issued,eq])
          · rfl
        simp [bad,Tree.fixed,zero,undo_zero,pay,run_zero,QROM.acceptMass]
      · simp only [bad,↓reduceIte,Tree.fixed]
        have step : ∀ i ∈ slots (some j :: l),
            Function.update u j (answer enc pk w b j (t j) (r j)) i = full i := by
          intro i hi
          change i ∈ j :: slots l at hi
          by_cases e : i = j
          · rw [e,Function.update_self]
            rfl
          rw [Function.update_of_ne e]
          exact agree i ((List.mem_cons.mp hi).resolve_left e)
        have gate : undo x r (fun _ : Z => (some j).toList) (project p (some j) v) =
            frame (pk j,t j) (r j) (project p (some j) v) := by
          ext ⟨z,d⟩
          rfl
        rw [gate]
        exact ih _ _ _ (on_swap (on_branch hv p (some j)) _ _) step

end Circuit

end
end Frodo.Security.QuantumPuncture.Rewind.Online
