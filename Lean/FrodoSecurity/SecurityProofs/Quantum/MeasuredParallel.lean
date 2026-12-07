import SecurityProofs.Quantum.Figure5.MeasuredSource
import SecurityProofs.Quantum.ParallelLaneRecovery

/-! An exact implementation of a coherent tagged Figure 5 query by the three
typed oracle ports of the measured source. A parallel layer serializes its
active lanes; the equality is pointwise for arbitrary entangled input. -/
namespace Frodo.Security.QuantumMeasuredParallel
open Frodo Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA QuantumPuncture QROM
open QuantumDecapInstrument.Sequence
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxHeartbeats 400000
set_option maxRecDepth 6500
variable {p : Profile} {W : Type} [Fintype W] {n : ℕ}

abbrev Workspace (p : Profile) (W : Type) (n : ℕ) := QuantumParallel.Basis (Addr p) W n (width p)
abbrev Layer (p : Profile) (W : Type) [Fintype W] (n : ℕ) := QuantumParallel.Step (Addr p) W n (width p)

private def toggle (j : Fin n) (delta : Word (width p)) (y : Fin n → Word (width p)) :=
  Function.update y j (wordXor (y j) delta)

private theorem toggle_twice (j : Fin n) (d : Word (width p)) (y : Fin n → Word (width p)) :
    toggle j d (toggle j d y)=y := by
  funext i; by_cases e : i=j <;> simp [toggle,Function.update_apply,e]

private def perm (j : Fin n) (use : Addr p→Bool) (delta : Word (width p)) :
    Equiv.Perm (Workspace p W n) :=
  let go := fun b : Workspace p W n => (b.1,if use (b.1 j) then toggle j delta b.2.1 else b.2.1,b.2.2)
  let invol : Function.Involutive go := by
    rintro ⟨a,r,w⟩; dsimp only [go]; cases h : use (a j) <;> simp [toggle_twice]
  ⟨go,go,invol,invol⟩

private def port {D Y : Type} (choose : Addr p → Option D) (dummy : D) (bits : Y → Word (width p))
    (j : Fin n) : Port D Y (Workspace p W n) where
  address b := (choose (b.1 j)).getD dummy
  write y := perm j (fun a => (choose a).isSome) (bits y)
  fixed _ _ := rfl

private def g1 (j : Fin n) : Port (Pub p) (Field p) (Workspace p W n) :=
  port (fun a => match a with | .inl x => some x | _ => none)
    ⟨Vector.replicate 16 0,fun _ _ => 0⟩ (fun y => pad _ (Figure5Wire.field y)) j

private def g2 (j : Fin n) : Port (Derive p) (Pair p) (Workspace p W n) :=
  port (fun a => match a with | .inr (.inl x) => some x | _ => none)
    (Vector.replicate _ 0,Vector.replicate _ 0,Vector.replicate _ 0)
    (fun y => pad _ (Figure5Wire.field y.1 ++ Figure5Wire.field y.2)) j

private def finalHash (j : Fin n) : Port (Final p) (Field p) (Workspace p W n) :=
  port (fun a => match a with | .inr (.inr x) => some x | _ => none)
    (⟨fun _ _ => 0,fun _ _ => 0⟩,Vector.replicate _ 0,Vector.replicate _ 0)
    (fun y => pad _ (Figure5Wire.field y)) j

/-- Neither address tags nor active lanes are measured. Only the matching
tag writes to the selected response word in each basis component. -/
def typedLane (j : Fin n) (tail : Program p (Workspace p W n) b) :=
  Program.g1 (g1 j) (.g2 (g2 j) (.finalHash (finalHash j) tail))

private theorem port_at {D Y : Type} (pick : Addr p → Option D) (dummy : D) (bits : Y → Word (width p))
    (j : Fin n) (O : D→Y) (v : State (Workspace p W n)) (x : Fin n → Addr p)
    (y : Fin n → Word (width p)) (w : W) :
    fixedQuery (port pick dummy bits j) O v (x,y,w) =
    v (x,if (pick (x j)).isSome then toggle j (bits (O ((pick (x j)).getD dummy))) y else y,w) := rfl

theorem lane_state (j : Fin n) (g : G₁ p) (h : G₂ p) (f : F p) (v : State (Workspace p W n)) :
    fixedQuery (finalHash j) f (fixedQuery (g2 j) h (fixedQuery (g1 j) g v)) =
      QuantumParallel.query {j} (oracle p g h f) v := by
  ext ⟨x,y,w⟩
  change _ = v (x,QuantumParallel.answers {j} _ x y,w)
  simp only [g1,g2,finalHash,port_at]
  have one : QuantumParallel.answers {j} (oracle p g h f) x y = toggle j (oracle p g h f (x j)) y := by
    funext i; by_cases e : i=j <;> simp [QuantumParallel.answers,toggle,Function.update_apply,e]
  rw [one]
  rcases e : x j with a|(a|a) <;> simp [oracle]

theorem lane_direct (pr : Ietf.Primitives) (u : Setup p) (real : Bool) (h : G₂ p) (j : Fin n)
    (tail : Program p (Workspace p W n) b) (hist : Option (Cipher p)) (v : State (Workspace p W n)) :
    direct pr u real h (typedLane j tail) hist v =
      direct pr u real h tail hist (QuantumParallel.query {j} (oracle p u.g h u.f) v) := by
  simp only [typedLane,direct,lane_state]

theorem lane_fits (j : Fin n) (tail : Program p (Workspace p W n) b) (g f d : ℕ)
    (ok : Figure5MeasuredCCA.fits tail g f d) : Figure5MeasuredCCA.fits (typedLane j tail) (g+2) (f+1) d := by
  simp [typedLane,Figure5MeasuredCCA.fits,ok]

private def serial : List (Fin n) → Program p (Workspace p W n) b → Program p (Workspace p W n) b
  | [],t => t
  | j::s,t => typedLane j (serial s t)

private theorem join_query (j : Fin n) (s : Finset (Fin n)) (fresh : j∉s) (H : Addr p → Word (width p))
    (v : State (Workspace p W n)) :
    QuantumParallel.query s H (QuantumParallel.query {j} H v) = QuantumParallel.query (insert j s) H v := by
  ext ⟨x,y,w⟩
  change v (x,QuantumParallel.answers {j} H x (QuantumParallel.answers s H x y),w) =
    v (x,QuantumParallel.answers (insert j s) H x y,w)
  apply congrArg (fun r => v (x,r,w)); funext i
  by_cases e : i=j <;> by_cases m : i∈s <;> simp_all [QuantumParallel.answers]

private theorem serial_direct (pr : Ietf.Primitives) (u : Setup p) (real : Bool) (h : G₂ p)
    (js : List (Fin n)) (distinct : js.Nodup) (tail : Program p (Workspace p W n) b)
    (hist : Option (Cipher p)) (v : State (Workspace p W n)) :
    direct pr u real h (serial js tail) hist v = direct pr u real h tail hist
      (QuantumParallel.query js.toFinset (oracle p u.g h u.f) v) := by
  induction js generalizing v with
  | nil =>
    have eq : QuantumParallel.query (∅ : Finset (Fin n)) (oracle p u.g h u.f) v=v := by
      ext ⟨x,y,w⟩; change v (x,QuantumParallel.answers ∅ (oracle p u.g h u.f) x y,w)=_
      apply congrArg (fun r => v (x,r,w)); funext i; simp [QuantumParallel.answers]
    simp [serial,eq]
  | cons j js ih =>
    rw [serial,lane_direct,ih distinct.of_cons,List.toFinset_cons,join_query]
    simpa using (List.nodup_cons.mp distinct).1

private theorem serial_fits (js : List (Fin n)) (tail : Program p (Workspace p W n) b) (g f d : ℕ)
    (ok : Figure5MeasuredCCA.fits tail g f d) :
    Figure5MeasuredCCA.fits (serial js tail) (g+2*js.length) (f+js.length) d := by
  induction js with
  | nil => simpa [serial] using ok
  | cons j js ih =>
    simpa [serial,Nat.mul_add,Nat.add_assoc] using lane_fits j (serial js tail) _ _ d ih

/-- Serializes every active lane and leaves the rest of the measured
attacker, including its challenge/decapsulation continuations, untouched. -/
def layer (s : Layer p W n) (tail : Program p (Workspace p W n) b) : Program p (Workspace p W n) b :=
  .gate s.prepare (serial s.active.toList tail)

theorem layer_direct (pr : Ietf.Primitives) (u : Setup p) (real : Bool) (h : G₂ p)
    (s : Layer p W n) (tail : Program p (Workspace p W n) b) (hist : Option (Cipher p)) (v : State (Workspace p W n)) :
    direct pr u real h (layer s tail) hist v = direct pr u real h tail hist
      (QuantumParallel.query s.active (oracle p u.g h u.f) (s.prepare v)) := by
  simpa only [layer,direct,Finset.toList_toFinset] using
    serial_direct pr u real h s.active.toList s.active.nodup_toList tail hist (s.prepare v)

theorem layer_fits (s : Layer p W n) (tail : Program p (Workspace p W n) b) (g f d : ℕ)
    (ok : Figure5MeasuredCCA.fits tail g f d) :
    Figure5MeasuredCCA.fits (layer s tail) (g+2*s.active.card) (f+s.active.card) d := by
  simpa only [layer,Figure5MeasuredCCA.fits,Finset.length_toList] using serial_fits s.active.toList tail g f d ok

def schedule : List (Layer p W n) → Program p (Workspace p W n) b → Program p (Workspace p W n) b
  | [], t => t
  | s::ss, t => layer s (schedule ss t)

theorem schedule_direct (pr : Ietf.Primitives) (u : Setup p) (real : Bool) (h : G₂ p)
    (ss : List (Layer p W n)) (tail : Program p (Workspace p W n) b) (hist : Option (Cipher p)) (v : State (Workspace p W n)) :
    direct pr u real h (schedule ss tail) hist v = direct pr u real h tail hist
      (QuantumParallel.execute (oracle p u.g h u.f) ss v) := by
  induction ss generalizing v with
  | nil => rfl
  | cons s ss ih => rw [schedule,layer_direct,ih,QuantumParallel.execute]

theorem schedule_fits (ss : List (Layer p W n)) (tail : Program p (Workspace p W n) b) (g f d : ℕ)
    (ok : Figure5MeasuredCCA.fits tail g f d) :
    Figure5MeasuredCCA.fits (schedule ss tail) (g+2*QuantumParallel.calls ss) (f+QuantumParallel.calls ss) d := by
  induction ss with
  | nil => simpa [schedule,QuantumParallel.calls] using ok
  | cons s ss ih =>
    simpa only [schedule,QuantumParallel.calls,Nat.mul_add,←Nat.add_assoc,Nat.add_right_comm,
      Nat.add_comm s.active.card (QuantumParallel.calls ss),Nat.add_comm (2*s.active.card) (2*QuantumParallel.calls ss)]
      using layer_fits s (schedule ss tail) _ _ d ih

end
end Frodo.Security.QuantumMeasuredParallel
