import SecurityProofs.Quantum.GHS5.Play
import SecurityProofs.Quantum.GHS5.Program
import SecurityProofs.Quantum.GHS5.LocalStep
import SecurityProofs.Quantum.GHS5.QueryStep

/-! Semantics of the compiled controller. The proof starts with a
single fixed public key vector, hash table, message and salt tapes, and
challenge bit. It applies to arbitrary unnormalized input states. -/
namespace Frodo.Security.GHS5.Compile
open QuantumDecapInstrument QuantumPuncture QuantumDecapInstrument.Sequence
open Rewind Rewind.Online
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 3000
set_option maxHeartbeats 500000
set_option maxRecDepth 5000

variable {PK SK M R C S K Z : Type} {u c n : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]
  [Fintype C] [Fintype K] [Nonempty S] [Nonempty K]

variable [NeZero c]
local notation "Memory" => Mem n Z PK M S C K
local notation "Node" => CPA u c PK M R C S K Z
local notation "Cell" => Token Z PK M S C K
local notation "Book" => Log (Slot u c)
local notation "Replies" => Online.Tape (Slot u c) S K C
local notation "Input" => Ket (PK × M × S) R Z

local instance (priority := 2000) : Fintype (DB (PK × M × S) R) :=
  letI : DecidableEq (PK × M × S) := Classical.typeDecidableEq _
  inferInstance

section

variable [Nonempty PK] [Nonempty C] (enc : PK → M → R → C) (pk : Slot u c → PK)

theorem build_keeps (xs : Steps n) (h : Memory → Book) (t : Memory → Node)
    (r : Ready xs h t) (j : Fin n) (off : j ∉ xs.map Prod.fst) :
    (build enc pk xs h t r).Retains (filterCell j) := by
  induction xs generalizing h t with
  | nil => trivial
  | cons a xs ih =>
    obtain ⟨i,p⟩ := a
    have ne : j ≠ i := fun e => off (List.mem_cons.mpr (.inl e))
    have rest : j ∉ xs.map Prod.fst := fun m => off (List.mem_cons_of_mem _ m)
    cases p with
    | oracle =>
      rw [build]
      exact ⟨fun f => gQuery_keeps i h t r.head.1 r.head.2 f j ne,
        fun f => hQuery_keeps i h t r.head.1 r.head.2 f j ne, ih _ _ r.oracle rest⟩
    | work =>
      rw [build]
      exact ⟨fun a => compute_keeps enc pk h (fun m => gate (t m)) a j,
        fun a => emit_keeps enc pk i (logStep h t) t _ _ a j ne, ih _ _ r.work rest⟩

end

variable [Nonempty PK] [Nonempty C] (enc : PK → M → R → C) (pk : Fin u → PK)
  (z : R) (salt : Slot u c → S) (w : GHS5.Tape u c PK M C S K) (b : Bool)

private theorem work_play (i : Fin n) (xs : Steps n) (h : Memory → Book) (t : Memory → Node)
    (r : Ready ((i,.work)::xs) h t) (a : Replies) (m : Memory) (v : Input)
    (blank : m i = none) :
    ((build enc (copies pk) ((i,.work)::xs) h t r).tree (w.1,w.2.2) b (h m) a).play
        (copies pk) z false (pairs salt w) (put m v) =
      localValue enc pk z salt w b (h m) a (t m) v (fun a' y v' =>
        ((build enc (copies pk) xs (logStep h t) (tick i .work t) r.work).tree
          (w.1,w.2.2) b (logStep h t m) a').play (copies pk) z false (pairs salt w)
            (put (Function.update m i y) v')) := by
  let rest := build enc (copies pk) xs (logStep h t) (tick i .work t) r.work
  let E := emit enc (copies pk) i (logStep h t) t (log_free r.head.1 r.head.2) r.head.2
  let k := fun a' y v' =>
    (rest.tree (w.1,w.2.2) b (logStep h t m) a').play (copies pk) z false (pairs salt w)
      (put (Function.update m i y) v')
  have next (a' : Replies) (v' : Input) :
      (rest.tree (w.1,w.2.2) b (logStep h t m) a').play (copies pk) z false (pairs salt w)
        (E.apply a' (put m v')) =
      afterWrite enc (copies pk) (logStep h t m) (t m) k a' v' := by
    rw [play_observe rest _ _ _ _ _ _ _ (filterCell i)
      (build_keeps enc (copies pk) _ _ _ r.work i r.unused)]
    apply Finset.sum_congr rfl
    intro y _
    unfold E
    rw [emit_part enc (copies pk) i (logStep h t) t
      (log_free r.head.1 r.head.2) r.head.2 a' m blank v' y]
  rw [build,Online.Circuit.tree,Online.Tree.play,
    compute_put enc (copies pk) h (fun m => gate (t m)) a m v]
  erw [request_put (fun m => choice (h m) (t m)),localValue]
  cases e : choice (h m) (t m) with
  | none =>
    have eq : logStep h t m = none :: h m := by rw [logStep,e]
    rw [eq] at next
    exact next a _
  | some j =>
    have eq : logStep h t m = some j :: h m := by rw [logStep,e]
    rw [eq] at next
    simp only [if_neg (choice_fresh _ _ _ e)]
    apply Finset.sum_congr rfl
    intro r _
    exact next _ _

theorem build_play (xs : Steps n) (h : Memory → Book) (t : Memory → Node)
    (r : Ready xs h t) (a : Replies) (m : Memory) (v : Input)
    (fresh : ∀ j ∈ xs.map Prod.fst, m j = none)
    (ok : legal pk (slots (h m)) a (t m)) (fits : CPA.Fits (xs.map Prod.snd) (t m)) :
    ((build enc (copies pk) xs h t r).tree (w.1,w.2.2) b (h m) a).play
        (copies pk) z false (pairs salt w) (put m v) =
      CPA.live enc pk z salt w b (t m) v := by
  induction xs generalizing h t a m v with
  | nil =>
    obtain ⟨E,e⟩ := fits
    rw [build,Online.Circuit.tree,Online.Tree.play]
    erw [accept_put (fun m => event (t m)) m v,e,
      event,CPA.live]
    unfold QROM.acceptMass
    apply Finset.sum_congr
    · ext x
      simp
    · intro x _
      rfl
  | cons x xs ih =>
    obtain ⟨i,p⟩ := x
    have blank := fresh i List.mem_cons_self
    have next (y : Cell) (j : Fin n) (mem : j ∈ xs.map Prod.fst) :
        Function.update m i y j = none := by
      rw [Function.update_of_ne (r.tail j mem).1]
      exact fresh j (List.mem_cons_of_mem _ mem)
    have adv (y : Cell) :
        tick i p t (Function.update m i y) = advance p (t m) y := by
      rw [tick,r.head.2,Function.update_self]
    cases p with
    | oracle =>
      rw [build,Online.Circuit.tree,Online.Tree.play,Online.Circuit.tree,Online.Tree.play,
        ports_put i h t r.head.1 r.head.2 w.1 m blank v,portStep_eq i w.1 m (t m) blank v]
      obtain ⟨ok',fits',score⟩ := query_step enc pk z salt w b (h m) a _ (t m) v ok fits
      refine Eq.trans ?_ score
      have step := ih h _ r.oracle a _ (qVec w.1 (t m) v) (next (qCell w.1 (t m)))
      rw [r.head.1,adv] at step
      exact step ok' fits'
    | work =>
      rw [work_play enc pk z salt w b i xs h t r a m v blank]
      apply local_step enc pk z salt w b (h m) a (xs.map Prod.snd) (t m) v ok fits
      · intro a' y
        have zero : put (Function.update m i y) (0 : Input) = 0 := by
          ext ⟨⟨m',z'⟩,d⟩
          simp
        rw [zero,play_zero]
      · intro a' y v' ok' fits'
        have step := ih _ _ r.work a' _ v' (next y)
        rw [log_free r.head.1 r.head.2,adv] at step
        exact step ok' fits'

end
end Frodo.Security.GHS5.Compile
