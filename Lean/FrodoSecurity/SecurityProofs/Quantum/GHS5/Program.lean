import SecurityProofs.Quantum.GHS5.Clock
import SecurityProofs.Quantum.GHS5.Emit
import SecurityProofs.Quantum.GHS5.Ports

/-! A reversible controller for an adaptive CPA strategy. Each phase has
its own cell. Once written, the cell may be used as a control but no
subsequent operation can erase it or merge its different outcomes. -/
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

abbrev Steps (n : ℕ) := List (Fin n × CPA.Phase)

structure Ready (xs : Steps n) (h : Memory → Book) (t : Memory → Node) : Prop where
  nodup : (xs.map Prod.fst).Nodup
  free : ∀ j ∈ xs.map Prod.fst, Free j h ∧ Free j t

section

variable {i : Fin n} {p : CPA.Phase} {xs : Steps n}

theorem Ready.head {h : Memory → Book} {t : Memory → Node}
    (r : Ready ((i,p)::xs) h t) : Free i h ∧ Free i t :=
  r.free i List.mem_cons_self

theorem Ready.unused {h : Memory → Book} {t : Memory → Node}
    (r : Ready ((i,p)::xs) h t) : i ∉ xs.map Prod.fst :=
  (List.nodup_cons.mp r.nodup).1

theorem Ready.tail {h : Memory → Book} {t : Memory → Node}
    (r : Ready ((i,p)::xs) h t) (j : Fin n) (mem : j ∈ xs.map Prod.fst) :
    j ≠ i ∧ Free j h ∧ Free j t :=
  ⟨fun eq => r.unused (eq ▸ mem), r.free j (List.mem_cons_of_mem _ mem)⟩

theorem Ready.oracle {h : Memory → Book} {t : Memory → Node}
    (r : Ready ((i,.oracle)::xs) h t) : Ready xs h (tick i .oracle t) := by
  refine ⟨(List.nodup_cons.mp r.nodup).2, fun j mem => ?_⟩
  obtain ⟨ne,fh,ft⟩ := r.tail j mem
  exact ⟨fh,tick_free ne ft⟩

theorem Ready.work {h : Memory → Book} {t : Memory → Node}
    (r : Ready ((i,.work)::xs) h t) :
    Ready xs (logStep h t) (tick i .work t) := by
  refine ⟨(List.nodup_cons.mp r.nodup).2, fun j mem => ?_⟩
  obtain ⟨ne,fh,ft⟩ := r.tail j mem
  exact ⟨log_free fh ft,tick_free ne ft⟩

end

variable [Nonempty PK] [Nonempty C] (enc : PK → M → R → C) (pk : Slot u c → PK)

def build : (xs : Steps n) → (h : Memory → Book) → (t : Memory → Node) →
    Ready xs h t → Online.Circuit (Memory × Z) S K enc pk (fun x => h x.1)
  | [],_,t,_ => .done (Finset.univ.filter (fun x => x.2 ∈ event (t x.1)))
  | (i,.oracle)::xs,h,t,r =>
    .query (gQuery i h t r.head.1 r.head.2)
      (.query (hQuery i h t r.head.1 r.head.2)
        (build xs h (tick i .oracle t) r.oracle))
  | (i,.work)::xs,h,t,r =>
    .localGate (Control.compute enc pk h (fun m _ => gate (t m)) (fun _ _ _ _ => rfl))
      (.request (fun x => choice (h x.1) (t x.1)) (fun _ j e => choice_fresh _ _ j e)
        (.localGate (emit enc pk i (logStep h t) t (log_free r.head.1 r.head.2) r.head.2)
          (build xs (logStep h t) (tick i .work t) r.work)))

theorem build_counts (xs : Steps n) (h : Memory → Book) (t : Memory → Node)
    (r : Ready xs h t) :
    (build enc pk xs h t r).queries = 2 * (xs.map Prod.snd).count .oracle ∧
    (build enc pk xs h t r).gCount = (xs.map Prod.snd).count .oracle := by
  induction xs generalizing h t with
  | nil => exact ⟨rfl,rfl⟩
  | cons a xs ih =>
    obtain ⟨i,p⟩ := a
    cases p with
    | oracle =>
      obtain ⟨q,g⟩ := ih _ _ r.oracle
      simp [build,Online.Circuit.queries,Online.Circuit.gCount,q,g,Nat.mul_add,Nat.add_comm]
      omega
    | work =>
      simp [build,Online.Circuit.queries,Online.Circuit.gCount]
      exact ih _ _ r.work

end
end Frodo.Security.GHS5.Compile
