import SecurityProofs.Quantum.GHS5.Simulation
import SecurityProofs.Quantum.GHS5.Compressed
import SecurityProofs.Quantum.GHS5.Entry

/-! Turn a bounded adaptive CPA adversary into the online adversary used
in the rewinding reduction. The same circuit works for either challenge
bit and all presampled coins. Its choice of schedule is public. -/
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

variable [Nonempty PK] [Nonempty C] [Nonempty Z]
variable (enc : PK → M → R → C) (B : CPA.Adversary u c PK M R C S K Z)

def indices (ps : List CPA.Phase) : Steps ps.length :=
  List.ofFn (fun i => (i,ps.get i))

private theorem order (ps : List CPA.Phase) : (indices ps).map Prod.snd = ps := by
  rw [indices,List.map_ofFn]
  exact List.ofFn_get ps

private theorem initialReady (ps : List CPA.Phase) (pk : Fin u → PK) :
    Ready (indices ps) (fun _ => []) (fun _ => B.plan pk) := by
  constructor
  · rw [indices,List.map_ofFn,List.nodup_ofFn]
    exact Function.injective_id
  · exact fun _ _ => ⟨fun _ _ => rfl,fun _ _ => rfl⟩

private def initGate (pk : Fin u → PK) : Unitary Z :=
  (prepare_exists (Classical.arbitrary Z) (B.initial pk) (B.unit pk)).choose

private theorem initGate_eq (pk : Fin u → PK) :
    initGate B pk (EuclideanSpace.single (Classical.arbitrary Z) 1) = B.initial pk :=
  (prepare_exists (Classical.arbitrary Z) (B.initial pk) (B.unit pk)).choose_spec

abbrev Workspace (ps : List CPA.Phase) (Z PK M S C K : Type) :=
  Mem ps.length Z PK M S C K × Z

def online (ps : List CPA.Phase) :
    Online.Adversary (Workspace ps Z PK M S C K) (Slot u c) S K enc where
  start _ := (fun _ => none, Classical.arbitrary Z)
  blank _ := (Classical.arbitrary S, Classical.arbitrary K, Classical.arbitrary C)
  circuit keys :=
    let pk := fun i => keys (i,0)
    .localGate (Control.compute enc keys (fun _ => []) (fun _ _ => initGate B pk)
        (fun _ _ _ _ => rfl))
      (build enc keys (indices ps) (fun _ => []) (fun _ => B.plan pk)
        (initialReady B ps pk))

theorem online_counts (ps : List CPA.Phase) (keys : Slot u c → PK) :
    ((online enc B ps).circuit keys).queries = 2 * ps.count .oracle ∧
      ((online enc B ps).circuit keys).gCount = ps.count .oracle := by
  have counts := build_counts enc keys _ _ _ (initialReady B ps (fun i => keys (i,0)))
  rw [order] at counts
  exact counts

private def vacant (ψ : State Z) : Input :=
  (WithLp.equiv 2 _).symm fun x => if x.2 = (fun _ => none) then ψ x.1 else 0

private theorem vacant_gate (U : Unitary Z) (ψ : State Z) :
    compute U (vacant ψ : Input) = vacant (U ψ) := by
  ext ⟨i,d⟩
  change U ((WithLp.equiv 2 _).symm (fun j => if d = (fun _ => none) then ψ j else 0)) i =
    if d = (fun _ => none) then (U ψ) i else 0
  by_cases eq : d = (fun _ => none)
  · simp only [if_pos eq]
    rfl
  · simp only [if_neg eq]
    exact congrArg (fun v : State Z => v i) (map_zero U)

private theorem online_initial (ps : List CPA.Phase) (pk : Fin u → PK) :
    (online enc B ps).initial (copies pk) =
      put (fun _ : Fin ps.length => (none : Cell))
        (vacant (EuclideanSpace.single (Classical.arbitrary Z) 1) : Input) := by
  ext ⟨⟨m,i⟩,d⟩
  simp only [Online.Adversary.initial,online,PiLp.single_apply,put_at]
  by_cases hm : m = (fun _ => none) <;> by_cases hd : d = (fun _ => none) <;>
    simp [hm,hd,vacant,PiLp.single_apply]

theorem online_trial (g h d : ℕ) (cap : B.Bounded g h d) (ps : List CPA.Phase)
    (pk : Fin u → PK) (fits : CPA.Fits ps (B.plan pk))
    (z : R) (w : GHS5.Tape u c PK M C S K) (salt : Slot u c → S) (b : Bool) :
    cpaTrial enc pk z B w salt b =
      ((online enc B ps).controller (copies pk) (w.1,w.2.2) b).play (copies pk) z false
        (pairs salt w) ((online enc B ps).initial (copies pk)) := by
  let a := (online enc B ps).blank
  let m := fun _ : Fin ps.length => (none : Cell)
  have ok := bounded_legal pk (B.plan pk) [] a Finset.univ g h d (cap pk)
    (by simp)
  have same := build_play enc pk z salt w b _ _ _ (initialReady B ps pk)
    a m (vacant (B.initial pk)) (fun _ _ => rfl) ok (by rw [order]; exact fits)
  rw [cpaTrial,CPA.run_live,online_initial,Online.Adversary.controller]
  have recover : (fun i => copies pk (i,(0 : Fin c))) = pk := rfl
  simp only [online,Online.Circuit.tree,Online.Tree.play,recover]
  rw [compute_put enc (copies pk) (fun _ => []) (fun _ => initGate B pk) _ m _,
    vacant_gate,initGate_eq]
  exact same.symm

/-- The circuit and its exact query counts are independent of the key
law, the empty-cell reference value and the challenge bit. -/
theorem compile_cpa (g h d : ℕ) (cap : B.Bounded g h d) :
    ∃ (ps : List CPA.Phase), (∀ pk,
      ((online enc B ps).circuit pk).queries = 2*(g+h) ∧
      ((online enc B ps).circuit pk).gCount = g+h) ∧
      ∀ {SK : Type} [Fintype SK] (keys : PMF (Keys u PK SK)) (z : R),
        cpa enc keys z B =
          (online enc B ps).advantage (Public.slotKeys c (keys.map pub)) z := by
  obtain ⟨k,fit⟩ := CPA.common_schedule B g h d cap
  refine ⟨CPA.schedule k (g+h),fun pk => ?_,?_⟩
  · simpa only [CPA.schedule_count] using online_counts enc B (CPA.schedule k (g+h)) pk
  · intro SK inst keys z
    exact advantage_eq B _ keys z (fun pk => online_trial enc B g h d cap _ pk (fit pk) z)

end
end Frodo.Security.GHS5.Compile
