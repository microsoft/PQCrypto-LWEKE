import SecurityProofs.Quantum.RewindBatch
import SecurityProofs.Quantum.RewindPhysical

/-! A public grouping of the serial oracle operations. The number of groups
controls the rewind depth and the sum of their widths controls the number
of candidate plaintexts. Both bounds hold for each public input tape. -/
namespace Frodo.Security.QuantumPuncture.Rewind
open Serial Public Frodo SHAKEMatrix
open private run_append from SecurityProofs.Quantum.Rewind
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 400000
set_option maxRecDepth 4000
set_option synthInstance.maxSize 2000
set_option pp.maxSteps 300
attribute [local instance 2000] Classical.typeDecidableEq
variable {Z J PK M S R C K : Type} [Fintype Z] [Fintype J] [Fintype PK]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype R] [Nonempty R]
  [Fintype C] [Fintype K] [Nonempty K] [LinearOrder (Frame.Address PK M S)]

namespace Batch

/-- Group membership uses the public script inputs. The proof that the
lanes can be grouped must hold for every hash table. -/
structure Grouping (A : Controller Z J PK M S R C K) where
  groups : (J → PK) → (J → S) → (J → K) → (J → C) → List (List (Op Z J PK M S R C K))
  flatten : ∀ pk s k ct, (groups pk s k ct).flatten = (A pk s k ct).ops
  independent : ∀ pk s k ct f, ∀ ops ∈ groups pk s k ct, Independent pk s f ops

private def layers (enc : Encrypt PK M R C) (t : Input J PK M R S C K) (b : Bool) :
    (gs : List (List (Op Z J PK M S R C K))) →
    (∀ ops ∈ gs, Independent t.pk t.salt t.aux.1 ops) → List (Layer (Basis Z PK M S R))
  | [], _ => []
  | ops::gs, ok => layer enc t b ops (ok ops (List.mem_cons_self ..)) ::
      layers enc t b gs (fun os h => ok os (List.mem_cons_of_mem _ h))

private theorem reference_layers (enc : Encrypt PK M R C) (t : Input J PK M R S C K)
    (b : Bool) (gs : List (List (Op Z J PK M S R C K)))
    (ok : ∀ ops ∈ gs, Independent t.pk t.salt t.aux.1 ops) :
    (layers enc t b gs ok).map referenceOnly =
      (gs.map (probe t.pk t.salt t.aux.1)).map (Probe.layer t.msg) := by
  induction gs with
  | nil => rfl
  | cons ops gs ih => rw [layers, List.map_cons, layer_eq, ih, List.map_cons, List.map_cons]

private theorem run_layers (enc : Encrypt PK M R C) (t : Input J PK M R S C K)
    (b : Bool) (gs : List (List (Op Z J PK M S R C K)))
    (ok : ∀ ops ∈ gs, Independent t.pk t.salt t.aux.1 ops) (v : State (Basis Z PK M S R)) :
    run true (layers enc t b gs ok) v = run true (gs.flatten.map (Serial.layer enc t b)) v := by
  have step (l : Layer (Basis Z PK M S R)) ls u :
      run true (l :: ls) u = run true ls (run true [l] u) := rfl
  induction gs generalizing v with
  | nil => rfl
  | cons ops gs ih =>
    rw [layers, step, run_eq, ih, List.flatten_cons, List.map_append, run_append]

namespace Grouping
variable {A : Controller Z J PK M S R C K} (B : Grouping A)

def simulation : Simulation (Basis Z PK M S R) J PK M S C (Coins J PK M C S K) :=
  fun pk s w ct =>
    let script := A pk s w.2 ct
    ⟨script.prepare,script.start,script.accept,(B.groups pk s w.2 ct).map (probe pk s w.1)⟩

def programs (enc : Encrypt PK M R C) : Programs enc B.simulation where
  run t b := layers enc t b
    (B.groups t.pk t.salt t.aux.2 (ciphertexts enc t.pk t.msg t.coins))
    (B.independent _ _ _ _ t.aux.1)
  agree _ _ _ := reference_layers ..

private theorem run_same (enc : Encrypt PK M R C) (t : Input J PK M R S C K)
    (b : Bool) (v : State (Basis Z PK M S R)) :
    run true ((B.programs enc).run t b) v = run true ((Serial.programs enc A).run t b) v := by
  simp only [programs, run_layers, B.flatten, Serial.programs]

/-- The changed experiments reproduce the same output on both bits.
Only the monitor uses the grouped description. -/
theorem gap_eq (enc : Encrypt PK M R C) (t : Input J PK M R S C K) :
    ((B.programs enc).trial t).gap = ((Serial.programs enc A).trial t).gap := by
  simp only [Trial.gap, Programs.trial, B.run_same]
  by_cases h : eligible t.pk t.salt t.msg = true <;> simp only [h,↓reduceIte] <;> rfl

theorem budget_eq (pk : J → PK) (s : J → S) (w : Coins J PK M C S K) (ct : J → C) :
    budget (B.simulation pk s w ct).probes = (A pk s w.2 ct).ops.length * occupancy pk s := by
  change budget ((B.groups pk s w.2 ct).map (probe pk s w.1)) = _
  rw [← B.flatten]
  induction B.groups pk s w.2 ct with
  | nil => simp [budget]
  | cons ops gs ih =>
    change (ops.length * occupancy pk s) + budget (gs.map (probe pk s w.1)) = _
    rw [ih, List.flatten_cons, List.length_append, Nat.add_mul]

end Grouping
end Batch

/-- Bounds for the swapped challenge game with independent total lane
and depth limits. The fallback on duplicate tapes may depend on the bit. -/
theorem Serial.parallel (F : Fallback (Input J PK M R S C K)) (keys : PMF (J → PK))
    (enc : Encrypt PK M R C) (A : Controller Z J PK M S R C K) (B : Batch.Grouping A)
    (q d L : ℕ) (hL : 0 < L) (size : 2*d ≤ L^2)
    (count : ∀ pk s k ct, (A pk s k ct).ops.length ≤ q)
    (depth : ∀ pk s k ct, (B.groups pk s k ct).length ≤ d) :
    let ν := flat (Coins J PK M C S K)
    |Serial.experiment F keys enc A true - Serial.experiment F keys enc A false| / 2 ≤
      ((Fintype.card J).choose 2:ℝ) / (Fintype.card M * (Fintype.card S:ℝ)) / 2 +
      min (2*d*advantage keys enc (adversary B.simulation ν .once) +
            8*d*(q*tau J S) / Fintype.card M)
          (4*advantage keys enc (adversary B.simulation ν (.amplified L hL)) +
            16*((4*(L:ℝ)^2-1)/3)*(q*tau J S) / Fintype.card M) := by
  intro ν
  have cap := cost keys ν (B.programs enc) q (by
    intro pk s w ct
    rw [B.budget_eq]
    exact Nat.mul_le_mul_right _ (count ..))
  rw [← bias_eq_advantage keys ν (B.programs enc) .once,
      ← bias_eq_advantage keys ν (B.programs enc) (.amplified L hL)]
  apply (Serial.compare F keys enc A).trans
  apply add_le_add le_rfl
  simp_rw [← B.gap_eq enc]
  refine gap_rates (fun _ => ENNReal.toReal_nonneg) d L ?_ hL size _ cap
  intro t
  simp only [Programs.trial, view, Batch.Grouping.simulation, List.length_map]
  exact depth ..

namespace Physical
variable {enc : Encrypt PK M R C}

/-- Lift the grouped bound through the good-part comparison, charging
the adaptive read error once for the fair-bit distinguishing bias. -/
theorem parallel_bridge (keys : PMF (J → PK)) (A : Strategy Z J K S enc)
    (B : Batch.Grouping (compile A)) (q d L : ℕ) (hL : 0 < L) (size : 2*d ≤ L^2)
    (count : ∀ pk s k ct, (A pk s k ct).body.compile.length ≤ q)
    (depth : ∀ pk s k ct, (B.groups pk s k ct).length ≤ d)
    (honest : Fallback (Input J PK M R S C K)) (η : ℝ)
    (reads : ∀ b, |goodPart keys honest.value b - goodPart keys (swapped A) b| ≤ η) :
    let ν := flat (Coins J PK M C S K)
    |avg (weight keys ν) (honest.value true) - avg (weight keys ν) (honest.value false)| / 2 ≤
      η + (
      ((Fintype.card J).choose 2:ℝ) / (Fintype.card M * (Fintype.card S:ℝ)) / 2 +
      min (2*d*advantage keys enc (adversary B.simulation ν .once) +
            8*d*(q*tau J S) / Fintype.card M)
          (4*advantage keys enc (adversary B.simulation ν (.amplified L hL)) +
            16*((4*(L:ℝ)^2-1)/3)*(q*tau J S) / Fintype.card M)) := by
  exact le_trans (goodPart_gap keys A honest η reads)
    (add_le_add le_rfl (Serial.parallel honest keys enc (compile A) B q d L hL size count depth))

end Physical
end
end Frodo.Security.QuantumPuncture.Rewind
