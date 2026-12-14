import SecurityProofs.Quantum.RewindIND

/-! Implement a batched adversary by a fixed schedule of ordinary
left-or-right encryption calls. The schedule depends only on the slot set.
The challenger keeps its bit fixed and draws fresh coins on every call. -/
namespace Frodo.Security.QuantumPuncture.Rewind.LeftRight
open Public Frodo SHAKEMatrix
open private SHAKEMatrix.flat_pair from SecurityProofs.Shared.SHAKEMatrix
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 250000
variable {J PK M R C Z : Type} [Fintype J] [Fintype R] [Nonempty R]

/-- The state holds only the ciphertexts received so far. A schedule
cannot expose the challenger bit or coins to the final guess. -/
def loop (query : J → PMF C) (done : (J → Option C) → PMF Bool) :
    List J → (J → Option C) → PMF Bool
  | [], buf => done buf
  | j :: rest, buf =>
    (query j).bind fun ct => loop query done rest (Function.update buf j (some ct))

private theorem fresh (j : J) (f : (J → R) → PMF Bool) :
    (flat (J → R)).bind f =
      (flat R).bind fun r => (flat (J → R)).bind fun t => f (Function.update t j r) := by
  let e := HiddenHash.swapEntry (O:=R) j
  let g := fun p : (J → R) × R => f p.1
  have h := congrArg (fun p : PMF ((J → R) × R) => p.bind g) (flat_equiv e)
  rw [PMF.bind_map,← SHAKEMatrix.flat_pair] at h
  simp only [PMF.bind_bind,PMF.bind_map,Function.comp_def,g,e,HiddenHash.swapEntry,PMF.bind_const] at h
  rw [PMF.bind_comm (flat R) (flat (J → R))]
  exact h.symm

private def filled (js : List J) (enc : J → R → C) (t : J → R) (buf : J → Option C)
    (i : J) : Option C :=
  if i ∈ js then some (enc i (t i)) else buf i

private theorem fill_cons (j : J) (js : List J) (enc : J → R → C) (t : J → R)
    (buf : J → Option C) (r : R) (new : j ∉ js) :
    filled (j :: js) enc (Function.update t j r) buf =
      filled js enc t (Function.update buf j (some (enc j r))) := by
  funext i
  by_cases hj : i = j
  · subst i
    simp [filled,new]
  · simp [filled,hj]

/-- Equality of output distributions holds for any continuation and any
schedule that visits each of its addresses at most once. -/
theorem loop_eq (enc : J → R → C) (done : (J → Option C) → PMF Bool)
    (js : List J) (nodup : js.Nodup) (buf : J → Option C) :
    loop (fun j => (flat R).map (enc j)) done js buf =
      (flat (J → R)).bind fun t => done (filled js enc t buf) := by
  induction js generalizing buf with
  | nil =>
    have blank (t : J → R) : filled [] enc t buf = buf := by funext i; simp [filled]
    simp only [loop,blank,PMF.bind_const]
  | cons j js ih =>
    obtain ⟨new,rest⟩ := List.nodup_cons.mp nodup
    rw [loop,PMF.bind_map,fresh j]
    simp only [Function.comp_def,ih rest,fill_cons _ _ _ _ _ _ new]

def finish (guess : (J → C) → PMF Bool) (buf : J → Option C) : PMF Bool :=
  if h : ∀ i, (buf i).isSome then guess (fun i => (buf i).get (h i)) else PMF.pure false

private theorem finish_all (guess : (J → C) → PMF Bool) (cts : J → C) :
    finish guess (fun i => some (cts i)) = guess cts := by
  simp [finish]

def schedule (J : Type) [Fintype J] := (Finset.univ : Finset J).toList

theorem all_slots (enc : J → R → C) (guess : (J → C) → PMF Bool) :
    loop (fun j => (flat R).map (enc j)) (finish guess) (schedule J) (fun _ => none) =
      (flat (J → R)).bind fun t => guess (fun i => enc i (t i)) := by
  rw [loop_eq enc (finish guess) (schedule J) (Finset.nodup_toList _)]
  congr 1
  funext t
  have all : filled (schedule J) enc t (fun _ => none) = fun i => some (enc i (t i)) := by
    funext i
    simp [filled,schedule]
  rw [all,finish_all]

abbrev Slot (u c : ℕ) := Fin u × Fin c

variable {u c : ℕ}

/-- Each user is queried exactly c times, indexed by its c distinct slots.
This count holds for every possible sequence of encryption answers. -/
theorem per_user (c : ℕ) (i : Fin u) :
    ((schedule (Slot u c)).filter (fun j => j.1 == i)).length = c := by
  let js := (schedule (Slot u c)).filter (fun j => j.1 == i)
  have nd : js.Nodup := (Finset.nodup_toList _).filter _
  have eq : js.toFinset = ({i} : Finset (Fin u)) ×ˢ (Finset.univ : Finset (Fin c)) := by
    ext j
    simp only [js, List.mem_toFinset,List.mem_filter,schedule,Finset.mem_toList,
      Finset.mem_univ,true_and,beq_iff_eq,Finset.mem_product,Finset.mem_singleton,and_true]
  change js.length = c
  rw [← List.toFinset_card_of_nodup nd,eq]
  simp

theorem total (u c : ℕ) : (schedule (Slot u c)).length = u*c := by
  simp [schedule,Slot]

/-- A standard single-call left-or-right oracle with fresh independent coins. -/
def oracle (pk : Fin u → PK) (enc : Encrypt PK M R C) (b : Bool)
    (i : Fin u) (m₀ m₁ : M) : PMF C :=
  (flat R).map (enc (pk i) (if b then m₁ else m₀))

/-- The adversary chooses a pair of vectors after seeing the keys,
makes one request per slot, then guesses from the received transcript. -/
def branch (keys : PMF (Fin u → PK)) (enc : Encrypt PK M R C)
    (A : Adversary (Slot u c) PK M C Z) (b : Bool) : PMF Bool :=
  keys.bind fun pk => (A.choose (fun j => pk j.1)).bind fun t =>
    loop (fun j => oracle pk enc b j.1 (t.1 j) (t.2.1 j)) (finish (A.guess t.2.2))
      (schedule (Slot u c)) (fun _ => none)

theorem branch_eq (keys : PMF (Fin u → PK)) (enc : Encrypt PK M R C)
    (A : Adversary (Slot u c) PK M C Z) (b : Bool) :
    Public.branch (slotKeys c keys) enc A b = branch keys enc A b := by
  unfold Public.branch slotKeys branch
  rw [PMF.bind_map]
  apply congrArg keys.bind
  funext pk
  simp only [Function.comp_apply]
  apply congrArg (A.choose (fun j => pk j.1)).bind
  funext t
  unfold oracle
  rw [all_slots]
  cases b <;> rfl

def advantage (keys : PMF (Fin u → PK)) (enc : Encrypt PK M R C)
    (A : Adversary (Slot u c) PK M C Z) : ℝ :=
  |Hybrid.win ((flat Bool).bind fun b => (branch keys enc A b).map fun y => y == b) - 1/2|

theorem advantage_eq (keys : PMF (Fin u → PK)) (enc : Encrypt PK M R C)
    (A : Adversary (Slot u c) PK M C Z) :
    Public.advantage (slotKeys c keys) enc A = advantage keys enc A := by
  simp only [Public.advantage,advantage,branch_eq]

end
end Frodo.Security.QuantumPuncture.Rewind.LeftRight
