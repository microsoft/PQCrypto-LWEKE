import SecurityProofs.GHSFrodo.Mask

/-! # Realization by coherent XOR gates

The hidden-address bound accepts the project's standard QROM circuits
without replacing quantum queries by classical samples. A more general
version also permits controlled queries and answer postprocessing that
depends on the workspace. All these oracle gates are their own inverses.
-/
namespace Frodo.Security.GHSFrodo.Reprogram
open QuantumPuncture QROM
noncomputable section

variable {X V W : Type} [Fintype X] [Fintype W] {b : ℕ}

/-- The oracle answer is a function of the address, the control or
workspace, and the table value at exactly that address. Taking zero in
an inactive control branch implements a controlled query. -/
def controlledPerm (read : X → W → V → Word b) (T : X → V) :
    Equiv.Perm (Basis X W b) where
  toFun := fun ⟨a,y,c⟩ => (a, wordXor y (read a c (T a)), c)
  invFun := fun ⟨a,y,c⟩ => (a, wordXor y (read a c (T a)), c)
  left_inv := fun ⟨_,_,_⟩ => by simp
  right_inv := fun ⟨_,_,_⟩ => by simp

def controlled (read : X → W → V → Word b) (T : X → V) : Unitary (Basis X W b) :=
  LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ (controlledPerm read T)

theorem controlled_twice (read : X → W → V → Word b) (T : X → V) (ψ : Ket X W b) :
    controlled read T (controlled read T ψ) = ψ := by
  ext ⟨a,y,c⟩
  change ψ (a, wordXor (wordXor y (read a c (T a))) (read a c (T a)), c) = ψ (a,y,c)
  rw [wordXor_cancel]

theorem controlled_inv (read : X → W → V → Word b) (T : X → V) :
    (controlled read T).symm = controlled read T := by
  ext ψ : 1
  apply (controlled read T).injective
  rw [LinearIsometryEquiv.apply_symm_apply, controlled_twice]

theorem controlled_local (read : X → W → V → Word b) (T T' : X → V) (ψ : Ket X W b)
    (agree : ∀ j : Basis X W b, ψ j ≠ 0 → T j.1 = T' j.1) :
    controlled read T ψ = controlled read T' ψ := by
  ext ⟨a,y,c⟩
  change ψ (a, wordXor y (read a c (T a)), c) = ψ (a, wordXor y (read a c (T' a)), c)
  by_cases h : T a = T' a
  · rw [h]
  · have zero (z : Word b) : ψ (a,z,c) = 0 := by
      by_contra ne
      exact h (agree (a,z,c) ne)
    rw [zero, zero]

/-- A fixed preparation and arbitrary table-independent unitaries following
each controlled XOR query. All controls can be entangled with the input. -/
theorem realized_controlled (ψ : Ket X W b) (unit : ‖ψ‖ = 1)
    (pre : Unitary (Basis X W b)) (read : ℕ → X → W → V → Word b)
    (post : ℕ → Unitary (Basis X W b)) (Q : ℕ) (B : Finset (Basis X W b)) :
    Realized (fun T => acceptMass B
      (execute (fun i => (controlled (read i) T).trans (post i)) (pre ψ) Q)) Q := by
  let A : Circuit X V (Basis X W b) := {
    start := pre ψ
    unit := (pre.norm_map _).trans unit
    address := fun _ j => j.1
    step := fun T i => (controlled (read i) T).trans (post i)
    local_step := fun T T' i x h => congrArg (post i) (controlled_local (read i) T T' x h)
    accept := B
  }
  exact ⟨_,_,A,fun _ => rfl⟩

/-- Inverting a whole query layer merely moves the inverse of the post
gate before the query and the inverse preparation after the query. -/
theorem inverse_layer (pre post : Unitary (Basis X W b))
    (read : X → W → V → Word b) (T : X → V) :
    (pre.trans ((controlled read T).trans post)).symm =
    post.symm.trans ((controlled read T).trans pre.symm) := by
  ext ψ : 1
  change pre.symm ((controlled read T).symm (post.symm ψ)) =
    pre.symm (controlled read T (post.symm ψ))
  rw [controlled_inv]

private theorem prefix_eq {I : Type} [Fintype I] {U V : ℕ → Unitary I}
    (x : State I) (Q : ℕ) (h : ∀ i, i < Q → U i = V i) : execute U x Q = execute V x Q := by
  unfold execute
  induction Q with
  | zero => rfl
  | succ n ih =>
    rw [Queries.run, Queries.run, ih (fun i hi => h i (Nat.lt_succ_of_lt hi)), h n (Nat.lt_succ_self _)]

/-- Shift the fixed gates in the usual QROM convention from before one
query to after its predecessor. This preserves the state on every table. -/
private theorem retime (gates : List (Unitary (Basis X W b))) (ψ : Ket X W b)
    (finalGate : Unitary (Basis X W b)) :
    ∃ (pre : Unitary (Basis X W b)) (post : ℕ → Unitary (Basis X W b)),
      ∀ T : X → Word b, execute (fun i => (query T).trans (post i)) (pre ψ) gates.length =
        finalGate (QROM.run T gates ψ) := by
  induction gates using List.reverseRecOn generalizing finalGate with
  | nil => exact ⟨finalGate, fun _ => finalGate, fun _ => rfl⟩
  | append_singleton gates U ih =>
    obtain ⟨pre,post,eq⟩ := ih U
    let post' := fun i => if i = gates.length then finalGate else post i
    refine ⟨pre,post',?_⟩
    intro T
    have h : execute (fun i => (query T).trans (post' i)) (pre ψ) gates.length =
        execute (fun i => (query T).trans (post i)) (pre ψ) gates.length := by
      apply prefix_eq
      intro i hi
      simp [post',ne_of_lt hi]
    rw [List.length_append, List.length_singleton]
    change post' gates.length (query T
      (execute (fun i => (query T).trans (post' i)) (pre ψ) gates.length)) = _
    rw [h, eq]
    simp only [post', ite_true, QROM.run, List.foldl_append, List.foldl_cons, List.foldl_nil]

/-- The existing QROM circuit model is a special case with one paid
query per element of its gate list, including the empty list. -/
theorem realized_run (gates : List (Unitary (Basis X W b)))
    (finalGate : Unitary (Basis X W b)) (B : Finset (Basis X W b))
    (ψ : Ket X W b) (unit : ‖ψ‖ = 1) :
    Realized (fun T : X → Word b => acceptMass B (finalGate (QROM.run T gates ψ))) gates.length := by
  obtain ⟨pre,post,h⟩ := retime gates ψ finalGate
  simp_rw [← h]
  exact realized_controlled ψ unit pre (fun _ _ _ z => z) post gates.length B

end
end Frodo.Security.GHSFrodo.Reprogram
