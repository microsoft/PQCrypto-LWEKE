import SecurityProofs.Quantum.ClassicalDecapTree

/-! Factor the simulated reply at the boundary where a programmed final
oracle can affect it. The private extractor partitions the compressed table
exactly as before. Only the hash output is observed, not the selected hash
input; two selected inputs producing the same key are not measured apart. -/
namespace Frodo.Security.QuantumDecapInstrument.Measured
open Frodo Figure5Profile QuantumExtract QuantumPuncture Sequence
open Figure5DecapExclusion (finish)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 6000
variable {X Z : Type} [LinearOrder X] [Fintype X] [Fintype Z] {p : Profile}

/-- A simulator-only change to the stored decoder matrix. -/
def eraseSecret (r : Request p X) : Request p X := {r with sk := fun _ _ => 0}

/-- Replace only the function modeling the final hash. -/
def setFinal (r : Request p X) (F : List Bool → Field p) : Request p X := {r with hashF := F}

/-- The *address* used by the simulated decapsulation reply, in the ordinary
basis after the private extraction. It requires no receiver secret matrix. -/
def simInput (pr : Ietf.Primitives) (r : Request p X) (t : Option X) (db : DB X (G2Answer p)) : List Bool :=
  let no := finish (wire p) r.ct (.inr r.fallback)
  match t with
  | none => no
  | some x => match db x with
      | none => no
      | some y => if y ∈ targetFiber pr r x then finish (wire p) r.ct (.inl y.2) else no

theorem simulatedReply_eq_hash (pr : Ietf.Primitives) (r : Request p X) (t : Option X)
    (db : DB X (G2Answer p)) : simulatedReply pr r t db = r.hashF (simInput pr r t db) := by
  cases t with
  | none => rfl
  | some x =>
    cases e : db x with
    | none => simp [simulatedReply,replyAt,fallbackKey,simInput,e]
    | some y =>
      by_cases m : y ∈ targetFiber pr r x <;> simp [simulatedReply,replyAt,fallbackKey,simInput,e,m]

theorem sim_branch_erase (pr : Ietf.Primitives) (r : Request p X) (v : Ket X (G2Answer p) Z)
    (t : Option X) (k : Field p) : branch .sim pr (eraseSecret r) v t k = branch .sim pr r v t k := rfl

/-- Replace all stored decoder matrices without changing the simulator.
This does not give the real evaluator access to the same erased tree. -/
def eraseTree : Tree p X Z → Tree p X Z
  | .done e => .done e
  | .gate U t => .gate U (eraseTree t)
  | .read P t => .read P (eraseTree t)
  | .observe L t => .observe L (fun o => eraseTree (t o))
  | .decap r t => .decap (eraseSecret r) (fun k => eraseTree (t k))

theorem run_sim_erase (pr : Ietf.Primitives) (t : Tree p X Z) (v : Ket X (G2Answer p) Z) :
    run .sim pr (eraseTree t) v = run .sim pr t v := by
  induction t generalizing v with
  | done => rfl
  | gate _ _ ih | read _ _ ih => exact ih _
  | observe _ _ ih => simp only [eraseTree,run,ih]
  | decap _ _ ih => simp only [eraseTree,run,sim_branch_erase,ih]

/-- Exact output projector with the original private extraction but a
supplied final hash. The ordinary table is not measured. -/
theorem branch_sim_final (pr : Ietf.Primitives) (r : Request p X) (F : List Bool → Field p)
    (v : Ket X (G2Answer p) Z) (t : Option X) (k : Field p) (z : Z) (db : DB X (G2Answer p)) :
    branch .sim pr (setFinal r F) v t k (z,db) =
      if k = F (simInput pr r t db) then projected pr r v t (z,db) else 0 := by
  have eq : simInput pr (setFinal r F) t db = simInput pr r t db := rfl
  change (if k = simulatedReply pr (setFinal r F) t db then projected pr (setFinal r F) v t (z,db) else 0) = _
  rw [simulatedReply_eq_hash,eq]
  rfl

/-- Agreement is required only on active ordinary-basis components of each
post-extraction state. In particular, a private extraction may change the
support; comparison before extraction would use the wrong marked event. -/
theorem branch_sim_agree (pr : Ietf.Primitives) (r : Request p X)
    (F H : List Bool → Field p) (v : Ket X (G2Answer p) Z) (t : Option X) (k : Field p)
    (agree : ∀ z db, projected pr r v t (z,db) ≠ 0 →
      F (simInput pr r t db) = H (simInput pr r t db)) :
    branch .sim pr (setFinal r F) v t k = branch .sim pr (setFinal r H) v t k := by
  ext ⟨z,db⟩
  rw [branch_sim_final,branch_sim_final]
  by_cases hv : projected pr r v t (z,db) = 0
  · rw [hv]; simp
  · rw [agree z db hv]

/-- A programmed final-hash entry at a different ciphertext cannot change
this simulated instrument, even if the extractor selects the fallback. -/
theorem branch_sim_off_cipher (pr : Ietf.Primitives) (r : Request p X)
    (F H : List Bool → Field p) (ct : Body p × Salt p) (k₀ : Field p)
    (ne : r.ct ≠ ct)
    (agree : ∀ x, x ≠ finish (wire p) ct (.inl k₀) → F x = H x)
    (v : Ket X (G2Answer p) Z) (t : Option X) (k : Field p) :
    branch .sim pr (setFinal r F) v t k = branch .sim pr (setFinal r H) v t k := by
  apply branch_sim_agree
  intro z db _
  have hit (s : Field p ⊕ Field p) :
      finish (wire p) r.ct s ≠ finish (wire p) ct (.inl k₀) :=
    fun e => ne (Figure5DecapExclusion.profile_binds p r.ct ct s k₀ e)
  apply agree
  cases t with
  | none => exact hit (.inr r.fallback)
  | some x =>
    cases e : db x with
    | none => simpa [simInput,e] using hit (.inr r.fallback)
    | some y =>
      by_cases m : y ∈ targetFiber pr r x
      · simpa [simInput,e,m] using hit (.inl y.2)
      · simpa [simInput,e,m] using hit (.inr r.fallback)

/-- If a simulated decapsulation touches an issued challenge's final address,
it must have that same ciphertext and either its fallback or a verified
candidate's recorded prekey must be the challenge prekey. Same-user
refusal handles the first condition only for the issuing user. -/
theorem simInput_replay_cases (pr : Ietf.Primitives) (r : Request p X)
    (t : Option X) (db : DB X (G2Answer p)) (ct : Body p × Salt p) (k : Field p)
    (hit : simInput pr r t db = finish (wire p) ct (.inl k)) :
    r.ct = ct ∧ (r.fallback = k ∨
      ∃ x y, t = some x ∧ db x = some y ∧ y ∈ targetFiber pr r x ∧ y.2 = k) := by
  have yes (v : Field p) (h : finish (wire p) r.ct (.inl v) = finish (wire p) ct (.inl k)) :
      r.ct = ct ∧ v = k := by
    have h' := Figure5Wire.finish_address_inj p (a₁ := (r.ct.1,r.ct.2,v)) (a₂ := (ct.1,ct.2,k)) h
    exact ⟨congrArg (fun z => (z.1,z.2.1)) h',congrArg (fun z => z.2.2) h'⟩
  have fallback (h : finish (wire p) r.ct (.inr r.fallback) = finish (wire p) ct (.inl k)) :
      r.ct = ct ∧ r.fallback = k := yes r.fallback h
  cases ht : t with
  | none =>
    have h := fallback (by simpa [simInput,ht] using hit)
    exact ⟨h.1,Or.inl h.2⟩
  | some x =>
    cases e : db x with
    | none =>
      have h := fallback (by simpa [simInput,ht,e] using hit)
      exact ⟨h.1,Or.inl h.2⟩
    | some y =>
      by_cases ok : y ∈ targetFiber pr r x
      · have a := yes y.2 (by simpa [simInput,ht,e,ok] using hit)
        exact ⟨a.1,Or.inr ⟨x,y,rfl,e,ok,a.2⟩⟩
      · have h := fallback (by simpa [simInput,ht,e,ok] using hit)
        exact ⟨h.1,Or.inl h.2⟩

/-- The mass of ordinary components, *after* the hidden extraction, at which
one final hash changes the reply. Extraction indices are not public. -/
def simDisagreement (pr : Ietf.Primitives) (r : Request p X)
    (F H : List Bool → Field p) (v : Ket X (G2Answer p) Z) : ℝ :=
  ∑ t : Option X, ∑ z : Z, ∑ db : DB X (G2Answer p),
    if F (simInput pr r t db) ≠ H (simInput pr r t db) then ‖projected pr r v t (z,db)‖^2 else 0

/-- One exact norm estimate for changing the final hash inside a simulated
reply. The right side also accounts for fallback collisions. Treating this
step as a common instrument without testing its selected hash input would
omit precisely this term. -/
theorem branch_sim_switch_l2 (pr : Ietf.Primitives) (r : Request p X)
    (F H : List Bool → Field p) (v : Ket X (G2Answer p) Z) :
    (∑ t : Option X, ∑ k : Field p,
      ‖branch .sim pr (setFinal r F) v t k - branch .sim pr (setFinal r H) v t k‖^2) =
      2 * simDisagreement pr r F H v := by
  unfold simDisagreement
  simp only [PiLp.norm_sq_eq_of_L2 (fun _ : Z × DB X (G2Answer p) => ℂ),
    Fintype.sum_prod_type,PiLp.sub_apply,branch_sim_final,Finset.mul_sum]
  apply Finset.sum_congr rfl; intro t _
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl; intro z _
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl; intro db _
  generalize F (simInput pr r t db) = rF
  generalize H (simInput pr r t db) = rH
  let a := (projected pr r v t) (z,db)
  change (∑ k : Field p, ‖(if k = rF then a else 0) - (if k = rH then a else 0)‖^2) = _
  by_cases same : rF = rH
  · subst rH; simp
  · have point (k : Field p) :
        ‖(if k = rF then a else 0) - (if k = rH then a else 0)‖^2 =
          (if k = rF then ‖a‖^2 else 0) + (if k = rH then ‖a‖^2 else 0) := by
      by_cases hF : k = rF <;> by_cases hH : k = rH <;> simp_all
    simp only [point,Finset.sum_add_distrib,Finset.sum_ite_eq',Finset.mem_univ,ite_true,two_mul]
    simp [a,same]

end
end Frodo.Security.QuantumDecapInstrument.Measured
