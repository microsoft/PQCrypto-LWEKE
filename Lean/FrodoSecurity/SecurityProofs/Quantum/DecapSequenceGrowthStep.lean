import SecurityProofs.Quantum.DecapSequenceGrowth

/-! The recorded Frodo simulator is a diagonal extraction write followed by
one ordinary addressed lookup on its retained database. -/
namespace Frodo.Security.QuantumDecapInstrument.Sequence.Growth
open Frodo QuantumExtract QuantumPuncture Figure5Profile SelectedMarked
open Frodo.KEM (Profile)
open private Sequence.update from SecurityProofs.Quantum.DecapCircuit
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 2000
set_option maxHeartbeats 900000
variable {X Y Z K : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z] [Fintype K]

def prepare (S : Z → X → Finset Y) (k₀ : Z → K) (v : Amplitudes X Y Z) :
    Amplitudes X Y (Next X Z K) :=
  fun db ⟨z,t,k⟩ => if k=k₀ z then recordBranch S v t db z else 0

theorem prepare_weight (S : Z → X → Finset Y) (k₀ : Z → K) (v : Amplitudes X Y Z) :
    bornWeight (prepare S k₀ v) = bornWeight v := by
  unfold bornWeight
  rw [Finset.sum_comm,Finset.sum_comm (f:=fun z db => ‖v db z‖^2)]
  apply Finset.sum_congr rfl; intro db _
  simp only [Fintype.sum_prod_type,prepare,recordBranch]
  apply Finset.sum_congr rfl; intro z _
  simp [apply_ite]

theorem prepare_marked (B : X → Finset Y) (S : Z → X → Finset Y) (k₀ : Z → K) (v : Amplitudes X Y Z) :
    markedAmplitudes B (prepare S k₀ v) = prepare S k₀ (markedAmplitudes B v) := by
  funext db ⟨z,t,k⟩
  by_cases b : MarkedDB.marked B db <;> by_cases h : k=k₀ z <;>
    by_cases sel : extraction (S z) db=t <;> simp [markedAmplitudes,prepare,recordBranch,b,h,sel]

private theorem prepare_basis (xs : List X) (S : Z → X → Finset Y) (k₀ : Z → K) (v : Amplitudes X Y Z)
    (z : Z) (t : Option X) (k : K) (db : DB X Y) :
    basisChange xs (prepare S k₀ v) db (z,t,k) =
      if k=k₀ z then basisChange xs (recordBranch S v t) db z else 0 := by
  induction xs generalizing db with
  | nil => rfl
  | cons x xs ih =>
    simp only [basisChange,switch,ih]
    by_cases h : k=k₀ z <;> simp [h]

def simPort (pr : Ietf.Primitives) (r : Z → Request p X) : Port X (G2Answer p) (Next X Z (Field p)) where
  address w := w.2.1.getD (secretAddress pr (r w.1))
  write y := Equiv.prodCongrRight fun z => Equiv.prodCongrRight fun t =>
    t.elim (Equiv.refl _) fun x => Equiv.swap (fallbackKey (r z)) (replyAt pr (r z) x (some y))
  fixed _ _ := rfl

private theorem perm_key (pr : Ietf.Primitives) (r : Z → Request p X)
    (z : Z) (t : Option X) (db : DB X (G2Answer p)) :
    let P := simPort pr r
    Sequence.update P (db (P.address (z,t,fallbackKey (r z)))) (z,t,fallbackKey (r z)) =
      (z,t,simulatedReply pr (r z) t db) := by
  intro P
  cases t with
  | none =>
    cases h : db (secretAddress pr (r z)) <;> simp [P,simPort,Sequence.update,simulatedReply,h]
  | some x =>
    cases h : db x with
    | none => simp [P,simPort,Sequence.update,simulatedReply,replyAt,h]
    | some y => simp [P,simPort,Sequence.update,simulatedReply,replyAt,h]

private theorem plain_prepared (pr : Ietf.Primitives) (r : Z → Request p X) (v : Ket X (G2Answer p) Z) :
    let P := simPort pr r
    let w := prepare (fun z => targetFiber pr (r z)) (fun z => fallbackKey (r z)) (compress v)
    addressed (fun x => plainAt x (Sequence.update P)) P.address (basisChange Finset.univ.toList w) =
      amplitude (step true pr r v) := by
  intro P w
  funext db ⟨z,t,k⟩
  let o := db (P.address (z,t,k))
  let f := Sequence.update P o
  have same : f (z,t,fallbackKey (r z)) = (z,t,simulatedReply pr (r z) t db) := perm_key pr r z t db
  have keeps : ((f.symm (z,t,k)).1,(f.symm (z,t,k)).2.1) = (z,t) := by
    dsimp only [f,Sequence.update]
    cases o <;> rfl
  obtain ⟨e₁,e₂⟩ := Prod.mk.inj keeps
  let k' := (f.symm (z,t,k)).2.2
  have h : f.symm (z,t,k) = (z,t,k') := Prod.ext e₁ (Prod.ext e₂ rfl)
  have eq : k'=fallbackKey (r z) ↔ k=simulatedReply pr (r z) t db := by
    have test := (f.symm_apply_eq (x:=(z,t,k)) (y:=(z,t,fallbackKey (r z))))
    rw [h,same] at test
    simpa using test
  change basisChange Finset.univ.toList w db (f.symm (z,t,k)) =
    (writeKey (decompressed (fun z => targetFiber pr (r z)) (compress v))
      (fun z t db => if true then simulatedReply pr (r z) t db else realReply pr (r z) db)) (z,t,db,k)
  simp only [Bool.true_eq,if_true,writeKey,WithLp.equiv_symm_apply,PiLp.toLp_apply]
  rw [h,prepare_basis,eq]
  by_cases e : k=simulatedReply pr (r z) t db <;> simp [e,decompressed]

theorem compress_step (pr : Ietf.Primitives) (r : Z → Request p X) (v : Ket X (G2Answer p) Z) :
    compress (step true pr r v) = read (simPort pr r)
      (prepare (fun z => targetFiber pr (r z)) (fun z => fallbackKey (r z)) (compress v)) := by
  let P := simPort pr r
  let w := prepare (fun z => targetFiber pr (r z)) (fun z => fallbackKey (r z)) (compress v)
  have h := intertwine (Finset.univ : Finset X).toList (Finset.nodup_toList _) (by simp) P.address (Sequence.update P) w
  have a := congrArg (basisChange (Finset.univ : Finset X).toList) (h.trans (plain_prepared pr r v))
  rw [change_twice] at a
  exact a.symm

/-- Earlier Frodo replies can select the ciphertext and key of a fresh
simulated request. Only its one ordinary G₂ lookup can grow the global mark. -/
theorem step_growth (pr : Ietf.Primitives) (r : Z → Request p X) (B : X → Finset (G2Answer p)) (ε : ℝ)
    (cap : ∀ x, (B x).card/(Fintype.card (G2Answer p):ℝ) ≤ ε) (v : Ket X (G2Answer p) Z) :
    mark B (compress (step true pr r v)) ≤ mark B (compress v)+(2*Real.sqrt 2*Real.sqrt ε)*‖v‖ := by
  rw [compress_step]
  apply (read_growth _ B ε cap _).trans_eq
  simp only [mark,magnitude,prepare_marked,prepare_weight,compress_weight,Real.sqrt_sq (norm_nonneg _)]

end
end Frodo.Security.QuantumDecapInstrument.Sequence.Growth
