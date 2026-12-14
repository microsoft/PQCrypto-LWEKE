import SecurityProofs.GHSFrodo.Readout
import SecurityProofs.GHSFrodo.Xor

/-! # One reversible schedule suffices for all iteration counts

A public gate is free. A table-dependent gate costs one query when
it is local in the address register. For the reversible monitor, both
directions have a schedule of the same length. No family of independent
implementations for the different amplification choices is needed.
-/
namespace Frodo.Security.GHSFrodo.Reprogram
open QuantumPuncture Rewind Public RewindAmplify
open scoped Classical
noncomputable section
set_option maxHeartbeats 500000
variable {X V I : Type} [Fintype I]

/-- Query-count calculus for gates acting on a fixed workspace. -/
inductive Calls : ((X → V) → Unitary I) → ℕ → Prop
  | fixed (U : Unitary I) : Calls (fun _ => U) 0
  | step {U : (X → V) → Unitary I} {q : ℕ} (prev : Calls U q)
      (G : (X → V) → Unitary I) (addr : I → X)
      (loc : ∀ T T' (ψ : State I), (∀ j, ψ j ≠ 0 → T (addr j) = T' (addr j)) →
        G T ψ = G T' ψ) : Calls (fun T => (U T).trans (G T)) (q+1)

variable {U G : (X → V) → Unitary I} {q r : ℕ}

theorem Calls.post (hu : Calls U q) (F : Unitary I) :
    Calls (fun T => (U T).trans F) q := by
  cases hu with
  | fixed D => exact .fixed (D.trans F)
  | step h A addr loc =>
    exact h.step (fun T => (A T).trans F) addr (fun T T' x hh => congrArg F (loc T T' x hh))

theorem Calls.trans (hu : Calls U q) (hg : Calls G r) :
    Calls (fun T => (U T).trans (G T)) (q+r) := by
  induction hg with
  | fixed D => exact hu.post D
  | step _ A addr loc ih => exact ih.step A addr loc

/-- An implementation charging q queries in either direction. -/
structure Reversible (U : (X → V) → Unitary I) (q : ℕ) : Prop where
  forward : Calls U q
  backward : Calls (fun T => (U T).symm) q

theorem Reversible.fixed (A : Unitary I) : Reversible (X:=X) (V:=V) (fun _ => A) 0 :=
  ⟨.fixed _,.fixed _⟩

theorem Reversible.trans (hu : Reversible U q) (hg : Reversible G r) :
    Reversible (fun T => (U T).trans (G T)) (q+r) :=
  ⟨hu.forward.trans hg.forward, by rw [Nat.add_comm]; exact hg.backward.trans hu.backward⟩

theorem Reversible.xor [Fintype X] {W : Type} [Fintype W] {b : ℕ}
    (read : X → W → V → QROM.Word b) :
    Reversible (controlled read) 1 := by
  have h : Calls (controlled read) 1 :=
    (Calls.fixed (LinearIsometryEquiv.refl ℂ _)).step (controlled read) Prod.fst
      (controlled_local read)
  exact ⟨h, by simp_rw [controlled_inv]; exact h⟩

private theorem same_prefix {U G : ℕ → Unitary I} (x : State I) (Q : ℕ)
    (h : ∀ i, i < Q → U i = G i) : execute U x Q = execute G x Q := by
  unfold execute
  induction Q with
  | zero => rfl
  | succ n ih =>
    rw [Queries.run, Queries.run, ih (fun i hi => h i (Nat.lt_succ_of_lt hi)), h n (Nat.lt_succ_self _)]

private theorem schedule [Nonempty X] (hu : Calls U q) (x : State I) :
    ∃ (start : State I) (addr : ℕ → I → X) (g : (X → V) → ℕ → Unitary I),
      ‖start‖ = ‖x‖ ∧
      (∀ T T' i (ψ : State I), (∀ a, ψ a ≠ 0 → T (addr i a) = T' (addr i a)) →
        g T i ψ = g T' i ψ) ∧ ∀ T, execute (g T) start q = U T x := by
  induction hu with
  | fixed D =>
    exact ⟨D x,fun _ _ => Classical.arbitrary X,fun _ _ => D,D.norm_map _,fun _ _ _ _ _ => rfl,
      fun _ => rfl⟩
  | @step U q _ G a loc ih =>
    obtain ⟨z,ad,g,unit,hl,h⟩ := ih
    let g' := fun T i => if i = q then G T else g T i
    refine ⟨z,fun i => if i = q then a else ad i,g',unit,?_,?_⟩
    · intro T T' i ψ hyp
      by_cases hi : i = q
      · simp only [g',ite_eq_left hi] at hyp ⊢
        exact loc _ _ _ hyp
      · simp only [g',ite_eq_right hi] at hyp ⊢
        exact hl _ _ _ _ hyp
    · intro T
      have e : execute (g' T) z q = execute (g T) z q := by
        apply same_prefix
        intro i hi
        simp [g',ne_of_lt hi]
      change g' T q (execute (g' T) z q) = G T (U T x)
      rw [e,h]
      simp [g']

theorem Calls.realized [Nonempty X] (hu : Calls U q) (x : State I) (hx : ‖x‖ = 1)
    (B : Finset I) : Realized (fun T => QROM.acceptMass B (U T x)) q := by
  obtain ⟨z,ad,g,unit,loc,h⟩ := schedule hu x
  exact ⟨I,inferInstance,⟨z,unit.trans hx,ad,g,loc,B⟩,
    fun T => congrArg (QROM.acceptMass B) (h T).symm⟩

private def repeatGate (U : (X → V) → Unitary I) (i : I) (B : Finset I) :
    ℕ → (X → V) → Unitary I
  | 0 => U
  | j+1 => fun T => ((repeatGate U i B j T).trans (phase B)).trans (reflectPrepared (U T) i)

private theorem repeat_eq (i : I) (B : Finset I) (j : ℕ) (T : X → V) :
    repeatGate U i B j T (EuclideanSpace.single i 1) = amplified (U T) i B j := by
  induction j with
  | zero => rfl
  | succ j ih =>
    simp only [repeatGate,LinearIsometryEquiv.trans_apply,ih,RewindAmplify.amplified]

private theorem repeat_cost (hu : Reversible U q) (i : I) (B : Finset I) (j : ℕ) :
    Calls (repeatGate U i B j) ((2*j+1)*q) := by
  induction j with
  | zero => simpa [repeatGate] using hu.forward
  | succ j ih =>
    rw [show (2*(j+1)+1)*q = (2*j+1)*q+(q+q) by ring]
    exact (ih.post (phase B)).trans ((hu.backward.post (phase {i}ᶜ)).trans hu.forward)

variable {J M : Type}

/-- One reversible realization of the unamplified monitor suffices.
Only equality of success probabilities is required. -/
def Witness (P : (X → V) → Plan I J M) (m : J → M) (b : ℕ) : Prop :=
  Nonempty X ∧ ∃ (H : Type) (_ : Fintype H) (U : (X → V) → Unitary H) (i : H) (B : Finset H),
    Reversible U b ∧ ∀ T, iteration (P T) m 0 = QROM.acceptMass B (prepared (U T) i)

private theorem mass_formula (U : Unitary I) (i : I) (B : Finset I) (j : ℕ) :
    QROM.acceptMass B (RewindAmplify.amplified U i B j) =
    Real.sin ((2*(j:ℝ)+1)* Real.arcsin (Real.sqrt (QROM.acceptMass B (prepared U i))))^2 := by
  apply amplified_mass
  have lo := QROM.acceptMass_nonneg B (prepared U i)
  have hi := QROM.acceptMass_le_one B (prepared U i) (by simp [prepared])
  rw [Real.sin_arcsin (by linarith [Real.sqrt_nonneg (QROM.acceptMass B (prepared U i))])
    (Real.sqrt_le_one.mpr hi), Real.sq_sqrt lo]

theorem Witness.iterated {P : (X → V) → Plan I J M} {m : J → M} {b : ℕ}
    (h : Witness P m b) (j : ℕ) :
    Realized (fun T => iteration (P T) m j) ((2*j+1)*b) := by
  obtain ⟨nx,H,inst,U,i,B,hU,e⟩ := h
  have hx (T : X → V) : iteration (P T) m j =
      QROM.acceptMass B (repeatGate U i B j T (EuclideanSpace.single i 1)) := by
    rw [repeat_eq, mass_formula, ← e]
    unfold iteration
    exact mass_formula _ _ _ _
  simp_rw [hx]
  exact (repeat_cost hU i B j).realized _ (by simp) B

variable {PK S C W : Type} [Fintype J] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype W]

theorem guess_from_plan (P : (X → V) → Simulation I J PK M S C W) (ν : PMF W)
    (b : ℕ) (mode : Mode) (st : (J → PK) × (J → M)) (ct : J → C)
    (cost : ∀ s w, Witness (fun T => P T st.1 s w ct) st.2 b) :
    Mixed (fun T => Hybrid.win ((adversary (P T) ν mode).guess st ct))
      (budget 0 b mode) := by
  apply guess_cost
  intro s w j
  simpa only [Nat.zero_add] using ((cost s w).iterated j.val).mixed

end
end Frodo.Security.GHSFrodo.Reprogram
