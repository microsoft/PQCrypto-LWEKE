import SecurityProofs.Quantum.DecapSequence

/-! A typed circuit semantics for repeated, history-selected decapsulations on
one shared G₂ table. Public address reads are genuine coherent permutations.
The error sum is evaluated solely along the simulated execution. -/
namespace Frodo.Security.QuantumDecapInstrument.Sequence
open Frodo Figure5Profile QuantumExtract QuantumPuncture
open Figure5Expansion Figure5ExpansionAtom
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option synthInstance.maxSize 2000
set_option maxHeartbeats 1200000

variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

/-- Writing the answer preserves the wire that selected the address. -/
structure Port (X Y Z : Type) where
  address : Z → X
  write : Y → Equiv.Perm Z
  fixed : ∀ y z, address (write y z) = address z

private def update (P : Port X Y Z) (o : Option Y) : Equiv.Perm Z := o.elim (Equiv.refl _) P.write

private theorem fixed (P : Port X Y Z) (o : Option Y) (z : Z) : P.address (update P o z)=P.address z := by
  cases o with
  | none => rfl
  | some y => exact P.fixed y z

private theorem fixed_inv (P : Port X Y Z) (o : Option Y) (z : Z) :
    P.address ((update P o).symm z)=P.address z := by
  simpa using (fixed P o ((update P o).symm z)).symm

def queryPerm (P : Port X Y Z) : Equiv.Perm (Z × DB X Y) where
  toFun := fun ⟨z,db⟩ => (update P (db (P.address z)) z,db)
  invFun := fun ⟨z,db⟩ => ((update P (db (P.address z))).symm z,db)
  left_inv := by rintro ⟨z,db⟩; simp only [fixed,Equiv.symm_apply_apply]
  right_inv := by rintro ⟨z,db⟩; simp only [fixed_inv,Equiv.apply_symm_apply]

def query (P : Port X Y Z) : Unitary (Z × DB X Y) := LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ (queryPerm P)

private def atTable (v : Ket X Y Z) (db : DB X Y) : State Z :=
  (WithLp.equiv 2 _).symm (fun z => v (z,db))

def compute (U : Unitary Z) (v : Ket X Y Z) : Ket X Y Z :=
  (WithLp.equiv 2 _).symm fun ⟨z,db⟩ => U (atTable v db) z

private theorem parts (v : Ket X Y Z) : ‖v‖^2 = ∑ db, ‖atTable v db‖^2 := by
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Z × DB X Y => ℂ),Fintype.sum_prod_type,Finset.sum_comm]
  exact Finset.sum_congr rfl (fun db _ => (PiLp.norm_sq_eq_of_L2 (fun _ : Z => ℂ) (atTable v db)).symm)

theorem compute_norm (U : Unitary Z) (v : Ket X Y Z) : ‖compute U v‖=‖v‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [parts,parts]
  exact Finset.sum_congr rfl fun db _ => congrArg (·^2) (U.norm_map (atTable v db))

theorem compute_dist (U : Unitary Z) (u v : Ket X Y Z) : ‖compute U u-compute U v‖=‖u-v‖ := by
  have sub : compute U (u-v) = compute U u-compute U v := by
    ext ⟨z,db⟩
    exact congrArg (fun a : State Z => a z) (U.map_sub (atTable u db) (atTable v db))
  rw [←sub, compute_norm]

/-- Bundling the finite workspace allows each request to append fresh wires. -/
structure Wires where
  carrier : Type
  finite : Fintype carrier
instance : CoeSort Wires Type := ⟨Wires.carrier⟩
instance (I : Wires) : Fintype I.carrier := I.finite

def nextWires (p : Profile) (X : Type) [Fintype X] (I : Wires) : Wires :=
  ⟨Next X I (Field p),inferInstance⟩

inductive Circuit (p : Profile) (X : Type) [Fintype X] : Wires → Wires → Type 1 where
  | done (I : Wires) : Circuit p X I I
  | applyGate {I J : Wires} (U : Unitary I) (tail : Circuit p X I J) : Circuit p X I J
  | read {I J : Wires} (port : Port X (G2Answer p) I) (tail : Circuit p X I J) : Circuit p X I J
  | decap {I J : Wires} (r : I → Request p X) (tail : Circuit p X (nextWires p X I) J) : Circuit p X I J

variable {p : Profile} {I J : Wires}

def run (sim : Bool) (pr : Ietf.Primitives) : {I J : Wires} → Circuit p X I J →
    Ket X (G2Answer p) I → Ket X (G2Answer p) J
  | _,_,.done _,v => v
  | _,_,.applyGate U t,v => run sim pr t (compute U v)
  | _,_,.read port t,v => run sim pr t (query port v)
  | _,_,.decap r t,v => run sim pr t (step sim pr r v)

theorem run_norm (sim : Bool) (pr : Ietf.Primitives) (t : Circuit p X I J) (v : Ket X (G2Answer p) I) :
    ‖run sim pr t v‖=‖v‖ := by
  induction t with
  | done => rfl
  | applyGate U t ih => exact (ih _).trans (compute_norm U v)
  | read port t ih => exact (ih _).trans ((query port).norm_map _)
  | decap r t ih => exact (ih _).trans (step_norm sim pr r v)

/-- A sum along one actual simulated-prefix trajectory, retaining all prior
replies, extractor results and the same quantum table. -/
def exposure (pr : Ietf.Primitives) (ε : ℝ) : {I J : Wires} → Circuit p X I J → Ket X (G2Answer p) I → ℝ
  | _,_,.done _,_ => 0
  | _,_,.applyGate U t,v => exposure pr ε t (compute U v)
  | _,_,.read port t,v => exposure pr ε t (query port v)
  | _,_,.decap r t,v => Real.sqrt (2*(2*ε+failingMass pr r v)) + exposure pr ε t (step true pr r v)

theorem telescope (p : Profile) (base : Ietf.Primitives) (T : Table p) (good : ¬Bad p base T)
    (t : Circuit p X I J) (u v : Ket X (G2Answer p) I) (unit : ‖v‖=1) :
    let pr := primitives p base T
    ‖run false pr t u-run true pr t v‖ ≤ ‖u-v‖ + exposure pr (seedMass p) t v := by
  intro pr
  induction t with
  | done => simp [run,exposure]
  | applyGate U t ih =>
    simpa only [run,exposure,compute_dist] using ih (compute U u) (compute U v) ((compute_norm U v).trans unit)
  | read port t ih =>
    simpa only [run,exposure,←map_sub,LinearIsometryEquiv.norm_map] using
      ih (query port u) (query port v) (((query port).norm_map _).trans unit)
  | decap r t ih =>
    have cap := fun z x => good_fiber p base T good (r z).pk (r z).digest (r z).ct.2 (r z).ct.1 (r z).input x
    have localGap := step_gap pr r (seedMass p) cap v unit
    have delta := norm_sub_le_norm_sub_add_norm_sub (step false pr r u) (step false pr r v) (step true pr r v)
    rw [step_dist] at delta
    exact (ih _ _ ((step_norm true pr r v).trans unit)).trans (by
      simp only [exposure, ← add_assoc]
      exact add_le_add (delta.trans (add_le_add le_rfl localGap)) le_rfl)

/-- Observable comparison after all adaptive requests and any intervening
public quantum computation, on a good frozen expansion table. -/
theorem observed (p : Profile) (base : Ietf.Primitives) (T : Table p) (good : ¬Bad p base T)
    (t : Circuit p X I J) (v : Ket X (G2Answer p) I) (unit : ‖v‖=1)
    (event : Finset (J × DB X (G2Answer p))) :
    let pr := primitives p base T
    |QROM.acceptMass event (run false pr t v) - QROM.acceptMass event (run true pr t v)| ≤
      exposure pr (seedMass p) t v := by
  intro pr
  apply (QuantumHybrid.acceptMass_diff_le _ _ _ ((run_norm ..).trans unit) ((run_norm ..).trans unit)).trans
  simpa only [sub_self,norm_zero,zero_add] using telescope p base T good t v v unit

end
end Frodo.Security.QuantumDecapInstrument.Sequence
