import SecurityProofs.Quantum.MultiSource

/-! A reusable answer register for compiling classical and coherent queries
into the measured Figure 5 machine. Measuring a deterministic classical
answer preserves the full quantum workspace. -/
namespace Frodo.Security.QuantumSlotCompile
open Frodo Figure5Profile Figure5QuantumCPA Figure5MeasuredCCA QuantumPuncture QuantumDecapInstrument Sequence
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {A D Y Z : Type} [Fintype A] [Fintype Z] {p : Profile}

abbrev Register (A Z : Type) := Option A × Z

def tagged (i : Option A) (v : State Z) : State (Register A Z) :=
  (WithLp.equiv 2 _).symm fun w => if w.1=i then v w.2 else 0

def gate (U : Unitary Z) : Unitary (Register A Z) := QuantumChallengeCell.act fun _ => U

def port (P : Port D Y Z) : Port D Y (Register A Z) :=
  ⟨fun w => P.address w.2,fun y => (Equiv.refl _).prodCongr (P.write y),fun y w => P.fixed y w.2⟩

def answerPort (e : Y ↪ A) (a : D) : Port D Y (Register A Z) :=
  ⟨fun _ => a, fun y => (Equiv.swap none (some (e y))).prodCongr (Equiv.refl _),fun _ _ => rfl⟩

def reset (i : Option A) : Unitary (Register A Z) :=
  LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ ((Equiv.swap none i).prodCongr (Equiv.refl _))

theorem tagged_gate (U : Unitary Z) (i : Option A) (v : State Z) :
    gate U (tagged i v) = tagged i (U v) := by
  ext ⟨j,z⟩
  rw [gate,QuantumChallengeCell.act_apply]
  by_cases eq : j=i
  · have atI : (WithLp.equiv 2 _).symm (fun z => tagged i v (j,z))=v := by ext w;simp [tagged,eq]
    rw [atI];simp [tagged,eq]
  · have atI : (WithLp.equiv 2 _).symm (fun z => tagged i v (j,z))=0 := by ext w;simp [tagged,eq]
    rw [atI,map_zero];simp [tagged,eq]

theorem tagged_port (P : Port D Y Z) (f : D→Y) (i : Option A) (v : State Z) :
    fixedQuery (port P) f (tagged i v)=tagged i (fixedQuery P f v) := by ext ⟨j,z⟩;rfl

theorem tagged_norm (i : Option A) (v : State Z) : ‖tagged i v‖=‖v‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  simp only [PiLp.norm_sq_eq_of_L2,Fintype.sum_prod_type]
  rw [Finset.sum_eq_single i]
  · simp [tagged]
  · intro j _ ne;simp [tagged,ne]
  · simp

theorem tagged_answer (e : Y ↪ A) (a : D) (f : D→Y) (v : State Z) :
    fixedQuery (answerPort e a) f (tagged none v)=tagged (some (e (f a))) v := by
  ext ⟨i,z⟩
  change (if (Equiv.swap none (some (e (f a)))).symm i=none then v z else 0) = _
  have eq : (Equiv.swap none (some (e (f a)))).symm i=none ↔ i=some (e (f a)) := by rw [Equiv.symm_apply_eq];simp
  by_cases hh : i=some (e (f a))
  · rw [if_pos (eq.mpr hh)];simp [tagged,hh]
  · rw [if_neg (mt eq.mp hh)];simp [tagged,hh]

theorem tagged_reset (i : Option A) (v : State Z) : reset i (tagged i v)=tagged none v := by
  ext ⟨j,z⟩
  change (if (Equiv.swap none i).symm j=i then v z else 0) = _
  have eq : (Equiv.swap none i).symm j=i ↔ j=none := by rw [Equiv.symm_apply_eq];simp
  by_cases hh : j=none
  · rw [if_pos (eq.mpr hh)];simp [tagged,hh]
  · rw [if_neg (mt eq.mp hh)];simp [tagged,hh]

theorem tagged_observe (l : Z→Z) (i j : Option A) (o : Z) (v : State Z) :
    MeasNoRecord.project (fun w : Register A Z => (none,l w.2)) (tagged i v) (j,o)=
      if j=none then tagged i (MeasNoRecord.project l v o) else 0 := by
  ext ⟨s,z⟩
  by_cases e : j=none <;> by_cases f : s=i <;> by_cases g : l z=o <;>
    simp_all [MeasNoRecord.project,tagged,Prod.ext_iff,eq_comm]

theorem tagged_measure (i j : Option A) (o w : Z) (v : State Z) :
    MeasNoRecord.project (fun x : Register A Z => (x.1,w)) (tagged i v) (j,o)=
      if j=i ∧ o=w then tagged i v else 0 := by
  ext ⟨s,z⟩
  by_cases e : j=i <;> by_cases f : s=i <;> by_cases g : o=w <;>
    simp_all [MeasNoRecord.project,tagged,Prod.ext_iff,eq_comm]

theorem direct_smul (pr : Ietf.Primitives) (u : Setup p) (real : Bool) (h : G₂ p)
    {b : Bool} (P : Program p Z b) (hist : Option (Cipher p)) (c : ℂ) (v : State Z) :
    direct pr u real h P hist (c • v)=‖c‖^2*direct pr u real h P hist v := by
  induction P generalizing hist v with
  | done E => simp [direct,QROM.acceptMass,Finset.mul_sum,norm_mul,mul_pow]
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => simp only [direct,map_smul,ih]
  | observe l t ih =>
    have es (o : Z) : MeasNoRecord.project l (c • v) o=c • MeasNoRecord.project l v o := by
      ext j;by_cases eq : l j=o <;> simp [MeasNoRecord.project,eq]
    simp only [direct,es,ih,Finset.mul_sum]
  | decap _ _ ih => exact ih _ _ _
  | challenge _ ih => exact ih _ _ _ _

theorem direct_zero (pr : Ietf.Primitives) (u : Setup p) (real : Bool) (h : G₂ p)
    {b : Bool} (P : Program p Z b) (hist : Option (Cipher p)) : direct pr u real h P hist 0=0 := by
  simpa using direct_smul pr u real h P hist 0 (0 : State Z)

def measure (w : Z) (t : A → Program p (Register A Z) b) : Program p (Register A Z) b :=
  .observe (fun x => (x.1,w)) (fun x => match x.1 with
    | none => .done ∅
    | some a => .gate (reset (some a)) (t a))

theorem measure_tagged (pr : Ietf.Primitives) (u : Setup p) (real : Bool) (h : G₂ p)
    (w : Z) (t : A → Program p (Register A Z) b) (a : A) (v : State Z) (hist : Option (Cipher p)) :
    direct pr u real h (measure w t) hist (tagged (some a) v)=
      direct pr u real h (t a) hist (tagged none v) := by
  simp only [measure,direct,Fintype.sum_prod_type,tagged_measure,apply_ite,direct_zero]
  simp only [ite_and,Finset.sum_ite_irrel,Finset.sum_const_zero,Finset.sum_ite_eq',Finset.mem_univ,if_true]
  exact congrArg (direct pr u real h (t a) hist) (tagged_reset _ v)

end
end Frodo.Security.QuantumSlotCompile
