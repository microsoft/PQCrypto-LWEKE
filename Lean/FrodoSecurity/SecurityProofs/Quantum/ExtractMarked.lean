import SecurityProofs.Quantum.ExtractGrowth
import SecurityProofs.Quantum.ExtractInterfaces
import SecurityProofs.Quantum.ExtractSoundness

/-! Recording decryption-failure cells in a single compressed random oracle.
Operations on visible registers, including coherent writes of the result of
a database search, preserve the mass of the subspace containing a mark.
An ordinary query can grow the projected norm by O(sqrt ε). -/
namespace Frodo.Security.QuantumExtract.MarkedDB
open QuantumPuncture
open scoped Classical
noncomputable section
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]
set_option linter.unusedSectionVars false
set_option maxHeartbeats 800000
set_option maxRecDepth 5000

abbrev DB (X Y : Type) := X → Option Y
abbrev V (X Y Z : Type) [Fintype Y] := VerificationWorld X Y Z

def marked (S : X → Finset Y) (db : DB X Y) : Prop := ∃ x, inFiber (S x) (db x)
private def elsewhere (S : X → Finset Y) (b : Block X Y) : Prop :=
  ∃ i : {j : X // j ≠ b.1}, inFiber (S i.val) (b.2 i)

def mask (S : X → Finset Y) (v : V X Y Z) : V X Y Z :=
  (WithLp.equiv 2 _).symm fun b => if elsewhere S b then v b else P (S b.1) (v b)

private theorem mark_at (S : X → Finset Y) (b : Block X Y) (o : Option Y) :
    marked S (table b o) ↔ elsewhere S b ∨ inFiber (S b.1) o := by
  constructor
  · rintro ⟨i,h⟩
    by_cases e : i=b.1
    · subst i; exact Or.inr (by simpa [table] using h)
    · exact Or.inl ⟨⟨i,e⟩,by simpa [table,e] using h⟩
  · rintro (⟨i,h⟩ | h)
    · exact ⟨i.val,by simpa [table,i.property] using h⟩
    · exact ⟨b.1,by simpa [table] using h⟩

theorem mask_apply (S : X → Finset Y) (v : V X Y Z) (b : Block X Y) (z : Z) (o : Option Y) :
    mask S v b z o = if marked S (table b o) then v b z o else 0 := by
  rw [mark_at]
  by_cases h : elsewhere S b
  · simp [mask,h]
  · cases o with
    | none => simp [mask,h,P,lift,project,inFiber]
    | some y => by_cases mem : y ∈ S b.1 <;> simp [mask,h,P,lift,project,inFiber,mem]

/-- Regroup all visible amplitudes at one fixed full database. -/
def view (v : V X Y Z) (db : DB X Y) : State (X × Z) :=
  (WithLp.equiv 2 _).symm fun xz => v ⟨xz.1,fun i => db i.val⟩ xz.2 (db xz.1)

def pack (u : DB X Y → State (X × Z)) : V X Y Z :=
  (WithLp.equiv 2 _).symm fun b => (WithLp.equiv 2 _).symm fun z =>
    (WithLp.equiv 2 _).symm fun o => u (table b o) (b.1,z)

private theorem table_self (db : DB X Y) (x : X) : table ⟨x,fun i => db i.val⟩ (db x) = db := by
  funext j; by_cases e : j=x <;> simp_all [table]

@[simp] theorem view_pack (u : DB X Y → State (X × Z)) (db : DB X Y) : view (pack u) db = u db := by
  ext ⟨x,z⟩
  change u (table ⟨x,fun i => db i.val⟩ (db x)) (x,z) = _
  rw [table_self]

theorem view_mask (S : X → Finset Y) (v : V X Y Z) (db : DB X Y) :
    view (mask S v) db = if marked S db then view v db else 0 := by
  ext ⟨x,z⟩
  change mask S v ⟨x,fun i => db i.val⟩ z (db x) = _
  rw [mask_apply,table_self]
  by_cases h : marked S db <;> simp [h,view]

theorem regroup (v : V X Y Z) : ∑ db, ‖view v db‖^2 = ‖v‖^2 := by
  let a (bo : Block X Y × Option Y) := ∑ z, ‖v bo.1 z bo.2‖^2
  let f (xd : X × DB X Y) := ∑ z : Z, ‖v ⟨xd.1,fun i => xd.2 i.val⟩ z (xd.2 xd.1)‖^2
  have perm := Fintype.sum_equiv (tableEquiv (X:=X) (Y:=Y)) a f (fun bo => by
    obtain ⟨⟨x,r⟩,o⟩ := bo
    let b : Block X Y := ⟨x,r⟩
    have rest : (fun i : {j : X // j≠x} => table b o i.val) = r := funext (fun i => by simp [b,table,i.property])
    have same : table b o x = o := by simp [b,table]
    change (∑ z, ‖v b z o‖^2) = ∑ z, ‖v ⟨x,fun i => table b o i.val⟩ z (table b o x)‖^2
    rw [rest,same])
  rw [Fintype.sum_prod_type,Fintype.sum_prod_type] at perm
  calc
    _ = ∑ db : DB X Y, ∑ x : X, f (x,db) := by
      apply Finset.sum_congr rfl; intro db _
      rw [PiLp.norm_sq_eq_of_L2 (fun _ : X×Z => ℂ),Fintype.sum_prod_type]
      rfl
    _ = ∑ x, ∑ db, f (x,db) := Finset.sum_comm
    _ = ∑ b, ∑ o, a (b,o) := perm.symm
    _ = _ := by
      rw [PiLp.norm_sq_eq_of_L2 (fun _ : Block X Y => Joint Y Z)]
      apply Finset.sum_congr rfl; intro b _
      rw [PiLp.norm_sq_eq_of_L2 (fun _ : Z => Cell Y),Finset.sum_comm]
      exact Finset.sum_congr rfl fun z _ => (PiLp.norm_sq_eq_of_L2 (fun _ : Option Y => ℂ) (v b z)).symm

/-- A database-controlled visible unitary fixes each database basis table.
This includes transcript-controlled extractions and arbitrary response writes. -/
def controlled (U : DB X Y → Unitary (X × Z)) (v : V X Y Z) : V X Y Z :=
  pack fun db => U db (view v db)

theorem controlled_norm (U : DB X Y → Unitary (X × Z)) (v : V X Y Z) : ‖controlled U v‖ = ‖v‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [←regroup,←regroup]
  simp only [controlled,view_pack,LinearIsometryEquiv.norm_map]

theorem controlled_mark (U : DB X Y → Unitary (X × Z)) (S : X → Finset Y) (v : V X Y Z) :
    ‖mask S (controlled U v)‖ = ‖mask S v‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [←regroup,←regroup]
  apply Finset.sum_congr rfl; intro db _
  by_cases h : marked S db <;> simp only [view_mask,h,if_false,if_true,controlled,view_pack,LinearIsometryEquiv.norm_map]

/-- Start with the empty compressed database and any visible pure state. -/
def initial (ψ : State (X × Z)) : V X Y Z :=
  pack fun db => if db=(fun _ => none) then ψ else 0

theorem initial_norm (ψ : State (X × Z)) : ‖initial (Y:=Y) ψ‖ = ‖ψ‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [←regroup]
  simp [initial,apply_ite]

theorem initial_mark (S : X → Finset Y) (ψ : State (X × Z)) : ‖mask S (initial ψ)‖ = 0 := by
  have zero : ‖mask S (initial ψ)‖^2=0 := by
    rw [←regroup]; apply Finset.sum_eq_zero; intro db _
    by_cases h : db=(fun _ => none)
    · subst db; simp [view_mask,marked,inFiber]
    · simp [view_mask,initial,h,apply_ite]
  exact (sq_eq_zero_iff).mp zero

private def magnitudes {I : Type} [Fintype I] (v : PiLp 2 (fun _ : I => Joint Y Z)) : EuclideanSpace ℝ I :=
  (WithLp.equiv 2 _).symm fun i => ‖v i‖

private theorem magnitude_norm {I : Type} [Fintype I] (v : PiLp 2 (fun _ : I => Joint Y Z)) :
    ‖magnitudes v‖ = ‖v‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : I => ℝ),PiLp.norm_sq_eq_of_L2 (fun _ : I => Joint Y Z)]
  simp [magnitudes]

private theorem accumulate (u a v : V X Y Z) (k : ℝ) (kn : 0≤k)
    (each : ∀ b, ‖u b‖ ≤ ‖a b‖+k*‖v b‖) : ‖u‖ ≤ ‖a‖+k*‖v‖ := by
  have h : ‖magnitudes u‖ ≤ ‖magnitudes a + k • magnitudes v‖ := by
    apply (sq_le_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
    rw [PiLp.norm_sq_eq_of_L2 (fun _ : Block X Y => ℝ),PiLp.norm_sq_eq_of_L2 (fun _ : Block X Y => ℝ)]
    apply Finset.sum_le_sum; intro b _
    change ‖(‖u b‖:ℝ)‖^2 ≤ ‖(‖a b‖+k*‖v b‖:ℝ)‖^2
    rw [Real.norm_eq_abs,Real.norm_eq_abs,abs_of_nonneg (norm_nonneg _),abs_of_nonneg (by positivity)]
    exact pow_le_pow_left₀ (norm_nonneg _) (each b) 2
  have t := h.trans (norm_add_le _ _)
  simpa only [magnitude_norm,norm_smul,Real.norm_eq_abs,abs_of_nonneg kn] using t

/-- Ordinary controlled-response read at the address in the visible register. -/
def query (a : X → Option Y → Equiv.Perm Z) (v : V X Y Z) : V X Y Z :=
  (WithLp.equiv 2 _).symm fun b => compressed (a b.1) (v b)

theorem query_norm (a : X → Option Y → Equiv.Perm Z) (v : V X Y Z) : ‖query a v‖ = ‖v‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Block X Y => Joint Y Z),PiLp.norm_sq_eq_of_L2 (fun _ : Block X Y => Joint Y Z)]
  apply Finset.sum_congr rfl; intro b _
  change ‖D (raw _ (D (v b)))‖^2 = _
  rw [norm_D,norm_raw,norm_D]

private theorem p_contract (S : Finset Y) (v : Joint Y Z) : ‖P S v‖ ≤ ‖v‖ := by
  apply (sq_le_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Z => Cell Y),PiLp.norm_sq_eq_of_L2 (fun _ : Z => Cell Y)]
  apply Finset.sum_le_sum; intro z _
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Option Y => ℂ),PiLp.norm_sq_eq_of_L2 (fun _ : Option Y => ℂ)]
  apply Finset.sum_le_sum; intro o _
  cases o with
  | none => simp [P,lift,project,sq_nonneg]
  | some y => by_cases h : y∈S <;> simp [P,lift,project,h,sq_nonneg]

theorem query_growth (S : X → Finset Y) (ε : ℝ) (cap : ∀ x, (S x).card/(Fintype.card Y:ℝ) ≤ ε)
    (a : X → Option Y → Equiv.Perm Z) (v : V X Y Z) :
    ‖mask S (query a v)‖ ≤ ‖mask S v‖ + (2*Real.sqrt 2*Real.sqrt ε)*‖v‖ := by
  apply accumulate _ _ _ _ (by positivity)
  intro b
  by_cases h : elsewhere S b
  · simp only [mask,WithLp.equiv_symm_apply,PiLp.toLp_apply,h,if_true,query,compressed,norm_D,norm_raw]
    exact le_add_of_nonneg_right (by positivity)
  · simp only [mask,WithLp.equiv_symm_apply,PiLp.toLp_apply,h,if_false,query]
    exact (compressed_growth (S b.1) (a b.1) (v b)).trans (add_le_add_right
      (mul_le_mul_of_nonneg_right (mul_le_mul_of_nonneg_left (Real.sqrt_le_sqrt (cap b.1)) (by positivity)) (norm_nonneg _)) _)

/-- Verification decompresses the final selected address and checks its
actual answer. No complete table is exported to the adversary. -/
def finish (S : X → Finset Y) (v : V X Y Z) : V X Y Z :=
  (WithLp.equiv 2 _).symm fun b => P (S b.1) (D (v b))

theorem finish_growth (S : X → Finset Y) (ε : ℝ) (cap : ∀ x, (S x).card/(Fintype.card Y:ℝ) ≤ ε)
    (v : V X Y Z) : ‖finish S v‖ ≤ ‖mask S v‖ + (Real.sqrt 2*Real.sqrt ε)*‖v‖ := by
  apply accumulate _ _ _ _ (by positivity)
  intro b
  have step := D_growth (S b.1) (v b)
  have inc := mul_le_mul_of_nonneg_right (mul_le_mul_of_nonneg_left (Real.sqrt_le_sqrt (cap b.1))
    (Real.sqrt_nonneg 2)) (norm_nonneg (v b))
  change ‖P (S b.1) (D (v b))‖ ≤ _
  by_cases h : elsewhere S b
  · simp only [mask,WithLp.equiv_symm_apply,PiLp.toLp_apply,h,if_true]
    exact step.trans (add_le_add (p_contract _ _) inc)
  · simp only [mask,WithLp.equiv_symm_apply,PiLp.toLp_apply,h,if_false]
    exact step.trans (add_le_add_right inc _)

/-- Operations are listed in execution order. Controlled gates never alter
the compressed basis database, although visible registers can depend on
the result of every preceding ordinary or extraction query. -/
inductive Op (X Y Z : Type) [Fintype X] [Fintype Z] where
  | ordinary (a : X → Option Y → Equiv.Perm Z)
  | diagonal (U : DB X Y → Unitary (X × Z))

def visible (U : Unitary (X × Z)) : Op X Y Z := .diagonal fun _ => U

def extractionOp (target : X → Finset Y) (out : Option X → Equiv.Perm Z) : Op X Y Z :=
  .diagonal fun db => LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ
    ((Equiv.refl X).prodCongr (out (extraction target db)))

def applyOp : Op X Y Z → V X Y Z → V X Y Z
  | .ordinary a => query a
  | .diagonal U => controlled U

theorem extraction_write (target : X → Finset Y) (out : Option X → Equiv.Perm Z)
    (v : V X Y Z) (db : DB X Y) (x : X) (z : Z) :
    view (applyOp (extractionOp target out) v) db (x,z) =
      view v db (x,(out (extraction target db)).symm z) := by
  simp only [applyOp,extractionOp,controlled,view_pack]
  rfl

/-- An ordinary compressed query agrees with the existing oracle on
registers arranged as answer, extraction result and private workspace. -/
theorem ordinary_read {A E W : Type} [Fintype A] [Fintype E] [Fintype W]
    (a : Y → Equiv.Perm A) (v : World X Y A E W) :
    query (fun _ o => writeAnswer (E:=E) (W:=W) (o.elim (Equiv.refl A) a)) v = readRO a v := rfl

private theorem view_table (v : V X Y Z) (b : Block X Y) (o : Option Y) (z : Z) :
    view v (table b o) (b.1,z) = v b z o := by
  obtain ⟨x,r⟩ := b
  let b : Block X Y := ⟨x,r⟩
  have rest : (fun i : {j : X // j≠x} => table b o i.val) = r :=
    funext (fun i => by simp [b,table,i.property])
  change v ⟨x,fun i => table b o i.val⟩ z (table b o x) = _
  rw [rest,show table b o x = o by simp [b,table]]

theorem extraction_read {A E W : Type} [Fintype A] [Fintype E] [Fintype W]
    (target : X → Finset Y) (out : Option X → Equiv.Perm E) (v : World X Y A E W) :
    applyOp (extractionOp target (fun q => writeResult (A:=A) (W:=W) (out q))) v = readExt target out v := by
  ext b z o
  change view v (table b o) (b.1,(writeResult (A:=A) (W:=W) (out (extraction target (table b o)))).symm z) = _
  exact view_table .. 

/-- A recorded history selects the target of the next extraction and
the response write. The history register itself is preserved by the write. -/
def transcriptExtraction {H : Type} [Fintype H] (target : H → X → Finset Y)
    (out : H → Option X → Equiv.Perm Z) : Op X Y (H × Z) :=
  .diagonal fun db => LinearIsometryEquiv.piLpCongrLeft 2 ℂ ℂ
    ((Equiv.refl X).prodCongr (Equiv.prodCongrRight fun h => out h (extraction (target h) db)))

theorem transcript_write {H : Type} [Fintype H] (target : H → X → Finset Y)
    (out : H → Option X → Equiv.Perm Z) (v : V X Y (H×Z)) (db : DB X Y) (x : X) (h : H) (z : Z) :
    view (applyOp (transcriptExtraction target out) v) db (x,h,z) =
      view v db (x,h,(out h (extraction (target h) db)).symm z) := by
  simp only [applyOp,transcriptExtraction,controlled,view_pack]
  rfl

def run : List (Op X Y Z) → V X Y Z → V X Y Z
  | [],v => v
  | op::ops,v => run ops (applyOp op v)

def queryCount : List (Op X Y Z) → ℕ
  | [] => 0
  | .ordinary _ :: ops => queryCount ops + 1
  | .diagonal _ :: ops => queryCount ops

theorem run_norm (ops : List (Op X Y Z)) (v : V X Y Z) : ‖run ops v‖=‖v‖ := by
  induction ops generalizing v with
  | nil => rfl
  | cons op ops ih =>
    cases op with
    | ordinary a => exact (ih (query a v)).trans (query_norm a v)
    | diagonal U => exact (ih (controlled U v)).trans (controlled_norm U v)

theorem run_growth (S : X → Finset Y) (ε : ℝ) (cap : ∀ x, (S x).card/(Fintype.card Y:ℝ) ≤ ε)
    (ops : List (Op X Y Z)) (v : V X Y Z) :
    ‖mask S (run ops v)‖ ≤ ‖mask S v‖ + (queryCount ops:ℝ)*(2*Real.sqrt 2*Real.sqrt ε)*‖v‖ := by
  induction ops generalizing v with
  | nil => simp [run,queryCount]
  | cons op ops ih =>
    cases op with
    | ordinary a =>
      have h := ih (query a v)
      rw [query_norm] at h
      apply h.trans
      have step := query_growth S ε cap a v
      simp only [queryCount,Nat.cast_add,Nat.cast_one]
      linarith only [step]
    | diagonal U =>
      simpa only [run,applyOp,queryCount,controlled_norm,controlled_mark] using ih (controlled U v)

/-- Probability that the actual answer at the final visible address is
marked. Arbitrary visible gates and coherent database-controlled result
writes may be interleaved with the ordinary queries. -/
theorem failure_bound (S : X → Finset Y) (ε : ℝ) (hn : 0≤ε)
    (cap : ∀ x, (S x).card/(Fintype.card Y:ℝ) ≤ ε) (ops : List (Op X Y Z))
    (ψ : State (X × Z)) (unit : ‖ψ‖=1) :
    ‖finish S (run ops (initial ψ))‖^2 ≤ 2*(2*(queryCount ops:ℝ)+1)^2*ε := by
  have h := finish_growth S ε cap (run ops (initial ψ))
  rw [run_norm,initial_norm,unit,mul_one] at h
  have growth := run_growth S ε cap ops (initial ψ)
  rw [initial_mark,initial_norm,unit,mul_one,zero_add] at growth
  have bound : ‖finish S (run ops (initial ψ))‖ ≤ (2*(queryCount ops:ℝ)+1)*Real.sqrt 2*Real.sqrt ε := by
    linarith only [h,growth]
  apply (pow_le_pow_left₀ (norm_nonneg _) bound 2).trans_eq
  rw [mul_pow,mul_pow,Real.sq_sqrt hn,Real.sq_sqrt (by norm_num : (0:ℝ) ≤ 2)]
  ring

end
end Frodo.Security.QuantumExtract.MarkedDB
