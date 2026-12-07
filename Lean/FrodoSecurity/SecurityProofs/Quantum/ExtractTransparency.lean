import SecurityProofs.Quantum.ExtractTransform

/-! Extraction-free transparency. Initially empty compressed cells become
independent uniform superpositions. After any circuit of ordinary queries
and visible unitaries, observing only the visible registers has the law of
a uniformly sampled function shared by every query. -/
namespace Frodo.Security.QuantumExtract
open QuantumPuncture Function
open private switch_acts from SecurityProofs.Quantum.ExtractTransform
open scoped Classical
noncomputable section
variable {X Y Z : Type} [DecidableEq X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]
set_option linter.unusedSectionVars false

private def splitAt (j : X) :
    (({i : X // i ≠ j} → Option Y) × Option Y) ≃ (X → Option Y) where
  toFun := fun ⟨r,o⟩ i => if h : i=j then o else r ⟨i,h⟩
  invFun := fun d => (fun i => d i.val, d j)
  left_inv := by
    rintro ⟨r,o⟩; simp; funext i; simp [i.property]
  right_inv := by
    intro d; funext i; by_cases e : i=j <;> simp_all

/-- Tracing out the database is invariant under switching a single cell. -/
private theorem switch_marginal (j : X) (v : Amplitudes X Y Z) (z : Z) :
    (∑ d, ‖switch j v d z‖^2) = ∑ d, ‖v d z‖^2 := by
  rw [←(splitAt j).sum_comp (fun d => ‖switch j v d z‖^2),←(splitAt j).sum_comp (fun d => ‖v d z‖^2)]
  rw [Fintype.sum_prod_type,Fintype.sum_prod_type]
  apply Finset.sum_congr rfl
  intro r _
  let s : Cell Y := (WithLp.equiv 2 _).symm (fun o => v (splitAt j (r,o)) z)
  have each (o : Option Y) : switch j v (splitAt j (r,o)) z = decompress Y s o := by
    rw [switch_acts]
    have patch (u : Option Y) : update (splitAt j (r,o)) j u = splitAt j (r,u) := by
      funext i
      by_cases eq : i=j
      · subst i; simp [splitAt,update_self]
      · simp [splitAt,update_of_ne eq,eq]
    simp only [patch]
    exact congrArg (fun k => (decompress Y s) k) (by simp [splitAt])
  simp only [each]
  change (∑ o, ‖decompress Y s o‖^2) = ∑ o, ‖s o‖^2
  simp only [←PiLp.norm_sq_eq_of_L2 (fun _ : Option Y => ℂ),LinearIsometryEquiv.norm_map]

theorem marginal (xs : List X) (v : Amplitudes X Y Z) (z : Z) :
    (∑ db, ‖basisChange xs v db z‖^2) = ∑ db, ‖v db z‖^2 := by
  induction xs with
  | nil => rfl
  | cons x xs ih => rw [basisChange,switch_marginal,ih]

def tensor (cells : X → Cell Y) (initial : Z → ℂ) : Amplitudes X Y Z :=
  fun d z => (∏ x, (cells x) (d x)) * initial z

private theorem switch_tensor (j : X) (cells : X → Cell Y) (initial : Z → ℂ) :
    switch j (tensor cells initial) = tensor (update cells j (decompress Y (cells j))) initial := by
  funext db z
  let rest := ∏ i ∈ Finset.univ.erase j, (cells i) (db i)
  have left (o : Option Y) : (∏ x, (cells x) (update db j o x)) = (cells j) o * rest := by
    rw [←Finset.mul_prod_erase Finset.univ _ (Finset.mem_univ j),update_self]
    congr 1
    apply Finset.prod_congr rfl
    intro i hi
    rw [update_of_ne (Finset.ne_of_mem_erase hi)]
  have right : (∏ x, (update cells j (decompress Y (cells j)) x) (db x)) =
      (decompress Y (cells j)) (db j) * rest := by
    rw [←Finset.mul_prod_erase Finset.univ _ (Finset.mem_univ j),update_self]
    congr 1
    apply Finset.prod_congr rfl
    intro i hi
    rw [update_of_ne (Finset.ne_of_mem_erase hi)]
  simp only [switch,tensor,left,right,matrix_action (decompress Y) (cells j),Finset.sum_mul]
  apply Finset.sum_congr rfl
  intro o _
  ring

theorem prepare (xs : List X) (nd : xs.Nodup) (initial : Z → ℂ) :
    basisChange xs (tensor (fun _ : X => empty Y) initial) =
      tensor (fun x => if x ∈ xs then flat Y else empty Y) initial := by
  induction xs with
  | nil => simp [basisChange]
  | cons j js ih =>
    rw [basisChange,ih (List.nodup_cons.mp nd).2,switch_tensor]
    apply congrArg (fun f => tensor f initial)
    funext x
    by_cases eq : x=j
    · subst x
      simp [update_self,(List.nodup_cons.mp nd).1,decompress_empty]
    · simp [update_of_ne eq,eq]

/-- An ordinary query interleaved with an arbitrary visible unitary. -/
def steps (query : Amplitudes X Y Z → Amplitudes X Y Z) :
    List (Unitary Z) → Amplitudes X Y Z → Amplitudes X Y Z
  | [], v => v
  | U::us, v => steps query us (query (visibleGate U v))

theorem ordinary_intertwine (xs : List X) (nd : xs.Nodup) (all : ∀ x, x ∈ xs) (address : Z → X)
    (a : Option Y → Equiv.Perm Z) (us : List (Unitary Z)) (v : Amplitudes X Y Z) :
    basisChange xs (steps (addressed (fun x => compressedAt x a) address) us v) =
      steps (addressed (fun x => plainAt x a) address) us (basisChange xs v) := by
  induction us generalizing v with
  | nil => rfl
  | cons U us ih =>
    rw [steps,steps,ih,intertwine xs nd all,basisChange_gate]

/-- Apply the ordinary fixed-table circuit, without a database register. -/
def runTable (d : X → Option Y) (address : Z → X) (a : Option Y → Equiv.Perm Z) :
    List (Unitary Z) → (Z → ℂ) → Z → ℂ
  | [], v => v
  | U::us, v => runTable d address a us (fun z =>
      U ((WithLp.equiv 2 _).symm v) ((a (d (address z))).symm z))

private theorem plain_table (d : X → Option Y) (address : Z → X) (a : Option Y → Equiv.Perm Z)
    (us : List (Unitary Z)) (v : Amplitudes X Y Z) :
    steps (addressed (fun x => plainAt x a) address) us v d = runTable d address a us (v d) := by
  induction us generalizing v with
  | nil => rfl
  | cons U us ih => exact ih _

private theorem table_scale (d : X → Option Y) (address : Z → X) (a : Option Y → Equiv.Perm Z)
    (us : List (Unitary Z)) (c : ℂ) (v : Z → ℂ) (z : Z) :
    runTable d address a us (fun i => c * v i) z = c*runTable d address a us v z := by
  induction us generalizing v with
  | nil => rfl
  | cons U us ih =>
    let s : State Z := (WithLp.equiv 2 _).symm v
    have sm (j : Z) : U ((WithLp.equiv 2 _).symm (fun i => c * v i)) j = c * U s j := by
      change U (c • s) j = _
      rw [map_smul]
      rfl
    simp only [runTable,sm]
    exact ih _

private def populated (h : X → Y) : X → Option Y := fun x => some (h x)

private theorem populated_inj : Function.Injective (populated (X:=X) (Y:=Y)) := by
  intro a b e
  funext x
  exact Option.some.inj (congrFun e x)

private theorem weights (F : (X → Option Y) → ℝ) :
    (∑ db, ‖∏ x, flat Y (db x)‖^2 * F db) =
      (∑ h : X → Y, F (populated h))/(Fintype.card (X → Y):ℝ) := by
  let occ := Finset.univ.image (populated (X:=X) (Y:=Y))
  have miss (db : X → Option Y) (absent : db ∉ occ) : ∃ x, db x = none := by
    by_contra! live
    apply absent
    choose h e using fun x => Option.ne_none_iff_exists'.mp (live x)
    exact Finset.mem_image.mpr ⟨h,Finset.mem_univ _,funext (fun x => (e x).symm)⟩
  have single (h : X → Y) : ‖∏ x, flat Y ((populated h) x)‖^2 = (Fintype.card (X → Y):ℝ)⁻¹ := by
    simp only [populated,flat,WithLp.equiv_symm_apply,PiLp.toLp_apply,Finset.prod_const,Finset.card_univ,norm_pow]
    rw [←pow_mul,Nat.mul_comm,pow_mul,Complex.norm_real,Real.norm_eq_abs,sq_abs,inv_pow,
      Real.sq_sqrt (Nat.cast_nonneg _),Fintype.card_fun,Nat.cast_pow,inv_pow]
  calc
    _ = ∑ db ∈ occ, ‖∏ x, flat Y (db x)‖^2 * F db := by
      symm
      apply Finset.sum_subset (Finset.subset_univ _)
      intro db _ absent
      obtain ⟨x,h⟩ := miss db absent
      rw [Finset.prod_eq_zero (Finset.mem_univ x) (by rw [h]; rfl)]
      simp
    _ = _ := by
      rw [Finset.sum_image (fun _ _ _ _ e => populated_inj e)]
      simp only [single,←Finset.mul_sum,div_eq_mul_inv]
      exact mul_comm _ _

/-- Visible basis probabilities of a circuit using only the compressed RO
equal the uniform average of the fixed-function probabilities. The same
function is used for every query; the table is traced out at the end. -/
theorem transparent (address : Z → X) (a : Option Y → Equiv.Perm Z)
    (us : List (Unitary Z)) (v : Z → ℂ) (z : Z) :
    (∑ db, ‖steps (addressed (fun x => compressedAt x a) address) us
      (tensor (fun _ : X => empty Y) v) db z‖^2) =
      (∑ h : X → Y, ‖runTable (fun x => some (h x)) address a us v z‖^2) /
        (Fintype.card (X → Y):ℝ) := by
  let xs := (Finset.univ : Finset X).toList
  have all (x : X) : x ∈ xs := by simp [xs]
  rw [← marginal xs,ordinary_intertwine xs (Finset.nodup_toList _) all,prepare xs (Finset.nodup_toList _)]
  have coeff (db : X → Option Y) : tensor (fun _ : X => flat Y) v db = fun i => (∏ x, flat Y (db x))*v i := rfl
  simp only [all,if_true,plain_table,coeff,table_scale,norm_mul,mul_pow]
  exact weights (X:=X) (Y:=Y) (fun db => ‖runTable db address a us v z‖^2)

end
end Frodo.Security.QuantumExtract
