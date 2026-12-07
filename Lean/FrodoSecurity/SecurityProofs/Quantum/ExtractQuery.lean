import SecurityProofs.Quantum.ExtractCell

/-! A compressed RO query at one addressed cell and a coherent recording of
a target test. All answer, output and auxiliary registers may be entangled
with the cell. Independent answer and extractor write actions commute before
compression. -/
namespace Frodo.Security.QuantumExtract
open QuantumPuncture
open scoped Classical
noncomputable section
variable {Y Z : Type} [Fintype Y] [Nonempty Y] [Fintype Z]
set_option linter.unusedSectionVars false

abbrev Joint (Y Z : Type) [Fintype Y] := PiLp 2 (fun _ : Z => Cell Y)

def lift (f : Cell Y → Cell Y) (v : Joint Y Z) : Joint Y Z :=
  (WithLp.equiv 2 _).symm (fun z => f (v z))

def D (v : Joint Y Z) := lift (decompress Y) v

def P (S : Finset Y) (v : Joint Y Z) := lift (project S) v

/-- A basis permutation controlled by the decompressed cell. -/
def raw (f : Option Y → Equiv.Perm Z) (v : Joint Y Z) : Joint Y Z :=
  (WithLp.equiv 2 _).symm fun z => (WithLp.equiv 2 _).symm fun o => v ((f o).symm z) o

theorem norm_raw (f : Option Y → Equiv.Perm Z) (v : Joint Y Z) : ‖raw f v‖=‖v‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [PiLp.norm_sq_eq_of_L2,PiLp.norm_sq_eq_of_L2]
  simp_rw [PiLp.norm_sq_eq_of_L2 (fun _ : Option Y => ℂ)]
  rw [Finset.sum_comm,Finset.sum_comm (f:=fun (z : Z) (o : Option Y) => ‖v z o‖^2)]
  apply Finset.sum_congr rfl
  intro o _
  exact (f o).symm.sum_comp (fun z => ‖v z o‖^2)

theorem norm_D (v : Joint Y Z) : ‖D v‖=‖v‖ := by
  apply (sq_eq_sq₀ (norm_nonneg _) (norm_nonneg _)).mp
  rw [PiLp.norm_sq_eq_of_L2,PiLp.norm_sq_eq_of_L2]
  exact Finset.sum_congr rfl fun z _ => by change ‖decompress Y (v z)‖^2 = _; rw [LinearIsometryEquiv.norm_map]

private theorem D_sub (u v : Joint Y Z) : D (u-v) = D u - D v := by
  ext z : 1
  exact map_sub (decompress Y) (u z) (v z)

private theorem raw_sub (f : Option Y → Equiv.Perm Z) (u v : Joint Y Z) :
    raw f (u-v) = raw f u-raw f v := by ext; rfl

def inFiber (S : Finset Y) (o : Option Y) : Bool := o.elim false (fun y => decide (y ∈ S))

/-- The two output actions can write entirely different extractor results.
Earlier database entries and the first later match determine those actions. -/
def record (S : Finset Y) (hit miss : Equiv.Perm Z) :=
  raw (Y:=Y) (fun o => if inFiber S o then hit else miss)

def compressed (answer : Option Y → Equiv.Perm Z) (v : Joint Y Z) := D (raw answer (D v))

private theorem record_decompose (S : Finset Y) (a b : Equiv.Perm Z) (v : Joint Y Z) :
    record S a b v = raw (fun _ => b) v + (raw (fun _ => a) (P S v) - raw (fun _ => b) (P S v)) := by
  ext z o
  let get : Z → Option Y → ℂ := fun z o => v z o
  change get ((if inFiber S o then a else b).symm z) o =
    get (b.symm z) o + ((project S (v (a.symm z))) o - (project S (v (b.symm z))) o)
  cases o with
  | none => simp [inFiber,project]
  | some y => by_cases hy : y ∈ S <;> simp [inFiber,project,hy,get]

private theorem D_shift (a : Equiv.Perm Z) (v : Joint Y Z) :
    D (raw (fun _ => a) v) = raw (fun _ => a) (D v) := by rfl

private theorem D_add (u v : Joint Y Z) : D (u+v) = D u + D v := by
  ext z : 1
  exact map_add (decompress Y) (u z) (v z)

-- A uniform coordinate bound lifts to the finite ℓ² direct sum.
private theorem norm_piLp_le_mul {ι : Type*} [Fintype ι] {E : ι → Type*}
    [∀ i, SeminormedAddCommGroup (E i)] (x y : PiLp 2 E) {c : ℝ}
    (hc : 0 ≤ c) (bound : ∀ i, ‖x i‖ ≤ c * ‖y i‖) : ‖x‖ ≤ c * ‖y‖ := by
  apply (sq_le_sq₀ (norm_nonneg _) (mul_nonneg hc (norm_nonneg _))).mp
  rw [mul_pow, PiLp.norm_sq_eq_of_L2, PiLp.norm_sq_eq_of_L2, Finset.mul_sum]
  exact Finset.sum_le_sum fun i _ => by
    simpa only [mul_pow] using
      (sq_le_sq₀ (norm_nonneg _) (mul_nonneg hc (norm_nonneg _))).mpr (bound i)

private theorem D_record_of_cell_bound (S : Finset Y) (a b : Equiv.Perm Z) (v : Joint Y Z)
    (c : ℝ) (hc : 0 ≤ c)
    (cellBound : ∀ u : Cell Y,
      ‖decompress Y (project S u) - project S (decompress Y u)‖ ≤ c * ‖u‖) :
    ‖D (record S a b v) - record S a b (D v)‖ ≤ 2 * c * ‖v‖ := by
  rw [record_decompose,record_decompose,D_add,D_sub,D_shift,D_shift,D_shift]
  have eq (u v w x y : Joint Y Z) : u+(v-w)-(u+(x-y))=(v-x)-(w-y) := by abel
  rw [eq,←raw_sub,←raw_sub]
  apply (norm_sub_le _ _).trans
  rw [norm_raw,norm_raw]
  have joint : ‖D (P S v) - P S (D v)‖ ≤ c * ‖v‖ :=
    norm_piLp_le_mul _ _ hc (fun z => cellBound (v z))
  linarith only [joint]

-- The two basis changes use the same bound on the cell commutator.
private theorem compressed_record_of_cell_bound (S : Finset Y)
    (answer : Option Y → Equiv.Perm Z) (a b : Equiv.Perm Z)
    (comm : ∀ o z, (answer o).symm ((if inFiber S o then a else b).symm z) =
      (if inFiber S o then a else b).symm ((answer o).symm z)) (v : Joint Y Z)
    (c : ℝ) (hc : 0 ≤ c)
    (cellBound : ∀ u : Cell Y,
      ‖decompress Y (project S u) - project S (decompress Y u)‖ ≤ c * ‖u‖) :
    ‖compressed answer (record S a b v) - record S a b (compressed answer v)‖ ≤ 4 * c * ‖v‖ := by
  have commute (u : Joint Y Z) : raw answer (record S a b u) = record S a b (raw answer u) := by
    ext z o
    exact congrArg (fun z' => u z' o) (comm o z).symm
  let e := record S a b
  let middle := D (raw answer (e (D v)))
  apply (norm_sub_le_norm_sub_add_norm_sub _ middle _).trans
  dsimp only [middle,e,compressed]
  rw [←D_sub,←raw_sub,norm_D,norm_raw,commute]
  have left := D_record_of_cell_bound S a b v c hc cellBound
  have right := D_record_of_cell_bound S a b (raw answer (D v)) c hc cellBound
  rw [norm_raw,norm_D] at right
  linarith only [left, right]

/-- One compressed query approximately commutes with one independent
coherent extraction write. The bound is uniform over the input state. -/
theorem compressed_record (S : Finset Y) (answer : Option Y → Equiv.Perm Z) (a b : Equiv.Perm Z)
    (comm : ∀ o z, (answer o).symm ((if inFiber S o then a else b).symm z) =
      (if inFiber S o then a else b).symm ((answer o).symm z)) (v : Joint Y Z) :
    ‖compressed answer (record S a b v)-record S a b (compressed answer v)‖ ≤
      (8*Real.sqrt 2*Real.sqrt ((S.card:ℝ)/Fintype.card Y))*‖v‖ := by
  simpa only [← mul_assoc, show (4 : ℝ) * 2 = 8 by norm_num] using
    compressed_record_of_cell_bound S answer a b comm v _ (by positivity) (cell_commutator S)

end
end Frodo.Security.QuantumExtract
