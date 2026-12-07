import SecurityProofs.Quantum.CrossUserFrame

/-! # Simultaneous challenge-frame transport

All compatibility statements use the actual shared G₂ ket and measured
simulator. Frames are deterministic local transpositions for fixed `(a,y)`;
no probabilistic independence or cross-user ciphertext refusal is used. -/
namespace Frodo.Security.QuantumDecapInstrument.MultiFrame
open Frodo Figure5Profile QuantumPuncture QuantumExtract Sequence
open QuantumChallengeCell (frame frame_at swapDB)
open Figure5MeasuredCompiler (Vac changeDB change_sub_ket)
open CrossUserFrame (compressedBranch compressed_frame)
open QuantumDecapInstrument.Measured (simDisagreement setFinal)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 220000

section FrameAlgebra
variable {X Y Z : Type} [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]
local notation "B" => Z × QuantumChallengeCell.DB X Y

/-- Distinct addresses, not just distinct pairs: two different answers
at the same address need not give commuting transpositions. -/
def Distinct (xs : List (X × Y)) : Prop := xs.Pairwise (fun a b => a.1 ≠ b.1)

/-- The head is applied last. Order is immaterial for `Distinct` lists. -/
def frames : List (X × Y) → Unitary B
  | [] => LinearIsometryEquiv.refl ℂ _
  | x::xs => (frames xs).trans (frame x.1 x.2)

@[simp] theorem frames_nil (v : State B) : frames ([] : List (X × Y)) v = v := rfl

@[simp] theorem frames_cons (x : X × Y) (xs : List (X × Y)) (v : State B) :
    frames (x::xs) v = frame x.1 x.2 (frames xs v) := rfl

theorem frames_append (xs ys : List (X × Y)) (v : State B) :
    frames (xs ++ ys) v = frames xs (frames ys v) := by
  induction xs with
  | nil => rfl
  | cons x xs ih => simp only [List.cons_append,frames_cons,ih]

private theorem swap_off (a i : X) (y : Y) (d : QuantumChallengeCell.DB X Y) (off : i ≠ a) :
    swapDB a y d i = d i :=
  @Function.update_of_ne _ _ (Classical.typeDecidableEq X) _ _ off _ _

private theorem swap_at (a : X) (y : Y) (d : QuantumChallengeCell.DB X Y) :
    swapDB a y d a = Equiv.swap none (some y) (d a) :=
  @Function.update_self _ _ (Classical.typeDecidableEq X) _ _ _

theorem swap_comm (a b : X) (y u : Y) (off : a ≠ b) (d : QuantumChallengeCell.DB X Y) :
    swapDB a y (swapDB b u d) = swapDB b u (swapDB a y d) := by
  funext i
  by_cases ha : i=a
  · subst i
    rw [swap_at,swap_off b a u d off,swap_off b a u (swapDB a y d) off,swap_at]
  · by_cases hb : i=b
    · subst i
      rw [swap_at,swap_off a b y d ha,swap_off a b y (swapDB b u d) ha,swap_at]
    · rw [swap_off a i y _ ha,swap_off b i u _ hb,swap_off b i u _ hb,swap_off a i y _ ha]

theorem frame_comm (a b : X) (y u : Y) (off : a ≠ b) (v : State B) :
    frame a y (frame b u v) = frame b u (frame a y v) := by
  ext ⟨z,d⟩
  rw [frame_at,frame_at,frame_at,frame_at,swap_comm a b y u off]

theorem frames_perm {xs ys : List (X × Y)} (perm : xs.Perm ys) (distinct : Distinct xs) (v : State B) :
    frames xs v = frames ys v := by
  induction perm with
  | nil => rfl
  | cons x p ih =>
    rw [frames_cons,frames_cons,ih (List.pairwise_cons.mp distinct).2]
  | swap x y tail =>
    simp only [frames_cons]
    exact frame_comm y.1 x.1 y.2 x.2 ((List.pairwise_cons.mp distinct).1 x (by simp)) _
  | trans p q hp hq =>
    have d := (List.Perm.pairwise_iff (fun h => Ne.symm h) p).mp distinct
    exact (hp distinct).trans (hq d)

theorem frame_pull (x : X × Y) (xs : List (X × Y))
    (fresh : ∀ e ∈ xs, x.1 ≠ e.1) (v : State B) :
    frames xs (frame x.1 x.2 v) = frame x.1 x.2 (frames xs v) := by
  induction xs with
  | nil => rfl
  | cons e es ih =>
    simp only [frames_cons]
    rw [ih (fun u hu => fresh u (List.mem_cons_of_mem _ hu))]
    exact frame_comm e.1 x.1 e.2 x.2 (Ne.symm (fresh e (by simp))) _

/-- Support of a fixed classical cell value, with the rest of the ket kept. -/
def HasCell (a : X) (o : Option Y) (v : State B) : Prop := ∀ z d, d a ≠ o → v (z,d) = 0

theorem cell_off_frame (a b : X) (o : Option Y) (y : Y) (off : a ≠ b) (v : State B)
    (hold : HasCell a o v) : HasCell a o (frame b y v) := by
  intro z d notOn
  rw [frame_at]
  apply hold
  rwa [swap_off _ _ _ _ off]

theorem cell_off_frames (a : X) (o : Option Y) (xs : List (X × Y))
    (off : ∀ e ∈ xs, a ≠ e.1) (v : State B) (hold : HasCell a o v) :
    HasCell a o (frames xs v) := by
  induction xs with
  | nil => exact hold
  | cons e es ih =>
    exact cell_off_frame a e.1 o e.2 (off e (by simp)) (frames es v)
      (ih (fun u hu => off u (List.mem_cons_of_mem _ hu)))

theorem plant_cell (a : X) (y : Y) (v : State B) (vac : HasCell a none v) :
    HasCell a (some y) (frame a y v) := by
  intro z d no
  rw [frame_at]
  apply vac
  rw [swap_at]
  intro eq
  apply no
  simpa using congrArg (Equiv.swap none (some y)) eq

/-- Before inserting a fresh cell, all earlier frames leave its reference
vacancy intact. After insertion its compressed value is fixed to `some y`.
The same update works with insertion at the other end of the list. -/
theorem insert_fresh (x : X × Y) (xs : List (X × Y))
    (fresh : ∀ e ∈ xs, x.1 ≠ e.1) (v : State B) (vac : HasCell x.1 none v) :
    HasCell x.1 none (frames xs v) ∧ HasCell x.1 (some x.2) (frames (x::xs) v) ∧
      frames (xs ++ [x]) v = frames (x::xs) v := by
  have empty := cell_off_frames x.1 none xs fresh v vac
  refine ⟨empty,plant_cell x.1 x.2 _ empty,?_⟩
  rw [frames_append,frames_cons,frames_nil,frames_cons]
  exact frame_pull x xs fresh v

/-- All installed cells have their assigned answers simultaneously. -/
theorem installed_cell (xs : List (X × Y)) (distinct : Distinct xs) (v : State B)
    (vac : ∀ e ∈ xs, HasCell e.1 none v) (e : X × Y) (mem : e ∈ xs) :
    HasCell e.1 (some e.2) (frames xs v) := by
  induction xs with
  | nil => simp at mem
  | cons x xs ih =>
    obtain ⟨head,tail⟩ := List.pairwise_cons.mp distinct
    rcases List.mem_cons.mp mem with rfl | he
    · exact (insert_fresh e xs head v (vac e (by simp))).2.1
    · exact cell_off_frame e.1 x.1 (some e.2) x.2 (Ne.symm (head e he)) (frames xs v)
        (ih tail (fun j hj => vac j (List.mem_cons_of_mem _ hj)) he)

theorem frames_norm_sub (xs : List (X × Y)) (u v : State B) :
    ‖frames xs u - frames xs v‖ = ‖u-v‖ := by
  rw [←(frames xs).map_sub,(frames xs).norm_map]

/-- Kernel-level bridge between enumeration instances. The archive's
`Ket` and a full database permutation can elaborate with different, but
extensionally equal, finite enumerations of a finite function type. -/
private theorem frames_norm_sub_instances (xs : List (X × Y)) (u v : State B) (f g : Fintype B) :
    (@PiLp.instNorm 2 B (fun _ => ℂ) f (fun _ => inferInstance)).norm (frames xs u - frames xs v) =
      (@PiLp.instNorm 2 B (fun _ => ℂ) g (fun _ => inferInstance)).norm (u-v) := by
  let canon : Fintype B := instFintypeProd Z (QuantumChallengeCell.DB X Y)
  have eqNorm (a b : Fintype B) (w : State B) :
      (@PiLp.instNorm 2 B (fun _ => ℂ) a (fun _ => inferInstance)).norm w =
        (@PiLp.instNorm 2 B (fun _ => ℂ) b (fun _ => inferInstance)).norm w :=
    congrArg (fun d : Fintype B => (@PiLp.instNorm 2 B (fun _ => ℂ) d (fun _ => inferInstance)).norm w)
      (Subsingleton.elim a b)
  calc
    _ = (@PiLp.instNorm 2 B (fun _ => ℂ) canon (fun _ => inferInstance)).norm (frames xs u - frames xs v) :=
      eqNorm f canon _
    _ = (@PiLp.instNorm 2 B (fun _ => ℂ) canon (fun _ => inferInstance)).norm (u-v) := frames_norm_sub xs u v
    _ = _ := eqNorm canon g _

end FrameAlgebra

section Transport
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]
local notation "V" => Ket X Y Z

def VacOn (P : Set X) (v : V) : Prop := ∀ a ∈ P, Vac a v

def FramedBy (P : Set X) (xs : List (X × Y)) : Prop := ∀ e ∈ xs, e.1 ∈ P

/-- Lift a single-cell locality law to all installed cells. The law can be
partial (`safe`), and no assumptions are made at uninstalled addresses. -/
theorem lift_local (op : V → V) (safe : X → Y → Prop)
    (locality : ∀ a y (v : V), safe a y → Vac a v → op (frame a y v) = frame a y (op v))
    (P : Set X) (xs : List (X × Y)) (distinct : Distinct xs) (sub : FramedBy P xs)
    (allSafe : ∀ e ∈ xs, safe e.1 e.2) (v : V) (vac : VacOn P v) :
    op (frames xs v) = frames xs (op v) := by
  induction xs with
  | nil => rfl
  | cons e es ih =>
    obtain ⟨head,tail⟩ := List.pairwise_cons.mp distinct
    have ready : Vac e.1 (frames es v) :=
      cell_off_frames e.1 none es head v (vac e.1 (sub e (by simp)))
    rw [frames_cons,locality _ _ _ (allSafe e (by simp)) ready,frames_cons,
      ih tail (fun j hj => sub j (List.mem_cons_of_mem _ hj)) (fun j hj => allSafe j (List.mem_cons_of_mem _ hj))]

theorem compute_transport (U : Unitary Z) (P : Set X) (xs : List (X × Y))
    (distinct : Distinct xs) (sub : FramedBy P xs) (v : V) (vac : VacOn P v) :
    VacOn P (compute U v) ∧ compute U (frames xs v) = frames xs (compute U v) := by
  refine ⟨fun a ha => Figure5MeasuredCompiler.compute_vac U a v (vac a ha),?_⟩
  exact lift_local (compute U) (fun _ _ => True) (fun a y w _ _ => Figure5MeasuredCompiler.compute_frame U a y w)
    P xs distinct sub (fun _ _ => trivial) v vac

theorem observe_transport (L : Z → Z) (o : Z) (P : Set X) (xs : List (X × Y))
    (distinct : Distinct xs) (sub : FramedBy P xs) (v : V) (vac : VacOn P v) :
    VacOn P (Measured.visible L v o) ∧ Measured.visible L (frames xs v) o = frames xs (Measured.visible L v o) := by
  refine ⟨fun a ha => Figure5MeasuredCompiler.observe_vac L a v (vac a ha) o,?_⟩
  exact lift_local (fun w => Measured.visible L w o) (fun _ _ => True)
    (fun a y w _ _ => Figure5MeasuredCompiler.observe_frame L a y w o)
    P xs distinct sub (fun _ _ => trivial) v vac

/-- One real compressed-G₂ query preserves every planned cell if the
reference support avoids those addresses. -/
theorem read_transport (Q : Port X Y Z) (P : Set X) (xs : List (X × Y))
    (distinct : Distinct xs) (sub : FramedBy P xs) (v : V) (vac : VacOn P v)
    (off : ∀ z, Q.address z ∈ P → ∀ d, v (z,d) = 0) :
    VacOn P (Figure5MeasuredCompiler.compressedRead Q v) ∧
      Figure5MeasuredCompiler.compressedRead Q (frames xs v) = frames xs (Figure5MeasuredCompiler.compressedRead Q v) := by
  -- At intermediate installs the same visible support condition holds,
  -- since a database transposition only changes the database coordinate.
  let U := Figure5MeasuredCompiler.compressedRead Q
  have step (a) (ha : a ∈ P) (w : V) (vacancy : Vac a w)
      (avoid : ∀ z, Q.address z ∈ P → ∀ d, w (z,d) = 0) (y : Y) :
      Vac a (U w) ∧ U (frame a y w) = frame a y (U w) :=
    Figure5MeasuredCompiler.read_survives Q a y w vacancy (fun z e d => avoid z (e ▸ ha) d)
  have norms : VacOn P (U v) := fun a ha => (step a ha v (vac a ha) off (Classical.choice inferInstance)).1
  refine ⟨norms,?_⟩
  have vis (ss : List (X × Y)) : ∀ z, Q.address z ∈ P → ∀ d, frames ss v (z,d) = 0 := by
    induction ss with
    | nil => exact off
    | cons e es ih => intro z ha d; exact ih z ha (swapDB e.1 e.2 d)
  induction xs with
  | nil => rfl
  | cons e es ih =>
    obtain ⟨head,tail⟩ := List.pairwise_cons.mp distinct
    have ha := sub e (by simp)
    have ready : Vac e.1 (frames es v) := cell_off_frames e.1 none es head v (vac e.1 ha)
    have localEq := (step e.1 ha (frames es v) ready (vis es) e.2).2
    dsimp only [U] at localEq
    rw [frames_cons,localEq,frames_cons,ih tail (fun j hj => sub j (List.mem_cons_of_mem _ hj))]

/-- An installed subset cannot occupy any of the other planned addresses. -/
theorem uninstalled_vac (P : Set X) (xs : List (X × Y)) (v : V) (vac : VacOn P v) :
    VacOn {a | a ∈ P ∧ ∀ e ∈ xs, a ≠ e.1} (frames xs v) := by
  intro a ha
  exact cell_off_frames a none xs ha.2 v (vac a ha.1)

/-- Visible support, without observing or projecting the database. -/
def OnVisible (E : Z → Prop) (v : V) : Prop := ∀ z, ¬E z → ∀ db, v (z,db) = 0

/-- The whole batch avoids its addresses on the same pre-batch workspace. -/
def Avoid (P : Set X) (qs : List (Port X Y Z)) (z : Z) : Prop :=
  ∀ q ∈ qs, q.address z ∉ P

/-- A list of actual typed compressed G₂ reads, executed in list order. -/
def batchRead : List (Port X Y Z) → V → V
  | [], v => v
  | q::qs, v => batchRead qs (Figure5MeasuredCompiler.compressedRead q v)

open private Sequence.update from SecurityProofs.Quantum.DecapCircuit

private theorem read_preserves_visible (q : Port X Y Z) (E : Z → Prop)
    (stable : ∀ o : Option Y, ∀ z, E ((Sequence.update q o).symm z) → E z)
    (v : V) (on : OnVisible E v) : OnVisible E (Figure5MeasuredCompiler.compressedRead q v) := by
  intro z no db
  rw [Figure5MeasuredCompiler.compressedRead_sum]
  apply Finset.sum_eq_zero; intro i _
  apply mul_eq_zero_of_right
  apply Finset.sum_eq_zero; intro j _
  apply mul_eq_zero_of_right
  exact on _ (fun h => no (stable i z h)) _

/-- The all-lanes miss support is stable whenever each lane's write preserves
all lane addresses. As a result, the batch can use one joint miss condition,
not a different unproved support hypothesis at each serialised lane. -/
theorem batch_read_transport (qs : List (Port X Y Z))
    (stable : ∀ q ∈ qs, ∀ r ∈ qs, ∀ y z, r.address (q.write y z) = r.address z)
    (P : Set X) (xs : List (X × Y)) (distinct : Distinct xs) (sub : FramedBy P xs)
    (v : V) (vac : VacOn P v) (off : OnVisible (Avoid P qs) v) :
    VacOn P (batchRead qs v) ∧
      batchRead qs (frames xs v) = frames xs (batchRead qs v) ∧
      OnVisible (Avoid P qs) (batchRead qs v) := by
  have inv (q : Port X Y Z) (hq : q ∈ qs) (r : Port X Y Z) (hr : r ∈ qs) (o : Option Y) (z : Z) :
      r.address ((Sequence.update q o).symm z) = r.address z := by
    cases o with
    | none => rfl
    | some y =>
      have eq := stable q hq r hr y ((q.write y).symm z)
      simpa only [Sequence.update,Option.elim_some,Equiv.apply_symm_apply] using eq.symm
  have go (ss : List (Port X Y Z)) (inc : ∀ q ∈ ss, q ∈ qs) (w : V)
      (vw : VacOn P w) (on : OnVisible (Avoid P qs) w) :
      VacOn P (batchRead ss w) ∧ batchRead ss (frames xs w) = frames xs (batchRead ss w) ∧
        OnVisible (Avoid P qs) (batchRead ss w) := by
    induction ss generalizing w with
    | nil => exact ⟨vw,rfl,on⟩
    | cons q ss ih =>
      have hq := inc q (by simp)
      have step := read_transport q P xs distinct sub w vw
        (fun z m d => on z (fun good => good q hq m) d)
      have on' := read_preserves_visible q (Avoid P qs)
        (fun o z h r hr => fun hit => h r hr (by rwa [inv q hq r hr o z])) w on
      obtain ⟨a,b,c⟩ := ih (fun r hr => inc r (List.mem_cons_of_mem _ hr)) _ step.1 on'
      refine ⟨a,?_,c⟩
      rw [batchRead,batchRead,step.2,b]
  exact go qs (fun _ h => h) v vac off

end Transport

section Simulator
variable {X Z : Type} [LinearOrder X] [Fintype X] [Fintype Z] {p : Profile}
local notation "V" => Ket X (G2Answer p) Z

open private CrossUserFrame.compressed_amplitude CrossUserFrame.record_empty_branch CrossUserFrame.gate_away
  CrossUserFrame.record_vac CrossUserFrame.restricted_vac CrossUserFrame.switch_zero CrossUserFrame.gate
  from SecurityProofs.Quantum.CrossUserFrame

/-- Vacancy of the reference simulator output does not require a safe
answer to exist at this address. This matters for planned but not installed
cells, where no planted value has been chosen. -/
theorem sim_vac (pr : Ietf.Primitives) (r : Request p X) (F : List Bool → Field p)
    (a : X) (v : V) (vac : Vac a v) (t : Option X) (k : Field p) :
    Vac a (compressedBranch pr r F v t k) := by
  have base := CrossUserFrame.compressed_amplitude pr r F v t k
  by_cases h : t = some a
  · subst t
    rw [CrossUserFrame.record_empty_branch a (targetFiber pr r) v vac,CrossUserFrame.switch_zero] at base
    have zero : CrossUserFrame.retain (CrossUserFrame.gate pr r F (some a) k) (0 : Amplitudes X (G2Answer p) Z) = 0 := by
      funext d z; simp [CrossUserFrame.retain]
    rw [zero,CrossUserFrame.switch_zero] at base
    intro z d _; exact congrFun (congrFun base d) z
  · let w := recordBranch (fun _ : Z => targetFiber pr r) (amplitude v) t
    have hv : CrossUserFrame.EmptyAt a w := CrossUserFrame.record_vac a (targetFiber pr r) v vac t
    have vp := CrossUserFrame.restricted_vac a _ (CrossUserFrame.gate_away pr r F a t k h) w hv
    intro z d occ; exact (congrFun (congrFun base d) z).trans (vp d z occ)

/-- Each output keeps all planned reference cells vacant. The simulator with
fixed final function commutes with installing all safe frames, branch by
branch, for any receiver of this request. -/
theorem sim_transport (pr : Ietf.Primitives) (r : Request p X) (F : List Bool → Field p)
    (P : Set X) (xs : List (X × G2Answer p)) (distinct : Distinct xs) (sub : FramedBy P xs)
    (safe : ∀ e ∈ xs, e.2 ∉ targetFiber pr r e.1) (v : V) (vac : VacOn P v)
    (t : Option X) (k : Field p) :
    VacOn P (compressedBranch pr r F v t k) ∧
      compressedBranch pr r F (frames xs v) t k = frames xs (compressedBranch pr r F v t k) := by
  refine ⟨fun a ha => sim_vac pr r F a v (vac a ha) t k,?_⟩
  exact lift_local (fun w => compressedBranch pr r F w t k) (fun a y => y ∉ targetFiber pr r a)
    (fun a y w ok empty => (compressed_frame pr r F a y ok w empty t k).2) P xs distinct sub safe v vac

/-- Exact squared deviation for a final-function change, evaluated on the
unframed reference. We transport both sides, not just one of the replies. -/
theorem sim_replay_l2 (pr : Ietf.Primitives) (r : Request p X) (F H : List Bool → Field p)
    (P : Set X) (xs : List (X × G2Answer p)) (distinct : Distinct xs) (sub : FramedBy P xs)
    (safe : ∀ e ∈ xs, e.2 ∉ targetFiber pr r e.1) (v : V) (vac : VacOn P v) :
    (∑ t : Option X, ∑ k : Field p,
      ‖compressedBranch pr r H (frames xs v) t k - frames xs (compressedBranch pr r F v t k)‖^2) =
      2 * simDisagreement pr r H F (changeDB v) := by
  refine Eq.trans ?_ (Measured.branch_sim_switch_l2 pr r H F (changeDB v))
  apply Finset.sum_congr rfl; intro t _
  apply Finset.sum_congr rfl; intro k _
  rw [(sim_transport pr r H P xs distinct sub safe v vac t k).2]
  calc
    _ = ‖compressedBranch pr r H v t k - compressedBranch pr r F v t k‖^2 :=
      congrArg (fun q : ℝ => q^2)
        (frames_norm_sub_instances (Z:=Z) xs (compressedBranch pr r H v t k) (compressedBranch pr r F v t k) _ _)
    _ = _ := by
      unfold compressedBranch
      rw [←change_sub_ket,Sparse.compressed_norm]

/-- In particular, the replay/disagreement mass of the actual framed state
is identical to its value on the unframed reference. The equality is local,
not an independence assertion about the sampled planted answers. -/
theorem replay_mass_eq_reference (pr : Ietf.Primitives) (r : Request p X) (F H : List Bool → Field p)
    (P : Set X) (xs : List (X × G2Answer p)) (distinct : Distinct xs) (sub : FramedBy P xs)
    (safe : ∀ e ∈ xs, e.2 ∉ targetFiber pr r e.1) (v : V) (vac : VacOn P v) :
    simDisagreement pr r H F (changeDB (frames xs v)) = simDisagreement pr r H F (changeDB v) := by
  have exactRef := sim_replay_l2 pr r F H P xs distinct sub safe v vac
  have exactFramed := Measured.branch_sim_switch_l2 pr r H F (changeDB (frames xs v))
  have eq : (∑ t : Option X, ∑ k : Field p,
      ‖compressedBranch pr r H (frames xs v) t k - frames xs (compressedBranch pr r F v t k)‖^2) =
      2 * simDisagreement pr r H F (changeDB (frames xs v)) := by
    refine Eq.trans ?_ exactFramed
    apply Finset.sum_congr rfl; intro t _
    apply Finset.sum_congr rfl; intro k _
    rw [←(sim_transport pr r F P xs distinct sub safe v vac t k).2]
    unfold compressedBranch
    rw [←change_sub_ket,Sparse.compressed_norm]
  linarith only [exactRef,eq]

end Simulator
end
end Frodo.Security.QuantumDecapInstrument.MultiFrame
