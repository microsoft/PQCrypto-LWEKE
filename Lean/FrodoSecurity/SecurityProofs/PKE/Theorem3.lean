import SecurityProofs.Shared.PMFLaws
import SecurityProofs.Shared.Hybrid
import AlgebraicFrodoKEM
import ToMathlib.General
import Mathlib.Algebra.Group.Fin.Basic
import Mathlib.Tactic.Linarith

/-! The classical single-challenge, uniform-public-matrix setting of Theorem 3.
The two reductions receive ordinary one-secret normal-form decision-LWE
instances. Public-key samples are columns. Challenge samples are rows with
their n and eight coordinates stored in separate blocks. -/

namespace Frodo.Security.PKE
open Frodo.Algebraic
noncomputable section

abbrev Vec (d t : Nat) := Fin t → Residue d
abbrev Cols (d n : Nat) := Fin 8 → Vec d n
abbrev Design (d n : Nat) := Mat d n n × Cols d n
abbrev Row (d n : Nat) := Vec d n × Vec d 8

private instance matFintype (d r c : Nat) : Fintype (Mat d r c) :=
  inferInstanceAs (Fintype (Fin r → Fin c → Residue d))
private instance matInhabited (d r c : Nat) : Inhabited (Mat d r c) := ⟨fun _ _ => 0⟩

def drawA (d n : Nat) : PMF (Mat d n n) := PMF.uniformOfFintype _
def flatCol (d n : Nat) (_ : Mat d n n) : PMF (Vec d n) := PMF.uniformOfFintype _
def flatRow (d n : Nat) (_ : Design d n) : PMF (Row d n) := PMF.uniformOfFintype _

/-- All coordinates of each secret and error are fresh draws from χ mod q. -/
def noiseVec (χ : PMF (Residue d)) (t : Nat) : PMF (Vec d t) := Hybrid.inds t (fun _ => χ)

def dot (x y : Vec d n) : Residue d :=
  Fin.foldl n (fun acc i => acc + x i * y i) 0

def colFrom (A : Mat d n n) (s e : Vec d n) : Vec d n :=
  fun i => dot (A i) s + e i

def rowFrom (X : Design d n) (s e : Vec d n) (f : Vec d 8) : Row d n :=
  (fun j => dot s (fun k => X.1 k j) + e j, fun j => dot s (X.2 j) + f j)

def lweCol (χ : PMF (Residue d)) (A : Mat d n n) : PMF (Vec d n) :=
  (noiseVec χ n).bind fun s => (noiseVec χ n).map fun e => colFrom A s e

def lweRow (χ : PMF (Residue d)) (X : Design d n) : PMF (Row d n) :=
  (noiseVec χ n).bind fun s => (noiseVec χ n).bind fun e =>
    (noiseVec χ 8).map fun f => rowFrom X s e f

def columns (B : Cols d n) : Mat d n 8 := fun i j => B j i

/-- The column simulator generates precisely one column of AS+E. -/
theorem real_public_matrix (A : Mat d n n) (s e : Cols d n) :
    columns (fun i => colFrom A (s i) (e i)) = A * columns s + columns e := rfl

def body (rs : Fin 8 → Row d n) (M : Mat d 8 8) : Body d n :=
  ⟨fun i j => (rs i).1 j, (fun i j => (rs i).2 j + M i j)⟩

/-- Reassembling eight real rows produces both algebraic ciphertext equations.
The same S′ is used on both sides of the horizontal concatenation [A|B]. -/
theorem real_ciphertext (X : Design d n) (S' E' : Mat d 8 n) (E'' M : Mat d 8 8) :
    body (fun i => rowFrom X (S' i) (E' i) (E'' i)) M =
      (⟨S' * X.1 + E', S' * columns X.2 + E'' + M⟩ : Body d n) := rfl

/-- Substitution of the actual algebraic coins identifies the row reconstruction
with the existing encryption specification, for every seed and message. -/
theorem equations_eq_encrypt {D : Domains} (op : Ops d n D) (pk : Public d n D)
    (m : D.Message) (r : D.NoiseSeed) :
    let (S', E', E'') := op.encNoise r
    let X : Design d n := (op.gen pk.seedA, fun j i => pk.B i j)
    body (fun i => rowFrom X (S' i) (E' i) (E'' i)) (op.encode m) =
      Algebraic.encrypt op pk m r := rfl

theorem equations_eq_pkeKeygen {D : Domains} (op : Ops d n D) (seed : D.SeedA)
    (r : D.NoiseSeed) :
    let (S,E) := op.keyNoise r
    columns (fun j => colFrom (op.gen seed) (fun k => S k j) (fun k => E k j)) =
      (Algebraic.pkeKeygen op seed r).1.B := rfl

/-- Public matrix, public key, two chosen messages, retained private state,
and a probabilistic second stage. The state can include the entire public key. -/
structure Adversary (d n : Nat) (Msg St : Type) where
  choose : Mat d n n → Mat d n 8 → PMF (Msg × Msg × St)
  guess : St → Body d n → PMF Bool

def coin := PMF.uniformOfFintype Bool

def judge (A : Adversary d n Msg St) (encode : Msg → Mat d 8 8)
    (X : Design d n) (rs : Fin 8 → Row d n) : PMF Bool :=
  (A.choose X.1 (columns X.2)).bind fun t => coin.bind fun b =>
    (A.guess t.2.2 (body rs (encode (if b then t.2.1 else t.1)))).map (fun g => g == b)

/-- Figure 2's win bit under the explicit real or uniform sample choices. -/
def columnTest (χ : PMF (Residue d)) (A : Adversary d n Msg St)
    (encode : Msg → Mat d 8 8) (a : Mat d n n) (b : Cols d n) : PMF Bool :=
  (Hybrid.inds 8 (fun _ => lweRow χ (a,b))).bind (judge A encode (a,b))

def realGame (χ : PMF (Residue d)) (A : Adversary d n Msg St) (encode : Msg → Mat d 8 8) :=
  Hybrid.game 8 (drawA d n) (lweCol χ) (columnTest χ A encode)

private def keyCoins (χ : PMF (Residue d)) (n : Nat) : PMF (Vec d n × Vec d n) :=
  (noiseVec χ n).bind fun s => (noiseVec χ n).map fun e => (s,e)

private def encCoins (χ : PMF (Residue d)) (n : Nat) : PMF (Vec d n × Vec d n × Vec d 8) :=
  (noiseVec χ n).bind fun s => (noiseVec χ n).bind fun e =>
    (noiseVec χ 8).map fun f => (s,e,f)

private theorem sample_cols (χ : PMF (Residue d)) (a : Mat d n n) :
    Hybrid.inds 8 (fun _ => lweCol χ a) = (Hybrid.inds 8 (fun _ => keyCoins χ n)).map
    (fun c j => colFrom a (c j).1 (c j).2) := by
  rw [Hybrid.inds_map 8 (fun _ => keyCoins χ n) (fun _ (c : Vec d n × Vec d n) => colFrom a c.1 c.2)]
  simp only [lweCol, keyCoins, PMF.map_bind, PMF.map_comp]
  rfl

private theorem sample_rows (χ : PMF (Residue d)) (X : Design d n) :
    Hybrid.inds 8 (fun _ => lweRow χ X) = (Hybrid.inds 8 (fun _ => encCoins χ n)).map
    (fun c i => rowFrom X (c i).1 (c i).2.1 (c i).2.2) := by
  rw [Hybrid.inds_map 8 (fun _ => encCoins χ n) (fun _ (c : Vec d n × Vec d n × Vec d 8) => rowFrom X c.1 c.2.1 c.2.2)]
  simp only [lweRow, encCoins, PMF.map_bind, PMF.map_comp]
  rfl

/-- Figure 2 instantiated with FrodoPKE's explicit uniform-A and iid-noise
experiment. The real secret and error matrices are sampled by columns for
the key; fresh independent triples of rows are sampled for encryption. -/
def indCpaGame (χ : PMF (Residue d)) (A : Adversary d n Msg St)
    (encode : Msg → Mat d 8 8) : PMF Bool := do
  let a ← drawA d n
  let key ← Hybrid.inds 8 (fun _ => keyCoins χ n)
  let S := columns (fun j => (key j).1)
  let E := columns (fun j => (key j).2)
  let B := a * S + E
  let (m₀,m₁,state) ← A.choose a B
  let b ← coin
  let rc ← Hybrid.inds 8 (fun _ => encCoins χ n)
  let S' : Mat d 8 n := fun i => (rc i).1
  let E' : Mat d 8 n := fun i => (rc i).2.1
  let E'' : Mat d 8 8 := fun i => (rc i).2.2
  let out ← A.guess state ⟨S' * a + E', S' * B + E'' + encode (if b then m₁ else m₀)⟩
  return out == b

theorem real_eq_indCpaGame (χ : PMF (Residue d)) (A : Adversary d n Msg St)
    (encode : Msg → Mat d 8 8) : realGame χ A encode = indCpaGame χ A encode := by
  unfold realGame Hybrid.game indCpaGame
  apply congrArg (drawA d n).bind
  funext a
  rw [sample_cols, PMF.bind_map]
  apply congrArg (Hybrid.inds 8 (fun _ => keyCoins χ n)).bind
  funext key
  dsimp only [Function.comp_apply, columnTest]
  rw [sample_rows, PMF.bind_map]
  simp only [Function.comp_def, judge]
  rw [PMF.bind_comm]
  congr 1
  funext t
  rw [PMF.bind_comm]
  rfl

/-- In the second nf-DLWE problem its public coefficient matrix has n original
columns and eight extra independent uniform columns. It is sampled the same
way in both the real and the uniform branches of this decision experiment. -/
def drawDesign (d n : Nat) : PMF (Design d n) :=
  (drawA d n).bind fun a => (Hybrid.inds 8 (fun _ => flatCol d n a)).map fun b => (a,b)

/-- The coefficient design for the row problem is uniform on the full
n × (n+8) space, represented as an n × n matrix and eight n-vectors. -/
theorem drawDesign_uniform (d n : Nat) :
    drawDesign d n = PMF.uniformOfFintype (Design d n) := by
  classical
  simp only [drawDesign, flatCol, Hybrid.inds_uniform, drawA]
  ext x
  rw [PMF.bind_apply, tsum_eq_single x.1]
  · rw [PMF.map_apply, tsum_eq_single x.2]
    · simp [PMF.uniformOfFintype_apply, Fintype.card_prod, ENNReal.mul_inv]
    · intro y hy
      have ne : x ≠ (x.1,y) := fun h => hy (congrArg Prod.snd h).symm
      simp [ne]
  · intro y hy
    have h (z : Cols d n) : x ≠ (y,z) := fun he => hy (congrArg Prod.fst he).symm
    simp [PMF.map_apply, h]

def middleGame (χ : PMF (Residue d)) (A : Adversary d n Msg St) (encode : Msg → Mat d 8 8) :=
  Hybrid.game 8 (drawDesign d n) (lweRow χ) (judge A encode)

theorem middle_is_uniform_public (χ : PMF (Residue d)) (A : Adversary d n Msg St)
    (encode : Msg → Mat d 8 8) :
    Hybrid.game 8 (drawA d n) (flatCol d n) (columnTest χ A encode) = middleGame χ A encode := by
  simp only [middleGame, Hybrid.game, drawDesign, PMF.bind_bind, PMF.bind_map]
  rfl

def idealGame (A : Adversary d n Msg St) (encode : Msg → Mat d 8 8) :=
  Hybrid.game 8 (drawDesign d n) (flatRow d n) (judge A encode)

private theorem map_uniform_equiv {α : Type} [Fintype α] [Nonempty α] (e : α ≃ α) :
    (PMF.uniformOfFintype α).map e = PMF.uniformOfFintype α := PMFLaws.uniform_map_equiv e

private def shift (v : Vec d 8) : Row d n ≃ Row d n where
  toFun x := (x.1, fun i => x.2 i + v i)
  invFun x := (x.1, fun i => x.2 i - v i)
  left_inv x := by ext1 <;> simp [add_sub_cancel_right]
  right_inv x := by ext1 <;> simp [sub_add_cancel]

private theorem shifted_rows (X : Design d n) (M : Mat d 8 8) :
    (Hybrid.inds 8 (fun _ => flatRow d n X)).map (fun rs i => shift (M i) (rs i)) =
      Hybrid.inds 8 (fun _ => flatRow d n X) := by
  rw [Hybrid.inds_map]
  congr 1
  funext i
  exact map_uniform_equiv _

private theorem blinded_guess (X : Design d n) (guess : Body d n → PMF Bool)
    (M : Mat d 8 8) :
    (Hybrid.inds 8 (fun _ => flatRow d n X)).bind (fun rs => guess (body rs M)) =
    (Hybrid.inds 8 (fun _ => flatRow d n X)).bind (fun rs => guess ⟨fun i => (rs i).1, fun i => (rs i).2⟩) := by
  conv_rhs => rw [← shifted_rows X M, PMF.bind_map]
  rfl

private theorem guess_coin (g : Bool) : coin.map (fun b => g == b) = coin := by
  let e : Bool ≃ Bool :=
    ⟨fun b => g == b, fun b => g == b,
      by intro b; cases g <;> cases b <;> rfl,
      by intro b; cases g <;> cases b <;> rfl⟩
  exact map_uniform_equiv e

private theorem uniform_success (A : Adversary d n Msg St) (encode : Msg → Mat d 8 8)
    (X : Design d n) :
    (Hybrid.inds 8 (fun _ => flatRow d n X)).bind (judge A encode X) = coin := by
  let rs := Hybrid.inds 8 (fun _ => flatRow d n X)
  unfold judge
  rw [PMF.bind_comm]
  conv_rhs => rw [← PMF.bind_const (A.choose X.1 (columns X.2)) coin]
  apply congrArg ((A.choose X.1 (columns X.2)).bind)
  funext t
  rw [PMF.bind_comm]
  let base := rs.bind (fun x => A.guess t.2.2 ⟨fun i => (x i).1, fun i => (x i).2⟩)
  have heq (b : Bool) :
      rs.bind (fun r => (A.guess t.2.2 (body r (encode (if b then t.2.1 else t.1)))).map
        (fun g => g == b)) = base.map (fun g => g == b) := by
    rw [← PMF.map_bind, blinded_guess]
  conv_lhs => arg 2; ext b; rw [heq]
  change coin.bind (fun b => base.bind (fun g => PMF.pure (g == b))) = coin
  rw [PMF.bind_comm]
  change base.bind (fun g => coin.map (fun b => g == b)) = coin
  simp only [guess_coin, PMF.bind_const]

theorem ideal_win (A : Adversary d n Msg St) (encode : Msg → Mat d 8 8) :
    Hybrid.win (idealGame A encode) = 1 / 2 := by
  simp only [idealGame, Hybrid.game, uniform_success, PMF.bind_const, Hybrid.win, coin, PMF.uniformOfFintype_apply]
  norm_num

/-- Raw decision advantages use the two branch probabilities of Definition 14.
The two witnesses simulate the surrounding real or uniform coordinates and
run the original, possibly randomized, two-stage IND-CPA adversary once. -/
def colAdv (χ : PMF (Residue d)) (B : Mat d n n → Vec d n → PMF Bool) :=
  |Hybrid.win (Hybrid.single (drawA d n) (lweCol χ) B) - Hybrid.win (Hybrid.single (drawA d n) (flatCol d n) B)|

def rowAdv (χ : PMF (Residue d)) (B : Design d n → Row d n → PMF Bool) :=
  |Hybrid.win (Hybrid.single (drawDesign d n) (lweRow χ) B) - Hybrid.win (Hybrid.single (drawDesign d n) (flatRow d n) B)|

/-- The column distinguisher receives A and one vector, inserts it at
a uniformly sampled key-column index, and simulates the IND-CPA adversary. -/
def columnDistinguisher (χ : PMF (Residue d)) (A : Adversary d n Msg St)
    (encode : Msg → Mat d 8 8) : Mat d n n → Vec d n → PMF Bool :=
  Hybrid.randomReduce 8 (lweCol χ) (flatCol d n) (columnTest χ A encode)

/-- The row distinguisher receives the full uniform design and one vector
of n+8 samples, and embeds the vector at one uniformly chosen challenge row. -/
def rowDistinguisher (χ : PMF (Residue d)) (A : Adversary d n Msg St)
    (encode : Msg → Mat d 8 8) : Design d n → Row d n → PMF Bool :=
  Hybrid.randomReduce 8 (lweRow χ) (flatRow d n) (judge A encode)

/-- An exact identity before taking absolute values. The two reductions
sample their embedding indices uniformly and do not depend on advice. -/
theorem signed_hybrid_identity (χ : PMF (Residue d)) (A : Adversary d n Msg St)
    (encode : Msg → Mat d 8 8) :
    let Bc := columnDistinguisher χ A encode
    let Br := rowDistinguisher χ A encode
    Hybrid.win (realGame χ A encode) - 1/2 =
      8 * (Hybrid.win (Hybrid.single (drawA d n) (lweCol χ) Bc) -
           Hybrid.win (Hybrid.single (drawA d n) (flatCol d n) Bc)) +
      8 * (Hybrid.win (Hybrid.single (drawDesign d n) (lweRow χ) Br) -
           Hybrid.win (Hybrid.single (drawDesign d n) (flatRow d n) Br)) := by
  have hc := Hybrid.random_reduction 8 (drawA d n) (lweCol χ) (flatCol d n) (columnTest χ A encode)
  have hr := Hybrid.random_reduction 8 (drawDesign d n) (lweRow χ) (flatRow d n) (judge A encode)
  rw [middle_is_uniform_public] at hc
  change Hybrid.win (middleGame χ A encode) - Hybrid.win (idealGame A encode) = _ at hr
  rw [ideal_win] at hr
  dsimp only
  change Hybrid.win (Hybrid.game 8 (drawA d n) (lweCol χ) (columnTest χ A encode)) - 1/2 = _
  change _ = (8 : ℝ) * _ at hc hr
  unfold columnDistinguisher rowDistinguisher
  rw [← hc, ← hr]
  ring

/-- The ordinary win-bias hybrid bound. With the paper's normalized IND-CPA
advantage, the left and right sides are both multiplied by two. -/
theorem classical_hybrid_bound (χ : PMF (Residue d)) (A : Adversary d n Msg St)
    (encode : Msg → Mat d 8 8) :
      |Hybrid.win (realGame χ A encode) - 1/2| ≤
        8 * colAdv χ (columnDistinguisher χ A encode) +
        8 * rowAdv χ (rowDistinguisher χ A encode) := by
  rw [signed_hybrid_identity]
  calc
    _ ≤ |(8 : ℝ) * _| + |(8 : ℝ) * _| := abs_add_le _ _
    _ = _ := by simp [colAdv, rowAdv, abs_mul]

theorem normalized_classical_bound (χ : PMF (Residue d)) (A : Adversary d n Msg St)
    (encode : Msg → Mat d 8 8) :
      2 * |Hybrid.win (indCpaGame χ A encode) - 1/2| ≤
        16 * colAdv χ (columnDistinguisher χ A encode) +
        16 * rowAdv χ (rowDistinguisher χ A encode) := by
  rw [← real_eq_indCpaGame]
  linarith [classical_hybrid_bound χ A encode]

end
end Frodo.Security.PKE
