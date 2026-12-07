import SecurityProofs.PKE.Theorem3
import Mathlib.Data.Matrix.Basic
import Mathlib.Data.ZMod.Basic

/-! Theorem 3 for an arbitrary positive modulus, secret dimension, public
key column count and ciphertext row count. Its two normal-form decision-LWE
testers sample their own embedding positions and have different batch sizes. -/
namespace Frodo.Security.PKE.Rectangular
noncomputable section
set_option linter.unusedSectionVars false
open private PKE.map_uniform_equiv PKE.guess_coin from SecurityProofs.PKE.Theorem3
variable {q n nb mb : ℕ} [NeZero q] {Msg St : Type}

abbrev Vec (q t : ℕ) := Fin t → ZMod q
abbrev Mat (q r c : ℕ) := Matrix (Fin r) (Fin c) (ZMod q)
abbrev Cols (q n nb : ℕ) := Fin nb → Vec q n
abbrev Design (q n nb : ℕ) := Mat q n n × Cols q n nb
abbrev Row (q n nb : ℕ) := Vec q n × Vec q nb
abbrev Body (q n nb mb : ℕ) := Mat q mb n × Mat q mb nb

def drawA (q n : ℕ) [NeZero q] : PMF (Mat q n n) := PMF.uniformOfFintype _
def flatCol (q n : ℕ) [NeZero q] (_ : Mat q n n) : PMF (Vec q n) := PMF.uniformOfFintype _
def flatRow (q n nb : ℕ) [NeZero q] (_ : Design q n nb) : PMF (Row q n nb) := PMF.uniformOfFintype _

def noiseVec (χ : PMF (ZMod q)) (t : ℕ) := Hybrid.inds t (fun _ => χ)
def dot (a s : Vec q n) : ZMod q := ∑ i,a i*s i
def colFrom (a : Mat q n n) (s e : Vec q n) : Vec q n := fun i => dot (a i) s+e i
def rowFrom (x : Design q n nb) (s e : Vec q n) (f : Vec q nb) : Row q n nb :=
  (fun j => dot s (fun k => x.1 k j)+e j,fun j => dot s (x.2 j)+f j)

def lweCol (χ : PMF (ZMod q)) (a : Mat q n n) := (noiseVec χ n).bind fun s => (noiseVec χ n).map (colFrom a s)
def lweRow (χ : PMF (ZMod q)) (x : Design q n nb) := (noiseVec χ n).bind fun s =>
  (noiseVec χ n).bind fun e => (noiseVec χ nb).map (rowFrom x s e)

def columns (b : Cols q n nb) : Mat q n nb := fun i j => b j i
def body (rs : Fin mb → Row q n nb) (M : Mat q mb nb) : Body q n nb mb :=
  (fun i j => (rs i).1 j,fun i j => (rs i).2 j+M i j)

theorem real_public_matrix (a : Mat q n n) (s e : Cols q n nb) :
    columns (fun j=>colFrom a (s j) (e j))=a*columns s+columns e := rfl

theorem real_ciphertext (x : Design q n nb) (s e : Mat q mb n) (f M : Mat q mb nb) :
    body (fun i=>rowFrom x (s i) (e i) (f i)) M=(s*x.1+e,s*columns x.2+f+M) := rfl

structure Adversary (q n nb mb : ℕ) (Msg St : Type) where
  choose : Mat q n n → Mat q n nb → PMF (Msg × Msg × St)
  guess : St → Body q n nb mb → PMF Bool

def judge (A : Adversary q n nb mb Msg St) (encode : Msg → Mat q mb nb) (x : Design q n nb)
    (rs : Fin mb → Row q n nb) : PMF Bool :=
  (A.choose x.1 (columns x.2)).bind fun t => PKE.coin.bind fun b =>
    (A.guess t.2.2 (body rs (encode (if b then t.2.1 else t.1)))).map (fun g=>g==b)

def columnTest (χ : PMF (ZMod q)) (A : Adversary q n nb mb Msg St) (encode : Msg → Mat q mb nb)
    (a : Mat q n n) (b : Cols q n nb) : PMF Bool :=
  (Hybrid.inds mb (fun _=>lweRow χ (a,b))).bind (judge A encode (a,b))

def realGame (χ : PMF (ZMod q)) (A : Adversary q n nb mb Msg St) (encode : Msg → Mat q mb nb) :=
  Hybrid.game nb (drawA q n) (lweCol χ) (columnTest χ A encode)

private def keyCoins (χ : PMF (ZMod q)) (n : ℕ) : PMF (Vec q n × Vec q n) :=
  (noiseVec χ n).bind fun s => (noiseVec χ n).map fun e => (s,e)

private def encCoins (χ : PMF (ZMod q)) (n nb : ℕ) : PMF (Vec q n × Vec q n × Vec q nb) :=
  (noiseVec χ n).bind fun s => (noiseVec χ n).bind fun e => (noiseVec χ nb).map fun f => (s,e,f)

private theorem sample_cols (χ : PMF (ZMod q)) (a : Mat q n n) :
    Hybrid.inds nb (fun _ => lweCol χ a) = (Hybrid.inds nb (fun _ => keyCoins χ n)).map
      (fun c j => colFrom a (c j).1 (c j).2) := by
  rw [Hybrid.inds_map nb (fun _ => keyCoins χ n) (fun _ (c : Vec q n × Vec q n) => colFrom a c.1 c.2)]
  simp only [lweCol,keyCoins,PMF.map_bind,PMF.map_comp];rfl

private theorem sample_rows (χ : PMF (ZMod q)) (x : Design q n nb) :
    Hybrid.inds mb (fun _ => lweRow χ x) = (Hybrid.inds mb (fun _ => encCoins χ n nb)).map
      (fun c i => rowFrom x (c i).1 (c i).2.1 (c i).2.2) := by
  rw [Hybrid.inds_map mb (fun _ => encCoins χ n nb)
    (fun _ (c : Vec q n × Vec q n × Vec q nb) => rowFrom x c.1 c.2.1 c.2.2)]
  simp only [lweRow,encCoins,PMF.map_bind,PMF.map_comp];rfl

/-- Chosen-plaintext encryption with the equations B=AS+E and
(B′,C)=(S′A+E′, S′B+E″+encode(m)). -/
def indCpaGame (χ : PMF (ZMod q)) (A : Adversary q n nb mb Msg St) (encode : Msg → Mat q mb nb) : PMF Bool := do
  let a ← drawA q n
  let key ← Hybrid.inds nb (fun _=>keyCoins χ n)
  let pub := a*columns (fun j=>(key j).1)+columns (fun j=>(key j).2)
  let (m₀,m₁,st) ← A.choose a pub
  let b ← PKE.coin
  let rc ← Hybrid.inds mb (fun _=>encCoins χ n nb)
  let s : Mat q mb n := fun i=>(rc i).1
  let e : Mat q mb n := fun i=>(rc i).2.1
  let f : Mat q mb nb := fun i=>(rc i).2.2
  let out ← A.guess st (s*a+e,s*pub+f+encode (if b then m₁ else m₀))
  return out==b

theorem real_eq_indCpaGame (χ : PMF (ZMod q)) (A : Adversary q n nb mb Msg St) (encode : Msg → Mat q mb nb) :
    realGame χ A encode=indCpaGame χ A encode := by
  unfold realGame Hybrid.game indCpaGame
  apply congrArg (drawA q n).bind;funext a
  rw [sample_cols,PMF.bind_map]; apply congrArg (Hybrid.inds nb (fun _=>keyCoins χ n)).bind;funext k
  dsimp only [Function.comp_apply,columnTest];rw [sample_rows,PMF.bind_map]
  simp only [Function.comp_def,judge]; rw [PMF.bind_comm]; congr 1;funext t;rw [PMF.bind_comm];rfl

def drawDesign (q n nb : ℕ) [NeZero q] : PMF (Design q n nb) :=
  (drawA q n).bind fun a => (Hybrid.inds nb (fun _ => flatCol q n a)).map fun b => (a,b)

theorem drawDesign_uniform : drawDesign q n nb = PMF.uniformOfFintype (Design q n nb) := by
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
    have h (z : Cols q n nb) : x ≠ (y,z) := fun he => hy (congrArg Prod.fst he).symm
    simp [PMF.map_apply, h]

def middleGame (χ : PMF (ZMod q)) (A : Adversary q n nb mb Msg St) (encode : Msg → Mat q mb nb) :=
  Hybrid.game mb (drawDesign q n nb) (lweRow χ) (judge A encode)

theorem middle_is_uniform_public (χ : PMF (ZMod q)) (A : Adversary q n nb mb Msg St) (encode : Msg → Mat q mb nb) :
    Hybrid.game nb (drawA q n) (flatCol q n) (columnTest χ A encode)=middleGame χ A encode := by
  simp only [middleGame,Hybrid.game,drawDesign,PMF.bind_bind,PMF.bind_map];rfl

def idealGame (A : Adversary q n nb mb Msg St) (encode : Msg → Mat q mb nb) :=
  Hybrid.game mb (drawDesign q n nb) (flatRow q n nb) (judge A encode)

private def shift (v : Vec q nb) : Row q n nb ≃ Row q n nb where
  toFun x := (x.1,fun j=>x.2 j+v j)
  invFun x := (x.1,fun j=>x.2 j-v j)
  left_inv x := by ext1 <;> simp
  right_inv x := by ext1 <;> simp

private theorem shifted_rows (x : Design q n nb) (M : Mat q mb nb) :
    (Hybrid.inds mb (fun _=>flatRow q n nb x)).map (fun rs i=>shift (M i) (rs i)) =
      Hybrid.inds mb (fun _=>flatRow q n nb x) := by
  rw [Hybrid.inds_map];congr 1;funext i;exact PKE.map_uniform_equiv _

private theorem blinded_guess (x : Design q n nb) (guess : Body q n nb mb→PMF Bool) (M : Mat q mb nb) :
    (Hybrid.inds mb (fun _=>flatRow q n nb x)).bind (fun rs=>guess (body rs M))=
    (Hybrid.inds mb (fun _=>flatRow q n nb x)).bind (fun rs=>guess (fun i=>(rs i).1,fun i=>(rs i).2)) := by
  conv_rhs => rw [←shifted_rows x M,PMF.bind_map]
  rfl

private theorem uniform_success (A : Adversary q n nb mb Msg St) (encode : Msg → Mat q mb nb) (x : Design q n nb) :
    (Hybrid.inds mb (fun _=>flatRow q n nb x)).bind (judge A encode x) = PKE.coin := by
  let rs := Hybrid.inds mb (fun _=>flatRow q n nb x)
  unfold judge
  rw [PMF.bind_comm]
  conv_rhs => rw [←PMF.bind_const (A.choose x.1 (columns x.2)) PKE.coin]
  apply congrArg ((A.choose x.1 (columns x.2)).bind);funext t
  rw [PMF.bind_comm]
  let base := rs.bind (fun a => A.guess t.2.2 (fun i=>(a i).1,fun i=>(a i).2))
  have eq (b : Bool) :
      rs.bind (fun r => (A.guess t.2.2 (body r (encode (if b then t.2.1 else t.1)))).map
        (fun g => g==b)) = base.map (fun g => g==b) := by rw [←PMF.map_bind,blinded_guess]
  conv_lhs => arg 2;ext b;rw [eq]
  change PKE.coin.bind (fun b=>base.bind (fun g=>PMF.pure (g==b)))=PKE.coin
  rw [PMF.bind_comm]; change base.bind (fun g=>PKE.coin.map (fun b=>g==b))=PKE.coin
  simp only [PKE.guess_coin,PMF.bind_const]

theorem ideal_win (A : Adversary q n nb mb Msg St) (encode : Msg → Mat q mb nb) :
    Hybrid.win (idealGame A encode)=1/2 := by
  simp only [idealGame,Hybrid.game,uniform_success,PMF.bind_const,Hybrid.win,PKE.coin,PMF.uniformOfFintype_apply]
  norm_num

def colAdv (χ : PMF (ZMod q)) (D : Mat q n n → Vec q n → PMF Bool) :=
  |Hybrid.win (Hybrid.single (drawA q n) (lweCol χ) D)-Hybrid.win (Hybrid.single (drawA q n) (flatCol q n) D)|

def rowAdv (χ : PMF (ZMod q)) (D : Design q n nb → Row q n nb → PMF Bool) :=
  |Hybrid.win (Hybrid.single (drawDesign q n nb) (lweRow χ) D)-Hybrid.win (Hybrid.single (drawDesign q n nb) (flatRow q n nb) D)|

def columnDistinguisher [NeZero nb] (χ : PMF (ZMod q)) (A : Adversary q n nb mb Msg St) (encode : Msg → Mat q mb nb) :=
  Hybrid.randomReduce nb (lweCol χ) (flatCol q n) (columnTest χ A encode)

def rowDistinguisher [NeZero mb] (χ : PMF (ZMod q)) (A : Adversary q n nb mb Msg St) (encode : Msg → Mat q mb nb) :=
  Hybrid.randomReduce mb (lweRow χ) (flatRow q n nb) (judge A encode)

theorem signed_hybrid_identity [NeZero nb] [NeZero mb] (χ : PMF (ZMod q)) (A : Adversary q n nb mb Msg St)
    (encode : Msg → Mat q mb nb) :
    let C := columnDistinguisher χ A encode
    let R := rowDistinguisher χ A encode
    Hybrid.win (indCpaGame χ A encode)-1/2 =
      (nb:ℝ)*(Hybrid.win (Hybrid.single (drawA q n) (lweCol χ) C)-Hybrid.win (Hybrid.single (drawA q n) (flatCol q n) C))+
      (mb:ℝ)*(Hybrid.win (Hybrid.single (drawDesign q n nb) (lweRow χ) R)-Hybrid.win (Hybrid.single (drawDesign q n nb) (flatRow q n nb) R)) := by
  have hc := Hybrid.random_reduction nb (drawA q n) (lweCol χ) (flatCol q n) (columnTest χ A encode)
  have hr := Hybrid.random_reduction mb (drawDesign q n nb) (lweRow χ) (flatRow q n nb) (judge A encode)
  rw [middle_is_uniform_public] at hc
  change Hybrid.win (middleGame χ A encode)-Hybrid.win (idealGame A encode) = _ at hr
  rw [ideal_win] at hr
  dsimp only; rw [←real_eq_indCpaGame]
  exact (by unfold realGame columnDistinguisher rowDistinguisher;rw [←hc,←hr];ring)

theorem normalized_classical_bound [NeZero nb] [NeZero mb] (χ : PMF (ZMod q)) (A : Adversary q n nb mb Msg St)
    (encode : Msg → Mat q mb nb) :
    2*|Hybrid.win (indCpaGame χ A encode)-1/2| ≤
      (2*(nb:ℝ))*colAdv χ (columnDistinguisher χ A encode)+(2*(mb:ℝ))*rowAdv χ (rowDistinguisher χ A encode) := by
  rw [signed_hybrid_identity]
  have h := abs_add_le ((nb:ℝ)*(Hybrid.win (Hybrid.single (drawA q n) (lweCol χ) (columnDistinguisher χ A encode))-
    Hybrid.win (Hybrid.single (drawA q n) (flatCol q n) (columnDistinguisher χ A encode)))) ((mb:ℝ)*
    (Hybrid.win (Hybrid.single (drawDesign q n nb) (lweRow χ) (rowDistinguisher χ A encode))-
     Hybrid.win (Hybrid.single (drawDesign q n nb) (flatRow q n nb) (rowDistinguisher χ A encode))))
  simp only [abs_mul,abs_of_nonneg (Nat.cast_nonneg nb : 0≤(nb:ℝ)),abs_of_nonneg (Nat.cast_nonneg mb : 0≤(mb:ℝ))] at h
  unfold colAdv rowAdv
  rw [mul_assoc,mul_assoc,←mul_add]
  exact mul_le_mul_of_nonneg_left h (by norm_num)

end
end Frodo.Security.PKE.Rectangular
