import SecurityProofs.Shared.SHAKEMatrix
import SecurityProofs.AppendixC.SaltCollision
import SecurityProofs.Shared.DeferredSampling
import Mathlib.Logic.Equiv.Fintype
import Mathlib.Data.Fintype.Perm

/-! # Public-matrix generation with an ideal AES permutation

For a fixed independently chosen AES key the ideal cipher assigns a uniform
permutation of 128-bit blocks. The comparison exposes the outputs at the Gen
counters; the observer can apply any bounded randomized test to that transcript.
Queries outside this set, including inverse queries, require their own accounting.
-/
namespace Frodo.Security.AESMatrix
open Ietf DeferredSampling
open KEM (Profile)
open SeededEncryption (bytesEquiv)
open scoped BigOperators Classical
noncomputable section

section Switching
variable {I B : Type} [Fintype I] [Fintype B] [DecidableEq I] [DecidableEq B] [Nonempty B]

omit [DecidableEq I] [Nonempty B] in
/-- Any two injection transcripts on the same counter set differ by a
permutation of the output blocks, including when every block was used. -/
private theorem perm_between (u v : I ↪ B) : ∃ σ : Equiv.Perm B, ∀ i, σ (u i) = v i := by
  let e := u.toEquivRange.symm.trans v.toEquivRange
  refine ⟨e.extendSubtype, fun i => ?_⟩
  rw [e.extendSubtype_apply_of_mem _ (Set.mem_range_self i)]
  simp [e]

omit [DecidableEq I] [Nonempty B] in
/-- Uniform permutations restricted to the distinct inputs u induce the
uniform sample without replacement. -/
theorem permutation_mean (u : I ↪ B) (test : (I → B) → ℝ) :
    mean (fun σ : Equiv.Perm B => test (fun i => σ (u i))) = mean (fun v : I ↪ B => test v) := by
  letI : Nonempty (I ↪ B) := ⟨u⟩
  have changeInputs (v : I ↪ B) : mean (fun σ : Equiv.Perm B => test (fun i => σ (u i))) =
      mean (fun σ : Equiv.Perm B => test (fun i => σ (v i))) := by
    obtain ⟨a, ha⟩ := perm_between u v
    let e : Equiv.Perm B ≃ Equiv.Perm B := a.symm.equivCongr (Equiv.refl B)
    have eg (σ : Equiv.Perm B) (i : I) : e σ (u i) = σ (v i) := by simp [e, ha]
    simpa only [eg] using (DeferredSampling.mean_reindex e (fun σ : Equiv.Perm B => test (fun i => σ (u i)))).symm
  have changeOutputs (σ : Equiv.Perm B) : mean (fun v : I ↪ B => test (fun i => σ (v i))) =
      mean (fun v : I ↪ B => test v) :=
    DeferredSampling.mean_reindex (Equiv.embeddingCongr (Equiv.refl I) σ) (fun v => test v)
  calc
    _ = mean (fun _ : I ↪ B => mean (fun σ : Equiv.Perm B => test (fun i => σ (u i)))) :=
      (mean_const _).symm
    _ = mean (fun v : I ↪ B => mean (fun σ : Equiv.Perm B => test (fun i => σ (v i)))) :=
      congrArg mean (funext changeInputs)
    _ = _ := (mean_comm _).trans ((congrArg mean (funext changeOutputs)).trans (mean_const _))

private def rest (u : I ↪ B) :
    (B → B) ≃ (I → B) × ({b : B // b ∉ Set.range u} → B) where
  toFun f := (fun i => f (u i), fun b => f b)
  invFun q b := if h : ∃ i, u i = b then q.1 h.choose else q.2 ⟨b,h⟩
  left_inv f := by
    funext b
    dsimp only
    split
    · rename_i h; rw [h.choose_spec]
    · rfl
  right_inv q := by
    apply Prod.ext
    · funext i
      have h : ∃ j, u j = u i := ⟨i,rfl⟩
      simp [h, u.injective h.choose_spec]
    · funext b
      have hb : ¬ ∃ i, u i = b.val := b.property
      simp [hb]

theorem function_mean (u : I ↪ B) (test : (I → B) → ℝ) :
    mean (fun f : B → B => test (fun i => f (u i))) = mean test := by
  have h := DeferredSampling.mean_reindex (rest u) (fun q => test q.1)
  exact h.trans ((mean_prod _).trans (by simp))

private theorem restrict_mean (q : I → B) (inj : Function.Injective q) (U : (I → B) → ℝ) :
    mean (fun f : B → B => U (fun i => f (q i))) = mean U :=
  function_mean ⟨q,inj⟩ U

private def goodEquiv : (I ↪ B) ≃ {t : I → B // Function.Injective t} where
  toFun e := ⟨e,e.injective⟩
  invFun t := ⟨t.1,t.2⟩
  left_inv _ := rfl
  right_inv _ := rfl

/-- Exact collision loss for a uniform with-replacement tape. -/
def loss (N k : ℕ) : ℝ := 1 - (N.descFactorial k : ℝ) / (N : ℝ)^k

private theorem conditional_gap (u : I ↪ B) (T : (I → B) → ℝ)
    (lo : ∀ t, 0 ≤ T t) (hi : ∀ t, T t ≤ 1) :
    |mean (fun e : I ↪ B => T e) - mean T| ≤ loss (Fintype.card B) (Fintype.card I) := by
  classical
  let G := {t : I → B // Function.Injective t}
  let H := {t : I → B // ¬ Function.Injective t}
  let g : G → ℝ := fun t => T t.1
  let h : H → ℝ := fun t => T t.1
  let E := Equiv.sumCompl (fun t : I → B => Function.Injective t)
  have split : (∑ t, T t) = (∑ v, g v) + (∑ v, h v) := by
    simpa [E,g,h,Fintype.sum_sum_type] using (E.sum_comp T).symm
  have gc : Fintype.card G = (Fintype.card B).descFactorial (Fintype.card I) :=
    (Fintype.card_congr (goodEquiv (I:=I) (B:=B))).symm.trans Fintype.card_embedding_eq
  have card : Fintype.card G + Fintype.card H = Fintype.card (I → B) := by
    simpa only [Fintype.card_sum] using Fintype.card_congr E
  have cr : (Fintype.card G : ℝ) + Fintype.card H = Fintype.card (I → B) := by exact_mod_cast card
  letI : Nonempty G := ⟨⟨u,u.injective⟩⟩
  have gp : (0:ℝ) < Fintype.card G := by exact_mod_cast (Fintype.card_pos : 0 < Fintype.card G)
  have np : (0:ℝ) < Fintype.card (I → B) := by exact_mod_cast (Fintype.card_pos : 0 < Fintype.card (I → B))
  have mean0 : 0 ≤ mean g := (mean_const (X:=G) 0).symm.trans_le (mean_le _ _ (fun x => lo x))
  have mean1 : mean g ≤ 1 := (mean_le _ _ (fun x : G => hi x)).trans_eq (mean_const 1)
  have hp0 : 0 ≤ ∑ x, h x := Finset.sum_nonneg (fun x _ => lo x)
  have hp1 : ∑ x, h x ≤ (Fintype.card H : ℝ) := by
    simpa using Finset.sum_le_sum (s:=Finset.univ) (fun (x : H) _ => hi x)
  have mG : mean g * Fintype.card G = ∑ v, g v := div_mul_cancel₀ _ gp.ne'
  have eqG : mean (fun e : I ↪ B => T e) = mean g := DeferredSampling.mean_reindex goodEquiv g
  rw [eqG]
  conv_lhs => arg 1; arg 2; unfold mean; rw [split, ← mG]
  unfold loss
  rw [← gc, ← Nat.cast_pow, ← Fintype.card_fun]
  rw [sub_div' np.ne', abs_div, abs_of_pos np, div_le_iff₀ np,
    sub_mul, one_mul, div_mul_cancel₀ _ np.ne']
  rw [← cr] at *
  apply abs_le.mpr
  constructor <;> nlinarith [mul_nonneg mean0 (Nat.cast_nonneg (Fintype.card H) : (0:ℝ) ≤ _),
    mul_le_mul_of_nonneg_right mean1 (Nat.cast_nonneg (Fintype.card H) : (0:ℝ) ≤ _)]

theorem birthday (N k : ℕ) (hN : 0 < N) : loss N k ≤ (k.choose 2 : ℝ)/N := by
  letI : NeZero N := ⟨hN.ne'⟩
  have h := SaltCollision.birthday_bound 1 k (Fin N) Unit
  rw [SaltCollision.probability_exact] at h
  simpa [loss, Fintype.card_prod] using h

/-- For any [0,1]-valued observer on the queried outputs, a true uniform
permutation and a true uniform random function differ by at most the exact
iid collision probability. -/
theorem switching (u : I ↪ B) (test : (I → B) → ℝ) (lo : ∀ t, 0 ≤ test t)
    (hi : ∀ t, test t ≤ 1) :
    |mean (fun σ : Equiv.Perm B => test (fun i => σ (u i))) -
      mean (fun f : B → B => test (fun i => f (u i)))| ≤
      loss (Fintype.card B) (Fintype.card I) := by
  rw [permutation_mean, function_mean]
  exact conditional_gap u test lo hi
/-- Repeated-output detection attains the complete-transcript loss. A matrix
postprocessing that discards bits may have strictly smaller distinguishing gap. -/
theorem collision_exact (u : I ↪ B) :
    let bad := fun t : I → B => if Function.Injective t then (0:ℝ) else 1
    mean (fun σ : Equiv.Perm B => bad (fun i => σ (u i))) = 0 ∧
    mean (fun f : B → B => bad (fun i => f (u i))) = loss (Fintype.card B) (Fintype.card I) := by
  classical
  intro bad
  letI : Nonempty (I ↪ B) := ⟨u⟩
  rw [permutation_mean u bad, function_mean u bad]
  constructor
  · simp [bad, Function.Embedding.injective]
  · let G := {t : I → B // Function.Injective t}
    let H := {t : I → B // ¬ Function.Injective t}
    let E := Equiv.sumCompl (fun t : I → B => Function.Injective t)
    have num : (∑ t, bad t) = (Fintype.card H : ℝ) := by
      rw [← E.sum_comp bad, Fintype.sum_sum_type]
      change (∑ t : G, if Function.Injective t.val then (0:ℝ) else 1) +
        (∑ t : H, if Function.Injective t.val then 0 else 1) = _
      simp only [if_pos (Subtype.property (_ : G)), if_neg (Subtype.property (_ : H)),
        Finset.sum_const_zero, zero_add, Finset.sum_const, Finset.card_univ, nsmul_one]
    have gc : Fintype.card G = (Fintype.card B).descFactorial (Fintype.card I) :=
      (Fintype.card_congr (goodEquiv (I:=I) (B:=B))).symm.trans Fintype.card_embedding_eq
    have card : Fintype.card G + Fintype.card H = Fintype.card (I → B) := by
      simpa only [Fintype.card_sum] using Fintype.card_congr E
    have cr : (Fintype.card G : ℝ) + Fintype.card H = Fintype.card (I → B) := by exact_mod_cast card
    have hn : (0:ℝ) < Fintype.card (I → B) := by exact_mod_cast Fintype.card_pos
    rw [mean,num,loss,←gc,← Nat.cast_pow,← Fintype.card_fun,sub_div' hn.ne',one_mul]
    congr 1
    linarith

private theorem switching_counts (u : I → B) (inj : Function.Injective u) (N k : ℕ)
    (hN : Fintype.card B = N) (hk : Fintype.card I = k)
    (U : (I → B) → ℝ) (lo : ∀ t, 0 ≤ U t) (hi : ∀ t, U t ≤ 1) :
    |mean (fun σ : Equiv.Perm B => U (fun i => σ (u i))) -
      mean (fun f : B → B => U (fun i => f (u i)))| ≤ loss N k := by
  rw [←hN, ←hk]
  exact switching ⟨u,inj⟩ U lo hi

end Switching

abbrev Block := Fin 16 → Fin 256
abbrev Slots (p : Profile) := Fin p.n × Fin (p.n / 8)
def calls (p : Profile) := p.n * (p.n / 8)

theorem calls_eq (p : Profile) : calls p = p.n^2/8 := by
  rcases p with ⟨l,v,g⟩; cases l <;> cases v <;> cases g <;> decide

theorem profile_calls (p : Profile) :
    calls p = match p.level with | .l640 => 51200 | .l976 => 119072 | .l1344 => 225792 := by
  rcases p with ⟨l,v,g⟩; cases l <;> cases v <;> cases g <;> decide

private theorem row_bound (p : Profile) : p.n ≤ 65536 := by
  rcases p with ⟨l,v,g⟩; cases l <;> cases v <;> cases g <;> decide

private theorem eight (p : Profile) : 8*(p.n/8) = p.n := by
  rcases p with ⟨l,v,g⟩; cases l <;> cases v <;> cases g <;> decide

def address (p : Profile) (k : Slots p) : Block :=
  (bytesEquiv 16).symm (aesCounter k.1.val (8*k.2.val))

private theorem prefix_inj {x y : ℕ} (hx : x < 65536) (hy : y < 65536)
    (lo : x%256 = y%256) (hi : (x/256)%256 = (y/256)%256) : x = y := by
  rw [Nat.mod_eq_of_lt (show x/256 < 256 by omega),
    Nat.mod_eq_of_lt (show y/256 < 256 by omega)] at hi
  omega

private theorem counter_coord (r c : ℕ) (i : Fin 16) : ((aesCounter r c).get i).toNat =
    (match i.val with
    | 0 => UInt8.ofNat r | 1 => UInt8.ofNat (r / 256)
    | 2 => UInt8.ofNat c | 3 => UInt8.ofNat (c / 256) | _ => 0).toNat := by
  unfold aesCounter
  rw [show ∀ (f : Fin 16 → UInt8), (Vector.ofFn f).get i = f i from
    fun _ => Vector.getElem_ofFn i.isLt]
  generalize i.val = m
  match m with
  | 0 | 1 | 2 | 3 | _+4 => rfl

theorem address_injective (p : Profile) : Function.Injective (address p) := by
  rintro ⟨i,b⟩ ⟨j,c⟩ h
  have ea : aesCounter i.val (8*b.val) = aesCounter j.val (8*c.val) := (bytesEquiv 16).symm.injective h
  have get (r : Fin 16) := congrArg (fun a : Ietf.Bytes 16 => (a.get r).toNat) ea
  have lo := get 0
  have hi := get 1
  have clo := get 2
  have chi := get 3
  simp only [counter_coord] at lo hi clo chi
  change i.val % 256 = j.val % 256 at lo
  change (i.val / 256) % 256 = (j.val / 256) % 256 at hi
  change (8*b.val) % 256 = (8*c.val) % 256 at clo
  change (8*b.val / 256) % 256 = (8*c.val / 256) % 256 at chi
  have hn := row_bound p
  have hb := b.isLt; have hc := c.isLt; have hi' := i.isLt; have hj := j.isLt
  have xy := prefix_inj (lt_of_lt_of_le hi' hn) (lt_of_lt_of_le hj hn) lo hi
  have bc := prefix_inj (show 8*b.val < 65536 by omega) (show 8*c.val < 65536 by omega) clo chi
  exact Prod.ext (Fin.ext xy) (Fin.ext (by change b.val = c.val; omega))

def decode (p : Profile) (t : Slots p → Block) : Algebraic.Mat p.d p.n p.n :=
  fun i j => (BitVec.ofNat p.d (read16 (bytesEquiv 16 (t (i,⟨j.val/8, block_index p j⟩))) (j.val%8))).toFin

/-- Only the public seed's AES key is queried by Gen. This total interface
implements the chosen map at that key and fixes other, unobserved replies. -/
def atKey (seed : Block) (f : Block → Block) : Primitives where
  aes128 key input := if key = bytesEquiv 16 seed then
    bytesEquiv 16 (f ((bytesEquiv 16).symm input)) else Vector.replicate 16 0
  shake _ _ n := Vector.replicate n 0

def expanded (p : Profile) (s : Block) (f : Block → Block) : Algebraic.Mat p.d p.n p.n :=
  fun i j => (Gen p (atKey s f) (bytesEquiv 16 s) i j).toFin

theorem gen_blocks (p : Profile) (method : p.generator = .aes) (seed : Block) (f : Block → Block) :
    expanded p seed f = decode p (fun k => f (address p k)) := by
  funext i j
  have get {A : Type} {n : ℕ} (f : Fin n → A) (k : Fin n) :
      (Vector.ofFn f).get k = f k := Vector.getElem_ofFn k.isLt
  simp only [expanded, Gen, genTable, method, asMatrix, tabulate, get, atKey, if_true]
  rfl

private theorem cardinal : Fintype.card Block = 2^128 := by
  rw [Fintype.card_fun, Fintype.card_fin, Fintype.card_fin]
  decide

private theorem counter_switch (p : Profile) (U : (Slots p → Block) → ℝ)
    (lo : ∀ t, 0 ≤ U t) (hi : ∀ t, U t ≤ 1) :
    |mean (fun σ : Equiv.Perm Block => U (fun k => σ (address p k))) -
      mean (fun f : Block → Block => U (fun k => f (address p k)))| ≤ loss (2^128) (calls p) := by
  exact switching_counts (I:=Slots p) (B:=Block) (address p) (address_injective p)
    (2^128) (calls p) cardinal (by simp [Slots,calls]) U lo hi

/-- Transcript-level switching bound for the entire AES generation at one
key. The bounded test can retain each counter response alongside the matrix. -/
theorem gen_switch (p : Profile) (method : p.generator = .aes) (seed : Block)
    (T : Algebraic.Mat p.d p.n p.n → (Slots p → Block) → ℝ)
    (lo : ∀ m v, 0 ≤ T m v) (hi : ∀ m v, T m v ≤ 1) :
    |mean (fun σ : Equiv.Perm Block => T (expanded p seed σ) (fun k => σ (address p k))) -
      mean (fun f : Block → Block => T (expanded p seed f) (fun k => f (address p k)))| ≤
      loss (2^128) (calls p) := by
  have h := counter_switch p (fun v => T (decode p v) v) (fun v => lo _ v) (fun v => hi _ v)
  have L : (fun σ : Equiv.Perm Block => T (expanded p seed σ) (fun k => σ (address p k))) =
      fun σ => T (decode p (fun k => σ (address p k))) (fun k => σ (address p k)) :=
    funext fun σ => congrArg (fun m => T m (fun k => σ (address p k))) (gen_blocks p method seed σ)
  have R : (fun f : Block → Block => T (expanded p seed f) (fun k => f (address p k))) =
      fun f => T (decode p (fun k => f (address p k))) (fun k => f (address p k)) :=
    funext fun f => congrArg (fun m => T m (fun k => f (address p k))) (gen_blocks p method seed f)
  rw [L,R]
  exact h

theorem gen_birthday (p : Profile) : loss (2^128) (calls p) ≤
    ((calls p).choose 2 : ℝ)/(2:ℝ)^128 := by
  exact_mod_cast birthday (2^128) (calls p) (by decide)

/-- Averaging the transcript comparison over an independent uniform public seed
permits the observer to adapt its final test to that seed. -/
theorem published (p : Profile) (method : p.generator = .aes)
    (T : Block → Algebraic.Mat p.d p.n p.n → (Slots p → Block) → ℝ)
    (lo : ∀ s m v, 0 ≤ T s m v) (hi : ∀ s m v, T s m v ≤ 1) :
    |mean (fun s => mean (fun σ : Equiv.Perm Block => T s (expanded p s σ) (fun k => σ (address p k)))) -
      mean (fun s => mean (fun f : Block → Block => T s (expanded p s f) (fun k => f (address p k))))| ≤
      ((calls p).choose 2 : ℝ)/(2:ℝ)^128 := by
  rw [mean_sub]
  apply (abs_mean_le _).trans
  apply (mean_le _ (fun _ => loss (2^128) (calls p)) (fun s => gen_switch p method s (T s) (lo s) (hi s))).trans
  rw [mean_const]
  exact gen_birthday p

private def offset (p : Profile) : Fin (p.n/8) × Fin 16 ≃ Fin (2*p.n) :=
  finProdFinEquiv.trans (finCongr (by have := eight p; omega))

/-- Concatenate the sixteen-byte blocks in each row, preserving the actual
order of the IETF block counter and of every byte within a block. -/
private def join (p : Profile) : (Slots p → Block) ≃ (Fin p.n → SHAKEMatrix.Raw p.n) where
  toFun t i k := let b := (offset p).symm k; t (i,b.1) b.2
  invFun t ij k := t ij.1 (offset p (ij.2,k))
  left_inv t := by funext ij k; simp
  right_inv t := by funext i k; simp

private theorem decode_join (p : Profile) (t : Slots p → Block) :
    decode p t = (fun i => SHAKEMatrix.row p (join p t i)) := by
  funext i j
  have get {n : ℕ} (f : Fin n → Fin 256) (k : ℕ) (hk : k < n) :
      (byteAt (bytesEquiv n f) k).toNat = (f ⟨k,hk⟩).val := by
    simp [byteAt,hk,bytesEquiv]
  let b : Fin (p.n/8) := ⟨j.val/8, block_index p j⟩
  have first : 2*j.val < 2*p.n := by omega
  have next : 2*j.val+1 < 2*p.n := by omega
  have fe : 2*(j.val%8) < 16 := by omega
  have fo : 2*(j.val%8)+1 < 16 := by omega
  have hfirst : (offset p).symm ⟨2*j.val,first⟩ = (b,⟨2*(j.val%8),fe⟩) := by
    apply Prod.ext <;> apply Fin.ext
    · change (2*j.val)/16 = j.val/8; omega
    · change (2*j.val)%16 = 2*(j.val%8); omega
  have hnext : (offset p).symm ⟨2*j.val+1,next⟩ = (b,⟨2*(j.val%8)+1,fo⟩) := by
    apply Prod.ext <;> apply Fin.ext
    · change (2*j.val+1)/16 = j.val/8; omega
    · change (2*j.val+1)%16 = 2*(j.val%8)+1; omega
  simp only [decode, SHAKEMatrix.row, read16, get _ _ fe, get _ _ fo, get _ _ first,
    get _ _ next, join, Equiv.coe_fn_mk, hfirst, hnext]
  rfl

/-- The comparison experiment with independent uniform block replies gives
the same uniform matrix law drawA used in the decision-LWE games. -/
theorem iid_matrix (p : Profile) :
    (PMF.uniformOfFintype (Slots p → Block)).map (decode p) = PKE.drawA p.d p.n := by
  have hrow := Hybrid.inds_map p.n (fun _ => SHAKEMatrix.flat (SHAKEMatrix.Raw p.n))
    (fun _ => SHAKEMatrix.row p)
  simp only [SHAKEMatrix.row_uniform, Hybrid.inds_uniform] at hrow
  have dec : decode p = (fun t i => SHAKEMatrix.row p (t i)) ∘ join p := funext (decode_join p)
  rw [dec]
  have hcomp : (PMF.uniformOfFintype (Slots p → Block)).map ((fun t i => SHAKEMatrix.row p (t i)) ∘ join p) =
      ((PMF.uniformOfFintype (Slots p → Block)).map (join p)).map (fun t i => SHAKEMatrix.row p (t i)) :=
    (PMF.map_comp _ _ _).symm
  have heq : (PMF.uniformOfFintype (Slots p → Block)).map (join p) =
      PMF.uniformOfFintype (Fin p.n → SHAKEMatrix.Raw p.n) := by
    convert SHAKEMatrix.flat_equiv (join p) using 2
  exact hcomp.trans ((congrArg (fun ν => ν.map (fun t i => SHAKEMatrix.row p (t i))) heq).trans hrow)

/-- The mean of a test after pushing forward a uniform finite input. -/
private theorem push_mean {A B : Type} [Fintype A] [Fintype B] [Nonempty A]
    (f : A → B) (U : B → ℝ) :
    (∑ b, (((PMF.uniformOfFintype A).map f) b).toReal * U b) = mean (fun a => U (f a)) := by
  classical
  simp only [PMF.map_apply, tsum_fintype]
  have point (a : A) (b : B) :
      (if b = f a then PMF.uniformOfFintype A a else 0).toReal * U b =
      (if b = f a then (Fintype.card A : ℝ)⁻¹ * U (f a) else 0) := by
    by_cases h : b = f a <;> simp [h,PMF.uniformOfFintype_apply]
  have hs (b : B) := ENNReal.toReal_sum (s:=Finset.univ)
    (f:=fun a : A => if b = f a then PMF.uniformOfFintype A a else 0)
    (fun a _ => by split_ifs <;> simp [PMF.apply_ne_top])
  simp_rw [hs, Finset.sum_mul, point]
  rw [Finset.sum_comm]
  simp [mean, Finset.sum_div, div_eq_mul_inv, mul_comm, Finset.mul_sum]

/-- Full matrix-only bound. At a published uniform key, the IETF ideal-AES
Gen output is compared directly with an independent drawA matrix. The test
can be randomized and can depend on the entire public seed. -/
theorem matrix_only (p : Profile) (method : p.generator = .aes)
    (U : Block → Algebraic.Mat p.d p.n p.n → ℝ)
    (lo : ∀ s m, 0 ≤ U s m) (hi : ∀ s m, U s m ≤ 1) :
    |mean (fun s => mean (fun σ : Equiv.Perm Block => U s (expanded p s σ))) -
      mean (fun s => ∑ m, (PKE.drawA p.d p.n m).toReal * U s m)| ≤
      ((calls p).choose 2 : ℝ)/(2:ℝ)^128 := by
  have h := published p method (fun s m _ => U s m) (fun s m _ => lo s m) (fun s m _ => hi s m)
  have eqn (s : Block) : mean (fun f : Block → Block => U s (expanded p s f)) =
      ∑ m, (PKE.drawA p.d p.n m).toReal * U s m := by
    rw [← iid_matrix p, push_mean (decode p)]
    calc
      _ = mean (fun f : Block → Block => U s (decode p (fun i => f (address p i)))) :=
        congrArg mean (funext fun f => congrArg (U s) (gen_blocks p method s f))
      _ = _ := restrict_mean (address p) (address_injective p) (fun v => U s (decode p v))
  rw [← funext eqn]
  exact h

private theorem cons_mean {A : Type} [Fintype A] {m : ℕ} (T : (Fin (m+1) → A) → ℝ) :
    mean T = mean (fun x : A => mean (fun xs : Fin m → A => T (Fin.cons x xs))) :=
  (DeferredSampling.mean_reindex (Fin.consEquiv (fun _ : Fin (m+1) => A)) T).symm.trans (mean_prod _)

private theorem mean_gap {A : Type} [Fintype A] [Nonempty A] (u v : A → ℝ) (e : ℝ)
    (h : ∀ a, |u a - v a| ≤ e) : |mean u - mean v| ≤ e := by
  rw [mean_sub]
  exact (abs_mean_le _).trans ((mean_le _ _ h).trans_eq (mean_const e))

/-- Independent keys can be replaced one at a time even when the observer
tests the tuple of all key transcripts jointly. -/
private theorem tensor_gap {A B Z : Type} [Fintype A] [Fintype B] [Nonempty A] [Nonempty B]
    (f : A → Z) (g : B → Z) (e : ℝ)
    (one : ∀ T : Z → ℝ, (∀ z, 0 ≤ T z) → (∀ z, T z ≤ 1) →
      |mean (fun a => T (f a)) - mean (fun b => T (g b))| ≤ e)
    (m : ℕ) (T : (Fin m → Z) → ℝ) (lo : ∀ z, 0 ≤ T z) (hi : ∀ z, T z ≤ 1) :
    |mean (fun a : Fin m → A => T (f ∘ a)) - mean (fun b : Fin m → B => T (g ∘ b))| ≤ m*e := by
  induction m with
  | zero =>
    have emp (z : Fin 0 → Z) : z = Fin.elim0 := funext fun i => i.elim0
    simp_rw [emp (f ∘ _), emp (g ∘ _)]
    simp
  | succ m ih =>
    let H := fun z : Z => mean (fun b : Fin m → B => T (Fin.cons z (g ∘ b)))
    have hlo (z : Z) : 0 ≤ H z := (mean_const (X:=Fin m → B) 0).symm.trans_le
      (mean_le _ _ (fun b => lo (Fin.cons z (g ∘ b))))
    have hhi (z : Z) : H z ≤ 1 := (mean_le _ _ (fun b => hi (Fin.cons z (g ∘ b)))).trans_eq (mean_const 1)
    have cp {Y : Type} (v : Y → Z) (y : Y) (ys : Fin m → Y) :
        v ∘ Fin.cons y ys = Fin.cons (v y) (v ∘ ys) := by
      funext i; refine Fin.cases ?_ (fun j => ?_) i <;> simp [Function.comp_def]
    rw [cons_mean, cons_mean (fun b : Fin (m+1) → B => T (g ∘ b))]
    simp_rw [cp]
    calc
      _ ≤ _ := abs_sub_le _ (mean fun a : A => H (f a)) _
      _ ≤ (m:ℝ)*e + e := add_le_add
        (mean_gap _ _ _ (fun a => ih (fun v => T (Fin.cons (f a) v))
          (fun v => lo _) (fun v => hi _))) (one H hlo hhi)
      _ = _ := by push_cast; ring

/-- For m distinct public AES keys, choose an independent ideal permutation
per key. Several users may share a key: owner reuses that key's *same* matrix
and incurs no additional switching loss. Across distinct keys the comparison
uses independent uniform matrices from the decision-LWE games. The public keys
may be supplied to the test. They are chosen independently of their cipher tables. -/
theorem distinct_keys {Users : Type} (p : Profile) (method : p.generator = .aes)
    (m : ℕ) (keys : Fin m ↪ Block) (owner : Users → Fin m)
    (U : (Users → Algebraic.Mat p.d p.n p.n) → ℝ) (lo : ∀ v, 0 ≤ U v) (hi : ∀ v, U v ≤ 1) :
    |mean (fun c : Fin m → Equiv.Perm Block =>
      U (fun u => expanded p (keys (owner u)) (c (owner u)))) -
      mean (fun mats : Fin m → Algebraic.Mat p.d p.n p.n => U (mats ∘ owner))| ≤
      m * (((calls p).choose 2 : ℝ)/(2:ℝ)^128) := by
  let R := Algebraic.Mat p.d p.n p.n
  let eval := fun σ : Equiv.Perm Block => decode p (fun i => σ (address p i))
  have one (T : R → ℝ) (tl : ∀ r, 0 ≤ T r) (th : ∀ r, T r ≤ 1) :
      |mean (fun σ => T (eval σ)) - mean (fun r => T (id r))| ≤
        ((calls p).choose 2 : ℝ)/(2:ℝ)^128 := by
    have sh := counter_switch p (fun v => T (decode p v)) (fun v => tl _) (fun v => th _)
    have r := restrict_mean (address p) (address_injective p) (fun v => T (decode p v))
    have v := push_mean (decode p) T
    rw [iid_matrix] at v
    have mid : mean (fun a => T (decode p a)) = mean T := by
      rw [← v]
      simp only [PKE.drawA, PMF.uniformOfFintype_apply, ENNReal.toReal_inv, ENNReal.toReal_natCast,
        mean, div_eq_mul_inv, Finset.sum_mul]
      apply Finset.sum_congr rfl
      intro b _
      exact mul_comm _ _
    change |mean (fun σ => T (eval σ)) - mean T| ≤ _
    rw [← mid, ← r]
    exact sh.trans (gen_birthday p)
  have h := tensor_gap eval (id : R → R) _ one m (fun t => U (t ∘ owner)) (fun t => lo _) (fun t => hi _)
  have e (c : Fin m → Equiv.Perm Block) : (fun u => expanded p (keys (owner u)) (c (owner u))) =
      (eval ∘ c) ∘ owner := funext fun u => gen_blocks p method _ _
  change |mean (fun c => U _) - _| ≤ _ at h
  simpa only [e, Function.comp_id, Function.id_comp] using h


end
end Frodo.Security.AESMatrix
