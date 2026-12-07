import SecurityProofs.Figure5.ExpansionPrimitives
import SecurityProofs.Figure5.SeededCorrectness
import SecurityProofs.Correctness.HonestBytes

/-! Honest decryption in Figure 5 on two fixed IETF noise buffers. -/
namespace Frodo.Security.Figure5Expansion
open Frodo Frodo.Ietf AdaptiveNoise SampleBudget Figure5Profile
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section

local instance (d : ℕ) : CommRing (Algebraic.Residue d) := Fin.instCommRing (2 ^ d)

open private Figure5Profile.decode_shift from SecurityProofs.Figure5.SeededCorrectness
open private HonestBytes.fold_sum from SecurityProofs.Correctness.HonestBytes

private theorem residue (d : ℕ) (x : ℤ) : (BitVec.ofInt d x).toFin = (x : Algebraic.Residue d) := by
  have cast_val (n : ℕ) [NeZero n] (a : Fin n) : (ZMod.finEquiv n a).val = a.val := by
    cases n with
    | zero => exact (Fin.elim0 a)
    | succ _ => rfl
  apply Fin.ext
  apply Int.ofNat_inj.mp
  rw [← cast_val (2^d) (x : Algebraic.Residue d), map_intCast, ZMod.val_intCast]
  change ((x % (2^d : ℕ)).toNat : ℤ) = _
  exact Int.toNat_of_nonneg (Int.emod_nonneg _ (by positivity))

private theorem reduced (p : Profile) (x : ℤ) :
    (BitVec.ofNat p.d (BitVec.ofInt 16 x).toNat).toFin = (x : Algebraic.Residue p.d) := by
  rw [← residue]
  apply Fin.ext
  change (x % (2^16:ℕ)).toNat % 2^p.d = (x % (2^p.d:ℕ)).toNat
  obtain ⟨l,v,g⟩ := p
  cases l <;> norm_num [KEM.Profile.d] <;> omega

private def keyBuf (p : Profile) {n : ℕ} (buf : Bytes n) : Algebraic.Mat p.d p.n 8 × Algebraic.Mat p.d p.n 8 :=
  (AlgebraicIetf.ofWords (reduceSecret p (SampleMatrix p buf 0 16 8 p.n)),
   AlgebraicIetf.ofWords (SampleMatrix p buf (p.n*8) p.d p.n 8))

private def encBuf (p : Profile) {n : ℕ} (buf : Bytes n) :
    Algebraic.Mat p.d 8 p.n × Algebraic.Mat p.d 8 p.n × Algebraic.Mat p.d 8 8 :=
  (AlgebraicIetf.ofWords (SampleMatrix p buf 0 p.d 8 p.n),
   AlgebraicIetf.ofWords (SampleMatrix p buf (8*p.n) p.d 8 p.n),
   AlgebraicIetf.ofWords (SampleMatrix p buf (2*(8*p.n)) p.d 8 8))

theorem keyNoise_rows (p : Profile) (pr : Primitives) (r : Seed p) :
    (AlgebraicIetf.ops p pr).keyNoise r =
    let k := NoiseOWProfile.table p pr .key r
    (fun i j => (k (keyS i j) : Algebraic.Residue p.d),
     fun i j => (k (keyE i j) : Algebraic.Residue p.d)) := by
  let buf := pr.shake p.xof (tag .key :: octets r) (2*Fintype.card (slots p.n .key))
  have size : 4*(p.n*8) = 2*Fintype.card (slots p.n .key) := by rw [(slot_counts p.n).1]; ring
  have eq : (AlgebraicIetf.ops p pr).keyNoise r = keyBuf p buf :=
    congrArg (fun n => keyBuf p (pr.shake p.xof (tag .key :: octets r) n)) size
  rw [eq]
  apply Prod.ext
  · funext i j
    change (BitVec.ofNat p.d (SampleMatrix p buf 0 16 8 p.n j i).toNat).toFin = _
    rw [← (key_entries p buf i j).1]
    exact reduced _ _
  · funext i j
    change (SampleMatrix p buf (p.n*8) p.d p.n 8 i j).toFin = _
    rw [← (key_entries p buf i j).2]
    exact residue _ _

theorem encNoise_rows (p : Profile) (pr : Primitives) (r : Seed p) :
    (AlgebraicIetf.ops p pr).encNoise r =
    let e := NoiseOWProfile.table p pr .enc r
    (fun i j => (e (encS' i j) : Algebraic.Residue p.d),
     fun i j => (e (encE' i j) : Algebraic.Residue p.d),
     fun i j => (e (encE'' i j) : Algebraic.Residue p.d)) := by
  let buf := pr.shake p.xof (tag .enc :: octets r) (2*Fintype.card (slots p.n .enc))
  have size : 2*(2*(8*p.n)+64) = 2*Fintype.card (slots p.n .enc) := by rw [(slot_counts p.n).2]; ring
  have eq : (AlgebraicIetf.ops p pr).encNoise r = encBuf p buf :=
    congrArg (fun n => encBuf p (pr.shake p.xof (tag .enc :: octets r) n)) size
  rw [eq]
  refine Prod.ext ?_ (Prod.ext ?_ ?_)
  · funext i j
    change (SampleMatrix p buf 0 p.d 8 p.n i j).toFin = _
    rw [← (enc_entries p buf i 0 j).1]
    exact residue _ _
  · funext i j
    change (SampleMatrix p buf (8*p.n) p.d 8 p.n i j).toFin = _
    rw [Nat.mul_comm 8 p.n, ← (enc_entries p buf i 0 j).2.1]
    exact residue _ _
  · funext i j
    let z : Fin p.n := ⟨0,by cases p with | mk l v g => cases l <;> norm_num [KEM.Profile.n]⟩
    change (SampleMatrix p buf (2*(8*p.n)) p.d 8 8 i j).toFin = _
    rw [Nat.mul_comm 8 p.n, ← (enc_entries p buf i j z).2.2]
    exact residue _ _

/-- Appendix B's decryption-error event on the two signed Table 3 rows. -/
def noiseBad (p : Profile) (k : KeySlot p.n → ℤ) (e : EncSlot p.n → ℤ) : Prop :=
  ∃ i j, Decoding.dc (HonestBytes.matrixWidth p) (HonestBytes.symbolBits p)
    ((HonestBytes.combined p k e i j).val : ℤ) ≠ 0


private def residual (p : Profile) (pr : Primitives) (sk se : Seed p) : Algebraic.Mat p.d 8 8 :=
  let k := (AlgebraicIetf.ops p pr).keyNoise sk
  let e := (AlgebraicIetf.ops p pr).encNoise se
  PKECorrectness.combinedNoise k.1 k.2 e.1 e.2.1 e.2.2

private theorem residual_val (p : Profile) (pr : Primitives) (sk se : Seed p) (i j : Fin 8) :
    (residual p pr sk se i j).val =
      (HonestBytes.combined p (NoiseOWProfile.table p pr .key sk) (NoiseOWProfile.table p pr .enc se) i j).val := by
  rw [residual,keyNoise_rows,encNoise_rows]
  let k := NoiseOWProfile.table p pr .key sk
  let e := NoiseOWProfile.table p pr .enc se
  change (Fin.foldl p.n (fun z h => z + (e (encS' i h) : Algebraic.Residue p.d) * (k (keyE h j):Algebraic.Residue p.d)) 0 +
    (e (encE'' i j):Algebraic.Residue p.d) -
    Fin.foldl p.n (fun z h => z + (e (encE' i h):Algebraic.Residue p.d) * (k (keyS h j):Algebraic.Residue p.d)) 0).val = _
  rw [HonestBytes.fold_sum,HonestBytes.fold_sum]
  exact congrArg (fun d => (HonestBytes.noise (fun h => (k h : Fin (2^d)))
    (fun h => (e h : Fin (2^d))) i j).val) (SamplerLaw.width_eq p).symm

private theorem outside (p : Profile) (n : Fin (2^p.d)) :
    (¬ ((n.val : ℤ) + 2^(p.d-p.b-1)) % (2^p.d : ℤ) < 2^(p.d-p.b)) ↔
      Decoding.dc p.d p.b (n.val : ℤ) ≠ 0 := by
  have bd : p.b ≤ p.d := by cases p with | mk l v g => cases l <;> norm_num [KEM.Profile.b,KEM.Profile.d]
  rw [Decoding.bad_residue bd]
  have bound := n.isLt
  obtain ⟨l,v,g⟩ := p
  cases l <;> norm_num [KEM.Profile.d,KEM.Profile.b,Decoding.stride] at bound ⊢ <;>
    norm_cast <;> omega

/-- For any fixed SHAKE and AES interpretation, key-generation matrix seed,
key noise seed, encryption seed and byte message, the byte decoder fails
exactly on Appendix B's event in the two genuine expansion rows. -/
theorem failure_iff (p : Profile) (pr : Primitives) (a : Bytes 16) (sk se : Seed p) (m : Field p) :
    let keys := Algebraic.pkeKeygen (AlgebraicIetf.ops p pr) a sk
    (pke p pr).decrypt keys.2 ((pke p pr).encrypt keys.1 m se) ≠ m ↔
      noiseBad p (NoiseOWProfile.table p pr .key sk) (NoiseOWProfile.table p pr .enc se) := by
  let o := AlgebraicIetf.ops p pr
  let ks := Algebraic.pkeKeygen o a sk
  change Algebraic.decrypt o ks.2 (Algebraic.encrypt o ks.1 m se) ≠ m ↔ _
  dsimp only [ks]
  erw [PKECorrectness.decrypt_eq_decode_noise o a sk se m]
  let n := residual p pr sk se
  have reorder : (AlgebraicIetf.ops p pr).encode m + n = n + (AlgebraicIetf.ops p pr).encode m := by
    funext i j
    exact add_comm ((AlgebraicIetf.ops p pr).encode m i j) (n i j)
  change (AlgebraicIetf.ops p pr).decode ((AlgebraicIetf.ops p pr).encode m + n) ≠ m ↔ _
  rw [reorder]
  change (¬ (AlgebraicIetf.ops p pr).decode (n + (AlgebraicIetf.ops p pr).encode m) = m) ↔ _
  erw [Figure5Profile.decode_shift p pr n m]
  rw [not_forall]
  simp_rw [outside]
  have same (i j) : Decoding.dc p.d p.b ((n i j).val : ℤ) ≠ 0 ↔
      Decoding.dc (HonestBytes.matrixWidth p) (HonestBytes.symbolBits p)
       ((HonestBytes.combined p (NoiseOWProfile.table p pr .key sk) (NoiseOWProfile.table p pr .enc se) i j).val : ℤ) ≠ 0 := by
    rw [show (n i j).val = _ from residual_val p pr sk se i j]
    obtain ⟨l,v,g⟩ := p
    cases l <;> rfl
  constructor
  · rintro ⟨c,bad⟩
    exact ⟨_,_,(same _ _).mp bad⟩
  · rintro ⟨i,j,bad⟩
    refine ⟨cellIndex i j,?_⟩
    have row : cellRow (cellIndex i j) = i := by apply Fin.ext; change (8*i.val+j.val)/8 = _; omega
    have col : cellCol (cellIndex i j) = j := by apply Fin.ext; change (8*i.val+j.val)%8 = _; omega
    rw [row,col]
    exact (same i j).mpr bad

/-- The same event at the packed public-key and ciphertext interface. -/
theorem ietf_failure_iff (p : Profile) (pr : Primitives) (a : Bytes 16) (sk se : Seed p) (m : Field p) :
    let keys := Ietf.pkeKeygen p pr a sk
    let pk : Ietf.Public p := ⟨a,Ietf.Pack p keys.1⟩
    Ietf.decrypt keys.2 (Ietf.encrypt pr pk m se) ≠ m ↔
      noiseBad p (NoiseOWProfile.table p pr .key sk) (NoiseOWProfile.table p pr .enc se) := by
  let keys := Ietf.pkeKeygen p pr a sk
  let pk : Ietf.Public p := ⟨a,Ietf.Pack p keys.1⟩
  have eq := AlgebraicIetf.pkeKeygen_refines p pr a sk
  have pub := congrArg Prod.fst eq
  have sec := congrArg Prod.snd eq
  change AlgebraicIetf.publicOf p pk = _ at pub
  change AlgebraicIetf.ofWords (reduceSecret p keys.2) = _ at sec
  change Ietf.decrypt keys.2 (Ietf.encrypt pr pk m se) ≠ m ↔ _
  rw [AlgebraicIetf.decrypt_refines p pr,AlgebraicIetf.encrypt_refines,sec,pub]
  exact failure_iff p pr a sk se m

/-- A frozen ideal byte table uses the actual 0x5F and 0x96 SHAKE inputs.
The equivalence holds when the two seed strings are equal. -/
theorem table_failure_iff (p : Profile) (base : Primitives) (T : Table p) (a : Bytes 16)
    (sk se : Seed p) (m : Field p) :
    let pr := primitives p base T
    let keys := Algebraic.pkeKeygen (AlgebraicIetf.ops p pr) a sk
    (pke p pr).decrypt keys.2 ((pke p pr).encrypt keys.1 m se) ≠ m ↔
      noiseBad p (readSlots p .key (T .key sk)) (readSlots p .enc (T .enc se)) := by
  simpa only [sampled_table] using failure_iff p (primitives p base T) a sk se m

end
end Frodo.Security.Figure5Expansion
