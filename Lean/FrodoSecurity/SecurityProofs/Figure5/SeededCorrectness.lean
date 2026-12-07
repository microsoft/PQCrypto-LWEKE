import SecurityProofs.Figure5.CipherAtomProfile

/-! Message independence of the decryption-failure event for the seeded
FrodoPKE of each profile, including ties and reduction modulo q. -/
namespace Frodo.Security.Figure5Profile
open Frodo Frodo.Ietf OracleComp Games
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
attribute [local instance] finitePub finiteSK bytesSampler

private theorem supported (p : Profile) : Encoding.supported p.d p.b := by
  obtain ⟨l,v,g⟩ := p
  cases l <;> simp [Encoding.supported,KEM.Profile.d,KEM.Profile.b]

private theorem cell (p : Profile) (n : Algebraic.Residue p.d) (v : BitVec p.b) :
    (BitVec.ofFin (n + (ec p v).toFin)).toNat =
      Encoding.perturb p.d p.b v.toNat n.val := by
  change (n.val + Encoding.encode p.d p.b v.toNat % 2^p.d) % 2^p.d = _
  rw [Nat.add_mod_mod, Nat.add_comm]
  rw [Encoding.perturb, Int.ofNat_eq_coe, ← Int.natCast_add, ← show ((2^p.d : ℕ) : ℤ) = 2^p.d from by simp,
    ← Int.natCast_emod, Int.toNat_natCast]

private theorem decode_shift (p : Profile) (pr : Primitives)
    (n : Algebraic.Mat p.d 8 8) (m : Field p) :
    (AlgebraicIetf.ops p pr).decode (n + (AlgebraicIetf.ops p pr).encode m) = m ↔
      ∀ c : Fin 64, (((n (cellRow c) (cellCol c)).val : ℤ) +
        2^(p.d-p.b-1)) % (2^p.d : ℤ) < 2^(p.d-p.b) := by
  let words := fun (c : Fin 64) => BitVec.ofNat p.b (Encoding.decode p.d p.b
    (Encoding.perturb p.d p.b (messageChunk p m c).toNat (n (cellRow c) (cellCol c)).val))
  have idx (c : Fin 64) : cellIndex (cellRow c) (cellCol c) = c :=
    Fin.ext (Nat.div_add_mod c.val 8)
  have entry (c : Fin 64) :
      dc p (AlgebraicIetf.toWords (n + (AlgebraicIetf.ops p pr).encode m)
        (cellRow c) (cellCol c)) = words c := by
    change BitVec.ofNat _ (Encoding.decode _ _
      (BitVec.ofFin (_ + (ec p (messageChunk p m (cellIndex (cellRow c) (cellCol c)))).toFin)).toNat) = _
    rw [idx,cell]
  change (Vector.ofFn fun i => UInt8.ofBitVec (Encoding.messageBytes p.b _ i)) = m ↔ _
  simp_rw [entry]
  have rest := Encoding.message_decode_iff (supported p) (fun i => (m.get i).toBitVec)
    (fun c => ((n (cellRow c) (cellCol c)).val : ℤ))
  change Encoding.messageBytes p.b words = _ ↔ _ at rest
  rw [← rest]
  constructor
  · intro eq
    simpa [Vector.get] using! congrArg (fun v : Field p => fun i => (v.get i).toBitVec) eq
  · intro eq
    apply Vector.ext
    intro i hi
    have e := congrFun eq ⟨i,hi⟩
    simpa [Vector.get] using! congrArg UInt8.ofBitVec e

/-- For fixed encryption coins and any public and secret key, success for one
message is equivalent to success for every other byte message. -/
theorem seeded_success_iff (p : Profile) (pr : Primitives) (pk : Pub p)
    (sk : Algebraic.Mat p.d p.n 8) (r : Seed p) (m m' : Field p) :
    (pke p pr).decrypt sk ((pke p pr).encrypt pk m r) = m ↔
      (pke p pr).decrypt sk ((pke p pr).encrypt pk m' r) = m' := by
  let o := AlgebraicIetf.ops p pr
  let noise := o.encNoise r
  let v := noise.1 * pk.B + noise.2.2
  let u := (noise.1 * o.gen pk.seedA + noise.2.1) * sk
  have regroup (x : Field p) : v + o.encode x - u = (v - u) + o.encode x := by
    funext i j
    exact add_sub_right_comm (v i j) (o.encode x i j) (u i j)
  change o.decode (v + o.encode m - u) = m ↔ o.decode (v + o.encode m' - u) = m'
  rw [regroup,regroup]
  exact (decode_shift p pr (v-u) m).trans (decode_shift p pr (v-u) m').symm

private theorem worst_zero (p : Profile) (pr : Primitives)
    (keys : Pub p × Algebraic.Mat p.d p.n 8) (choice : DecidableEq (Field p)) :
    CorrectnessBudget.worstMessage (@AdaptivePCO.loss _ _ _ _ _ choice (STU.ofFrodo (pke p pr)) (PMF.uniformOfFintype (Seed p))) keys =
      @AdaptivePCO.loss _ _ _ _ _ choice (STU.ofFrodo (pke p pr)) (PMF.uniformOfFintype (Seed p))
        keys (zeroMessage p) := by
  unfold CorrectnessBudget.worstMessage
  apply le_antisymm
  · apply Finset.sup_le
    intro m _
    apply le_of_eq
    apply tsum_congr
    intro r
    have h := seeded_success_iff p pr keys.1 keys.2 r m (zeroMessage p)
    simp only [STU.ofFrodo,STU.Base.enc,STU.Base.dec,Option.some.injEq]
    by_cases good : (pke p pr).decrypt keys.2 ((pke p pr).encrypt keys.1 m r) = m
    · simp [good,h.mp good]
    · simp [good,mt h.mpr good]
  · exact Finset.le_sup (f:=@AdaptivePCO.loss _ _ _ _ _ choice (STU.ofFrodo (pke p pr)) (PMF.uniformOfFintype (Seed p)) keys) (Finset.mem_univ (zeroMessage p))

/-- Definition 8's maximum over messages is attained at the all-zero byte
string for each individual keypair. -/
theorem seeded_keyRisk_eq_zeroMessage (p : Profile) (pr : Primitives)
    (keys : Pub p × Algebraic.Mat p.d p.n 8) :
    Figure5SimCorrect.keyRisk (pke p pr) keys =
      AdaptivePCO.loss (STU.ofFrodo (pke p pr)) (PMF.uniformOfFintype (Seed p))
        keys (zeroMessage p) := by
  unfold Figure5SimCorrect.keyRisk
  rw [worst_zero]
  exact congrArg (fun dec => @AdaptivePCO.loss _ _ _ _ _ dec (STU.ofFrodo (pke p pr))
    (PMF.uniformOfFintype (Seed p)) keys (zeroMessage p)) (Subsingleton.elim _ _)

/-- The executable failure experiment uses honest key generation and a new
uniform encryption seed, both with the chosen concrete primitive functions. -/
def zeroFailureGame (p : Profile) (pr : Primitives) : ProbComp Bool := do
  let keys ← (pke p pr).keygen
  let r ← Games.uniform (Seed p)
  let m := zeroMessage p
  return decide ((pke p pr).decrypt keys.2 ((pke p pr).encrypt keys.1 m r) ≠ m)

theorem seededFailure_eq_zeroFailureGame (p : Profile) (pr : Primitives) :
    seededFailure p pr = (probOutput (zeroFailureGame p pr) true).toReal := by
  unfold seededFailure
  apply congrArg ENNReal.toReal
  unfold STSecret.oneKeyFailure CorrectnessBudget.mean zeroFailureGame
  rw [probOutput_bind_eq_tsum,tsum_fintype]
  apply Finset.sum_congr rfl
  intro keys _
  rw [worst_zero]
  simp only [STSecret.keyLaw,PMF.ofFintype_apply,STU.ofFrodo]
  apply congrArg (probOutput (pke p pr).keygen keys * ·)
  rw [probOutput_bind_eq_tsum]
  apply tsum_congr
  intro r
  by_cases good : (pke p pr).decrypt keys.2 ((pke p pr).encrypt keys.1 (zeroMessage p) r) = zeroMessage p <;>
    simp [good,STU.ofFrodo,STU.Base.enc,STU.Base.dec,Games.uniform,PMF.uniformOfFintype_apply]


end
end Frodo.Security.Figure5Profile
