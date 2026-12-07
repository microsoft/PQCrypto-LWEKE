import SecurityProofs.Shared.AdaptiveNoise
import SecurityProofs.Shared.NoiseTapeGame

/-! FrodoPKE for Figures 6 and 7, with the two noise expansions supplied as
typed tables. Public matrix generation, the packed public key, message encoding,
and decryption are the IETF operations. -/
namespace Frodo.Security.NoiseOWProfile
open Frodo Frodo.Ietf AdaptiveNoise SampleBudget OracleComp
open scoped Classical ENNReal
noncomputable section
abbrev ASeed := Bytes 16
abbrev PK (p : KEM.Profile) := Ietf.Public p
abbrev SK (p : KEM.Profile) := Ietf.Matrix 16 8 p.n
abbrev CT (p : KEM.Profile) := Ietf.Matrix p.d 8 p.n × Ietf.Matrix p.d 8 8
abbrev Msg (p : KEM.Profile) := Bytes p.secBytes
abbrev Seed (p : KEM.Profile) := Bytes p.seedSEBytes
abbrev Salt (p : KEM.Profile) := Bytes p.saltBytes
abbrev Tables (p : KEM.Profile) := (d : Domain) → Seed p → slots p.n d → ℤ
instance bytesFinite (n : ℕ) : Fintype (Bytes n) := Fintype.ofEquiv _ (SeededEncryption.bytesEquiv n)
instance keyFinite (p : KEM.Profile) : Fintype (PK p) := Fintype.ofEquiv (ASeed × Bytes (p.packedBytes p.n 8))
  ⟨fun x => ⟨x.1,x.2⟩,fun k => (k.seedA,k.b),fun _ => rfl,fun _ => rfl⟩

def key (p : KEM.Profile) (h : Primitives) (a : ASeed) (t : slots p.n .key → ℤ) : PK p × SK p :=
  let st := fun i j => BitVec.ofInt 16 (t (keyS j i))
  let e := fun i j => BitVec.ofInt p.d (t (keyE i j))
  (⟨a,Pack p (add (mul (Gen p h a) (reduceSecret p st)) e)⟩,st)

def enc (p : KEM.Profile) (h : Primitives) (pk : PK p) (m : Msg p) (t : slots p.n .enc → ℤ) : CT p :=
  let s := fun i j => BitVec.ofInt p.d (t (encS' i j))
  let e := fun i j => BitVec.ofInt p.d (t (encE' i j))
  let e2 := fun i j => BitVec.ofInt p.d (t (encE'' i j))
  (add (mul s (Gen p h pk.seedA)) e,add (add (mul s (Unpack p p.n 8 pk.b)) e2) (Encode p m))

def dec (p : KEM.Profile) (sk : SK p) (ct : CT p) : Option (Msg p) :=
  some (Decode p (sub ct.2 (mul ct.1 (reduceSecret p sk))))

def coins (p : KEM.Profile) (h : Primitives) : ProbComp (ASeed × Seed p) := do
  let z ← Games.uniform ASeed
  let r ← Games.uniform (Seed p)
  return (h.shake p.xof (octets z) 16,r)

def table (p : KEM.Profile) (h : Primitives) : Tables p :=
  fun d seed => readSlots p d (h.shake p.xof (tag d :: octets seed) _)

/-- Frozen noise expansions turn FrodoPKE into the deterministic-encryption
base scheme used by the generic Figure 6 game. -/
def model (p : KEM.Profile) (h : Primitives) : NoiseTape.Model p ASeed (PK p) (SK p) (CT p) (Msg p) :=
  ⟨coins p h,key p h,enc p h,dec p⟩

abbrev base (p : KEM.Profile) (h : Primitives) (T : Tables p) := NoiseTape.base (model p h) T

private def fromKeyBuffer (p : KEM.Profile) (h : Primitives) (a : ASeed) {n : ℕ} (buf : Bytes n) : PK p × SK p :=
  let st := SampleMatrix p buf 0 16 8 p.n
  let e := SampleMatrix p buf (p.n*8) p.d p.n 8
  (⟨a,Pack p (add (mul (Gen p h a) (reduceSecret p st)) e)⟩,st)

private def fromEncBuffer (p : KEM.Profile) (h : Primitives) (pk : PK p) (m : Msg p) {n : ℕ} (buf : Bytes n) : CT p :=
  let s := SampleMatrix p buf 0 p.d 8 p.n
  let e := SampleMatrix p buf (8*p.n) p.d 8 p.n
  let e2 := SampleMatrix p buf (2*(8*p.n)) p.d 8 8
  (add (mul s (Gen p h pk.seedA)) e,add (add (mul s (Unpack p p.n 8 pk.b)) e2) (Encode p m))

theorem key_from_buffer (p : KEM.Profile) (h : Primitives) (a : ASeed)
    (buf : Bytes (2*Fintype.card (slots p.n .key))) :
    key p h a (readSlots p .key buf) = fromKeyBuffer p h a buf := by
  have s := funext (fun (i : Fin 8) => funext (fun j => (key_entries p buf j i).1))
  have e := funext (fun (i : Fin p.n) => funext (fun j => (key_entries p buf i j).2))
  simp only [key,fromKeyBuffer,s,e]

theorem enc_from_buffer (p : KEM.Profile) (h : Primitives) (pk : PK p) (m : Msg p)
    (buf : Bytes (2*Fintype.card (slots p.n .enc))) :
    enc p h pk m (readSlots p .enc buf) = fromEncBuffer p h pk m buf := by
  have t : Fin p.n := ⟨0,by rcases p with ⟨l,v,g⟩; cases l <;> norm_num [KEM.Profile.n]⟩
  have s := funext (fun (i : Fin 8) => funext (fun j => (enc_entries p buf i 0 j).1))
  have e := funext (fun (i : Fin 8) => funext (fun j => (enc_entries p buf i 0 j).2.1))
  have e2 := funext (fun (i : Fin 8) => funext (fun j => (enc_entries p buf i j t).2.2))
  simp only [enc,fromEncBuffer,s,e,e2,Nat.mul_comm p.n 8]

/-- For the IETF SHAKE table the generated key includes exactly the public
bytes and the transposed 16-bit secret of the byte-level FrodoPKE algorithm. -/
theorem key_ietf (p : KEM.Profile) (h : Primitives) (a : ASeed) (r : Seed p) :
    key p h a (table p h .key r) =
      let (b,st) := Ietf.pkeKeygen p h a r
      ((⟨a,Pack p b⟩ : PK p),st) := by
  rw [table,key_from_buffer]
  have width : 2 * Fintype.card (slots p.n .key) = 4*(p.n*8) := by rw [(slot_counts p.n).1]; ring
  exact congrArg (fun n => fromKeyBuffer p h a (h.shake p.xof (0x5f :: octets r) n)) width

theorem enc_ietf (p : KEM.Profile) (h : Primitives) (pk : PK p) (m : Msg p) (r : Seed p) :
    enc p h pk m (table p h .enc r) = Ietf.encryptMatrices h pk m r := by
  rw [table,enc_from_buffer]
  have width : 2 * Fintype.card (slots p.n .enc) = 2*(2*(8*p.n)+64) := by rw [(slot_counts p.n).2]; ring
  exact congrArg (fun n => fromEncBuffer p h pk m (h.shake p.xof (0x96 :: octets r) n)) width

theorem coins_total (p : KEM.Profile) (h : Primitives) : probFailure (coins p h) = 0 := by
  unfold coins
  rw [probFailure_bind_eq_tsum]
  simp only [Games.uniform, probFailure_uniformSelectFinset, Finset.univ_nonempty, ↓reduceIte,
    zero_add, probFailure_bind_eq_tsum, probFailure_pure, mul_zero, tsum_zero]

end
end Frodo.Security.NoiseOWProfile
