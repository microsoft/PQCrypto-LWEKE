import Std

/-! # FrodoKEM over ℤ/(2^d)ℤ

Algorithms 5–10 of Glabush et al. (2025). All matrices contain ring
elements, and both small matrix dimensions are 8. The paper samples the
key-generation and encapsulation coins uniformly. Here they are explicit
arguments, so each algorithm is specified for every choice of coins. -/
namespace Frodo.Algebraic

abbrev Residue (d : Nat) := Fin (2^d)

namespace Residue

/-- Additive inverse in the residue ring. -/
instance : Neg (Residue d) := ⟨fun a => 0 - a⟩

end Residue

def Mat (d rows cols : Nat) := Fin rows → Fin cols → Residue d

namespace Mat

instance : DecidableEq (Mat d r c) := fun A B =>
  decidable_of_iff
    ((List.finRange r).all (fun i => (List.finRange c).all (fun j => decide (A i j = B i j))) = true)
    (by
      simp only [List.all_eq_true, List.mem_finRange, true_implies, decide_eq_true_eq]
      exact ⟨fun h => funext fun i => funext (h i), fun h i j => congrFun (congrFun h i) j⟩)

instance : Add (Mat d r c) := ⟨fun A B i j => A i j + B i j⟩
instance : Sub (Mat d r c) := ⟨fun A B i j => A i j - B i j⟩

/-- The (i,j) entry of A B is the sum of the products Aᵢₖ Bₖⱼ. -/
instance : HMul (Mat d r n) (Mat d n c) (Mat d r c) where
  hMul A B i j := Fin.foldl n (fun s k => s + A i k * B k j) 0

end Mat

/-- The domains of the seed, message and key variables in the paper. -/
structure Domains where
  SeedA : Type
  MasterSeed : Type
  NoiseSeed : Type
  Message : Type
  Salt : Type
  Key : Type
  Digest : Type

structure Public (d n : Nat) (T : Domains) where
  seedA : T.SeedA
  B : Mat d n 8

structure Body (d n : Nat) where
  B' : Mat d 8 n
  C : Mat d 8 8
  deriving DecidableEq

structure Cipher (d n : Nat) (T : Domains) where
  body : Body d n
  salt : T.Salt

structure Secret (d n : Nat) (T : Domains) where
  fallback : T.Key
  pk : Public d n T
  S : Mat d n 8
  digest : T.Digest

/-- The two noise expansions return (S, E) and (S′, E′, E″). The KEM hashes
the public key with `hashPK`, derives a noise seed and intermediate key with
`derive`, and binds the selected key to the ciphertext with `finish`. -/
structure Ops (d n : Nat) (T : Domains) where
  matrixSeed : T.MasterSeed → T.SeedA
  gen : T.SeedA → Mat d n n
  keyNoise : T.NoiseSeed → Mat d n 8 × Mat d n 8
  encNoise : T.NoiseSeed → Mat d 8 n × Mat d 8 n × Mat d 8 8
  encode : T.Message → Mat d 8 8
  decode : Mat d 8 8 → T.Message
  hashPK : Public d n T → T.Digest
  derive : T.Digest → T.Message → T.Salt → T.NoiseSeed × T.Key
  finish : Cipher d n T → T.Key → T.Key

variable {d n : Nat} {T : Domains} (ops : Ops d n T)

/-- FrodoPKE generates B = AS + E. -/
def pkeKeygen (seedA : T.SeedA) (r : T.NoiseSeed) : Public d n T × Mat d n 8 :=
  let (S, E) := ops.keyNoise r
  let A := ops.gen seedA
  (⟨seedA, A * S + E⟩, S)

/-- FrodoPKE encrypts a message using fresh noise derived from r. -/
def encrypt (pk : Public d n T) (μ : T.Message) (r : T.NoiseSeed) : Body d n :=
  let (S', E', E'') := ops.encNoise r
  let A := ops.gen pk.seedA
  ⟨S' * A + E', S' * pk.B + E'' + ops.encode μ⟩

def decrypt (S : Mat d n 8) (c : Body d n) : T.Message :=
  ops.decode (c.C - c.B' * S)

/-- FrodoKEM key generation with coins (s, r, z). -/
def keygen (s : T.Key) (r : T.NoiseSeed) (z : T.MasterSeed) : Public d n T × Secret d n T :=
  let (pk, S) := pkeKeygen ops (ops.matrixSeed z) r
  (pk, ⟨s, pk, S, ops.hashPK pk⟩)

/-- FrodoKEM encapsulation with coins (μ, salt). -/
def encaps (pk : Public d n T) (μ : T.Message) (salt : T.Salt) : Cipher d n T × T.Key :=
  let (r, k) := ops.derive (ops.hashPK pk) μ salt
  let ct := ⟨encrypt ops pk μ r, salt⟩
  (ct, ops.finish ct k)

/-- Implicit rejection binds the selected key to the received ciphertext. -/
def decaps (sk : Secret d n T) (ct : Cipher d n T) : T.Key :=
  let μ := decrypt ops sk.S ct.body
  let (r, k) := ops.derive sk.digest μ ct.salt
  let selected := if encrypt ops sk.pk μ r = ct.body then k else sk.fallback
  ops.finish ct selected

end Frodo.Algebraic
