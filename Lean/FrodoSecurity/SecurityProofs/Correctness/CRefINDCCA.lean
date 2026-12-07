import CRefIetfRefinement
import SecurityProofs.Figure5.Profile
import SecurityProofs.AppendixC.STBaseIND

/-! Concrete FIPS byte-level IND-CCA for the extracted scalar reference
callers. A successful external entropy call receives the bytes sampled by
the game. Status, output names and byte lengths are checked before an output
is delivered to the next operation or the adversary. -/
namespace Frodo.Security.CRefINDCCA
open Frodo Ietf Games OracleComp OracleSpec
open Frodo.KEM (Profile)
open Frodo.KEM.Caller (HelperStep ByteValuation ReplayResult)
open Frodo.KEM.Caller.Heap
open scoped Classical
noncomputable section

abbrev PK (p : Profile) := Bytes p.pkBytes
abbrev SK (p : Profile) := Bytes p.skBytes
abbrev CT (p : Profile) := Bytes p.ctBytes
abbrev SS (p : Profile) := Bytes p.secBytes

private def typed (n : ℕ) (xs : List UInt8) : Option (Bytes n) :=
  if h : xs.length = n then some ⟨xs.toArray,by simpa using h⟩ else none

private theorem typed_octets {n : ℕ} (v : Bytes n) : typed n (octets v) = some v := by
  rcases v with ⟨v,h⟩
  simp [typed,octets,h]

private def pairOut (l r : String) (m n : ℕ) (status : ℕ) (outputs : List (String × List UInt8)) :
    Option (Bytes m × Bytes n) :=
  match status,outputs with
  | 0,[(k,x),(j,y)] => if k=l ∧ j=r then do return (← typed m x, ← typed n y) else none
  | _,_ => none

private def oneOut (n : ℕ) (status : ℕ) (outputs : List (String × List UInt8)) : Option (Bytes n) :=
  match status,outputs with
  | 0,[("ss",v)] => typed n v
  | _,_ => none

structure Harness (σ : Type) where
  fallback : HelperStep σ
  initial : σ
  buffers : ByteValuation

def keypair (p : Profile) (h : Harness σ) (r : KeyCoins p) : Option (PK p × SK p) :=
  let run := execute (sourceProgram p .keygen)
    (referenceHelpers p (fixedDraw ((r.s.append r.seedSE).append r.z) h.fallback)) h.initial h.buffers
  pairOut "pk" "sk" _ _ run.status run.outputs

def encaps (p : Profile) (h : Harness σ) (pk : PK p) (r : EncCoins p) : Option (CT p × SS p) :=
  let run := execute (sourceProgram p .encaps)
    (referenceHelpers p (fixedDraw (r.u.append r.salt) h.fallback)) h.initial (withBytes h.buffers "pk" pk)
  pairOut "ct" "ss" _ _ run.status run.outputs

def decaps (p : Profile) (h : Harness σ) (sk : SK p) (ct : CT p) : Option (SS p) :=
  let run := execute (sourceProgram p .decaps) (referenceHelpers p h.fallback) h.initial
    (withBytes (withBytes h.buffers "sk" sk) "ct" ct)
  oneOut _ run.status run.outputs

theorem keypair_eq (p : Profile) (h : Harness σ) (r : KeyCoins p) :
    keypair p h r = some (Ietf.KeyGen p Ietf.concrete r) := by
  obtain ⟨status,outputs⟩ := CRefIetfRefinement.keygen p h.fallback h.initial h.buffers r
  unfold keypair
  dsimp only
  rw [status,outputs]
  simp only [pairOut,typed_octets,eq_self,and_self,if_true]
  rfl

theorem encaps_eq (p : Profile) (h : Harness σ) (pk : PK p) (r : EncCoins p) :
    encaps p h pk r = some (Ietf.Encapsulate p Ietf.concrete pk r) := by
  obtain ⟨status,outputs⟩ := CRefIetfRefinement.encaps p h.fallback h.initial h.buffers pk r
  unfold encaps
  dsimp only
  rw [status,outputs]
  simp only [pairOut,typed_octets,eq_self,and_self,if_true]
  rfl

theorem decaps_eq (p : Profile) (h : Harness σ) (sk : SK p) (ct : CT p) :
    decaps p h sk ct = some (Ietf.Decapsulate p Ietf.concrete ct sk) := by
  obtain ⟨status,outputs⟩ := CRefIetfRefinement.decaps p h.fallback h.initial h.buffers sk ct
  unfold decaps
  dsimp only
  rw [status,outputs]
  exact typed_octets _

/-- Private byte tapes for the two operations that invoke randombytes.
They can also be replayed with any caller-supplied laws. -/
structure Tapes (p : Profile) where
  keys : ProbComp (KeyCoins p)
  enc : ProbComp (EncCoins p)

def uniformTapes (p : Profile) : Tapes p where
  keys := do return ⟨← uniform (Bytes p.secBytes), ← uniform (Bytes p.seedSEBytes), ← uniform (Bytes 16)⟩
  enc := do return ⟨← uniform (Bytes p.secBytes), ← uniform (Bytes p.saltBytes)⟩

variable {I : Type} (H : OracleSpec I)

def extracted (p : Profile) (h : Harness σ) (t : Tapes p) : Games.KEM H (PK p) (SK p) (CT p) (SS p) where
  keygen := do let r ← liftM t.keys; fromOptional (keypair p h r)
  encaps pk := do let r ← liftM t.enc; fromOptional (encaps p h pk r)
  decaps sk ct := fromOptional (decaps p h sk ct)

def standard (p : Profile) (t : Tapes p) : Games.KEM H (PK p) (SK p) (CT p) (SS p) where
  keygen := do let r ← liftM t.keys; return Ietf.KeyGen p Ietf.concrete r
  encaps pk := do let r ← liftM t.enc; return Ietf.Encapsulate p Ietf.concrete pk r
  decaps sk ct := pure (Ietf.Decapsulate p Ietf.concrete ct sk)

theorem scheme_eq (p : Profile) (h : Harness σ) (t : Tapes p) : extracted H p h t = standard H p t := by
  simp only [extracted,standard,keypair_eq,encaps_eq,decaps_eq,fromOptional,Option.getM_some]

abbrev Attacker (p : Profile) (users : ℕ) :=
  (Fin users → PK p) → OracleComp (PublicOracles H ++ₒ ccaSpec users (CT p) (SS p)) Bool

/-- Equality of the entire public-oracle program before any interpretation
of auxiliary adversary queries. All users, challenge limits, repeated
queries, same-user refusals and adversary aborts are included. -/
theorem indCCA_eq (p : Profile) (h : Harness σ) (t : Tapes p) (users cap : ℕ) (A : Attacker H p users) :
    indCCA (extracted H p h t) users cap A = indCCA (standard H p t) users cap A := by
  rw [scheme_eq]

/-- Full winning/losing/abort distribution for the fixed FIPS primitives
with independent uniform successful draws. The auxiliary Unit oracle has
one possible answer; the adversary receives only public keys and byte-level
challenge or decapsulation responses. -/
theorem concrete_law (p : Profile) (h : Harness σ) (users cap : ℕ) (A : Attacker STBaseIND.Trivial p users) :
    (evalDist (runROM (indCCA (extracted STBaseIND.Trivial p h (uniformTapes p)) users cap A))).run =
      (evalDist (runROM (indCCA (standard STBaseIND.Trivial p (uniformTapes p)) users cap A))).run := by
  rw [indCCA_eq]

end
end Frodo.Security.CRefINDCCA
