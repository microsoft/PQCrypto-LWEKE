import SecurityProofs.Quantum.ExtractSelected
import SecurityProofs.Quantum.ExtractDecaps
import SecurityProofs.Quantum.ExtractableFrodoFailure

/-! One Figure 5 reply following a coherent recording of the extractor's
least matching address. Both procedures retain exactly the same record and
database registers. The final shared key is written into a fresh register. -/
namespace Frodo.Security.QuantumDecapInstrument
open Frodo Figure5Profile QuantumExtract QuantumPuncture
open Figure5Public (addr)
open Figure5DecapExclusion (finish)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option maxHeartbeats 600000
set_option linter.unusedSectionVars false
variable {X Z Y K : Type} [LinearOrder X] [Fintype X] [Fintype Z] [Fintype Y] [Nonempty Y] [Fintype K]

/-- The live input register ranges over a finite set of distinct wire
addresses and contains every candidate re-encryption address of this request. -/
structure Request (p : Profile) (X : Type) where
  pk : Pub p
  sk : Algebraic.Mat p.d p.n 8
  digest : Field p
  fallback : Field p
  ct : Body p × Salt p
  input : X → List Bool
  injective : Function.Injective input
  atMessage : Field p → X
  wire_at : ∀ m, input (atMessage m) = addr (wire p) m ct.2 digest
  hashF : List Bool → Field p

/-- All fixed-length serialized G₂ inputs for this profile. -/
def wireRequest (p : Profile) (pk : Pub p) (sk : Algebraic.Mat p.d p.n 8)
    (digest fallback : Field p) (ct : Body p × Salt p) (hashF : List Bool → Field p) :
    Request p (Field p × Field p × Salt p) where
  pk := pk
  sk := sk
  digest := digest
  fallback := fallback
  ct := ct
  input x := addr (wire p) x.2.1 x.2.2 x.1
  injective := Figure5Wire.derivation_address_inj p
  atMessage m := (digest,m,ct.2)
  wire_at _ := rfl
  hashF := hashF

abbrev DB (X Y : Type) := X → Option Y

def decode (r : Request p X) (x : X) : Option (Field p) :=
  parseSlice p r.digest r.ct.2 (r.input x)

theorem decode_at (r : Request p X) (m : Field p) : decode r (r.atMessage m) = some m := by
  rw [decode,r.wire_at]
  exact parseSlice_valid p r.digest r.ct.2 m

theorem at_decode (r : Request p X) {m : Field p} {x : X} (h : decode r x = some m) :
    r.atMessage m = x := by
  apply r.injective
  rw [r.wire_at]
  unfold decode parseSlice at h
  split at h
  next ok => exact Option.some.inj h ▸ ok.choose_spec
  next => contradiction

def targetFiber (pr : Ietf.Primitives) (r : Request p X) :=
  decapFiber (K:=Field p) (pke p pr) r.pk r.ct.1 (decode r)
def secretAddress (pr : Ietf.Primitives) (r : Request p X) :=
  r.atMessage ((pke p pr).decrypt r.sk r.ct.1)
def fallbackKey (r : Request p X) := r.hashF (finish (wire p) r.ct (.inr r.fallback))
def replyAt (pr : Ietf.Primitives) (r : Request p X) (x : X) (o : Option (G2Answer p)) : Field p :=
  match o with
  | some y => if y ∈ targetFiber pr r x then r.hashF (finish (wire p) r.ct (.inl y.2)) else fallbackKey r
  | none => fallbackKey r

def transcript (r : Request p X) (db : DB X (G2Answer p))
    (H : Games.Tables (Field p) (Seed p) (Field p) (Field p)) : QuantumExtractDecaps.Transcript p X :=
  ⟨⟨r.pk,r.digest,r.fallback,r.ct,r.input,db⟩,r.sk,H⟩

def realReply (pr : Ietf.Primitives) (r : Request p X) (h : DB X (G2Answer p)) :=
  replyAt pr r (secretAddress pr r) (h (secretAddress pr r))
def simulatedReply (pr : Ietf.Primitives) (r : Request p X) (t : Option X) (h : DB X (G2Answer p)) :=
  t.elim (fallbackKey r) (fun x => replyAt pr r x (h x))

theorem real_fixed (pr : Ietf.Primitives) (r : Request p X) (db : DB X (G2Answer p))
    (H : Games.Tables (Field p) (Seed p) (Field p) (Field p)) (F : H.F = r.hashF) :
    Games.fixedTable H (Games.sfoDecAt (pke p pr) (wire p) (r.sk,r.pk,r.fallback,r.digest) r.ct) =
      pure (realReply pr r (fun x => some (H.G₂ (r.input x)))) := by
  apply (QuantumExtractDecaps.real_fixed pr (transcript r db H)).trans
  apply congrArg pure
  simp only [realReply,secretAddress,replyAt,targetFiber,decapFiber,decode_at,Option.elim_some,
    Finset.mem_filter,Finset.mem_univ,true_and,r.wire_at,QuantumExtractDecaps.realKey,
    QuantumExtractDecaps.realSuffix,QuantumExtractDecaps.plaintext,QuantumExtractDecaps.passes,
    transcript,fallbackKey,F]
  by_cases h : r.ct.1 = (pke p pr).encrypt r.pk ((pke p pr).decrypt r.sk r.ct.1)
      (H.G₂ (addr (wire p) ((pke p pr).decrypt r.sk r.ct.1) r.ct.2 r.digest)).1
  · erw [if_pos h, if_pos h.symm]
  · erw [if_neg h, if_neg (Ne.symm h)]

theorem sim_fixed (pr : Ietf.Primitives) (r : Request p X) (db : DB X (G2Answer p))
    (H : Games.Tables (Field p) (Seed p) (Field p) (Field p)) (F : H.F = r.hashF) :
    Games.fixedTable H (QuantumExtractDecaps.simulated pr (transcript r db H).toPublic) =
      pure (simulatedReply pr r (extraction (targetFiber pr r) db) (fun x => some (H.G₂ (r.input x)))) := by
  apply (QuantumExtractDecaps.sim_fixed pr (transcript r db H)).trans
  apply congrArg pure
  change H.F (finish (wire p) r.ct (QuantumExtractDecaps.simSuffix pr (transcript r db H))) = _
  rw [F]
  unfold QuantumExtractDecaps.simSuffix
  have picked : QuantumExtractDecaps.picked pr (transcript r db H).toPublic = extraction (targetFiber pr r) db := rfl
  rw [picked]
  cases e : extraction (targetFiber pr r) db with
  | none => rfl
  | some x =>
    have decoded : QuantumExtractDecaps.parse (transcript r db H).toPublic x = decode r x := rfl
    simp only [decoded]
    cases em : decode r x with
    | none => simp [simulatedReply,replyAt,targetFiber,decapFiber,em,fallbackKey,transcript]
    | some m =>
      simp only [simulatedReply,replyAt,targetFiber,decapFiber,em,Option.elim_some,Finset.mem_filter,
        Finset.mem_univ,true_and,fallbackKey]
      split <;> split <;> first | rfl | (exfalso; apply ‹¬ _›; exact Eq.symm ‹_ = _›)

/-- An orthogonal record in a fresh output register, before switching the
entire database to its ordinary-table basis. The request can depend on any
visible history z. -/
def recordBranch (S : Z → X → Finset Y) (v : Amplitudes X Y Z) (t : Option X) : Amplitudes X Y Z :=
  fun db z => if extraction (S z) db = t then v db z else 0

def decompressed (S : Z → X → Finset Y) (v : Amplitudes X Y Z) (t : Option X) : Amplitudes X Y Z :=
  basisChange (Finset.univ : Finset X).toList (recordBranch S v t)

abbrev Registers (X Y Z K : Type) := Z × Option X × DB X Y × K

def writeKey (w : Option X → Amplitudes X Y Z) (reply : Z → Option X → DB X Y → K) :
    State (Registers X Y Z K) :=
  (WithLp.equiv 2 _).symm fun ⟨z,t,h,k⟩ => if k=reply z t h then w t h z else 0

def spectralMass (w : Option X → Amplitudes X Y Z) (bad : Z → Option X → DB X Y → Prop) :=
  ∑ z, ∑ t, ∑ h, if bad z t h then ‖w t h z‖^2 else 0

private theorem key_distance (a : ℂ) (r s : K) :
    (∑ k : K, ‖(if k=r then a else 0)-(if k=s then a else 0)‖^2) =
      if r≠s then 2*‖a‖^2 else 0 := by
  by_cases same : r=s
  · simp [same]
  · have single (k : K) : ‖(if k=r then a else 0)-(if k=s then a else 0)‖^2 =
        (if k=r then ‖a‖^2 else 0)+(if k=s then ‖a‖^2 else 0) := by
      by_cases hr : k=r <;> by_cases hs : k=s <;> simp_all
    simp [single,same,two_mul,Finset.sum_add_distrib]

/-- Exact Hilbert-space distance, before tracing out the record or
database. Disagreement is evaluated with the actual amplitudes, retaining
phase coherence from every ordinary query made before this operation. -/
theorem write_distance (w : Option X → Amplitudes X Y Z) (r s : Z → Option X → DB X Y → K) :
    ‖writeKey w r - writeKey w s‖^2 = 2*spectralMass w (fun z t h => r z t h ≠ s z t h) := by
  rw [PiLp.norm_sq_eq_of_L2 (fun _ : Registers X Y Z K => ℂ),Fintype.sum_prod_type]
  unfold spectralMass
  rw [Finset.mul_sum]
  apply Finset.sum_congr rfl; intro z _
  rw [Fintype.sum_prod_type,Finset.mul_sum]
  apply Finset.sum_congr rfl; intro t _
  rw [Fintype.sum_prod_type,Finset.mul_sum]
  apply Finset.sum_congr rfl; intro h _
  change (∑ k : K, ‖(if k=r z t h then w t h z else 0)-(if k=s z t h then w t h z else 0)‖^2) = _
  rw [key_distance]
  split <;> simp_all

theorem spectral_total (S : Z → X → Finset Y) (v : Amplitudes X Y Z) :
    spectralMass (decompressed S v) (fun _ _ _ => True) = bornWeight v := by
  unfold spectralMass bornWeight
  apply Finset.sum_congr rfl; intro z _
  simp only [if_true,decompressed,marginal]
  rw [Finset.sum_comm]
  apply Finset.sum_congr rfl; intro db _
  simp [recordBranch,apply_ite]

def missing (pr : Ietf.Primitives) (r : Request p X) (t : Option X) (h : DB X (G2Answer p)) : Prop :=
  t = none ∧ inFiber (targetFiber pr r (secretAddress pr r)) (h (secretAddress pr r))
def stale (pr : Ietf.Primitives) (r : Request p X) (t : Option X) (h : DB X (G2Answer p)) : Prop :=
  ∃ x, t = some x ∧ ¬inFiber (targetFiber pr r x) (h x)
def wrong (pr : Ietf.Primitives) (r : Request p X) (t : Option X) (h : DB X (G2Answer p)) : Prop :=
  ∃ x m y, t = some x ∧ decode r x = some m ∧ h x = some y ∧
    (pke p pr).encrypt r.pk m y.1 = r.ct.1 ∧ (pke p pr).decrypt r.sk ((pke p pr).encrypt r.pk m y.1) ≠ m

theorem reply_agreement (pr : Ietf.Primitives) (r : Request p X) (t : Option X) (h : DB X (G2Answer p))
    (hm : ¬missing pr r t h) (hs : ¬stale pr r t h) (hf : ¬wrong pr r t h) :
    realReply pr r h = simulatedReply pr r t h := by
  cases t with
  | none =>
    have no : ¬inFiber (targetFiber pr r (secretAddress pr r)) (h (secretAddress pr r)) := fun e => hm ⟨rfl,e⟩
    cases e : h (secretAddress pr r) with
    | none => simp [realReply,simulatedReply,replyAt,e]
    | some y =>
      have ne : y ∉ targetFiber pr r (secretAddress pr r) := by simpa [e,inFiber] using no
      simp [realReply,simulatedReply,replyAt,e,ne]
  | some x =>
    have yes : inFiber (targetFiber pr r x) (h x) := by_contra fun no => hs ⟨x,rfl,no⟩
    cases e : h x with
    | none => simp [inFiber,e] at yes
    | some y =>
      cases em : decode r x with
      | none => simp [inFiber,targetFiber,decapFiber,e,em] at yes
      | some m =>
        have enc : (pke p pr).encrypt r.pk m y.1 = r.ct.1 := by simpa [inFiber,targetFiber,decapFiber,e,em] using yes
        have dec : (pke p pr).decrypt r.sk ((pke p pr).encrypt r.pk m y.1) = m :=
          by_contra fun ne => hf ⟨x,m,y,rfl,em,e,enc,ne⟩
        have ax : secretAddress pr r = x := by rw [secretAddress,←enc,dec,at_decode r em]
        simp only [realReply,simulatedReply,Option.elim_some,ax]

def realState (pr : Ietf.Primitives) (r : Z → Request p X) (v : Amplitudes X (G2Answer p) Z) :=
  writeKey (decompressed (fun z => targetFiber pr (r z)) v) (fun z _ h => realReply pr (r z) h)

def simState (pr : Ietf.Primitives) (r : Z → Request p X) (v : Amplitudes X (G2Answer p) Z) :=
  writeKey (decompressed (fun z => targetFiber pr (r z)) v) (fun z t h => simulatedReply pr (r z) t h)

theorem recorded_distance (pr : Ietf.Primitives) (r : Z → Request p X) (v : Amplitudes X (G2Answer p) Z) :
    let w := decompressed (fun z => targetFiber pr (r z)) v
    ‖realState pr r v - simState pr r v‖^2 ≤
      2*(spectralMass w (fun z => missing pr (r z)) + spectralMass w (fun z => stale pr (r z)) +
        spectralMass w (fun z => wrong pr (r z))) := by
  intro w
  rw [realState,simState,write_distance]
  apply mul_le_mul_of_nonneg_left _ (by norm_num)
  unfold spectralMass
  simp only [←Finset.sum_add_distrib]
  apply Finset.sum_le_sum; intro z _
  apply Finset.sum_le_sum; intro t _
  apply Finset.sum_le_sum; intro h _
  by_cases eq : realReply pr (r z) h = simulatedReply pr (r z) t h
  · rw [if_neg (not_not_intro eq)]
    exact add_nonneg (add_nonneg (ite_nonneg (sq_nonneg _) le_rfl) (ite_nonneg (sq_nonneg _) le_rfl)) (ite_nonneg (sq_nonneg _) le_rfl)
  · have bad := not_and_or.mp (show ¬ (¬missing pr (r z) t h ∧ ¬stale pr (r z) t h ∧ ¬wrong pr (r z) t h) from
      fun ⟨a,b,c⟩ => eq (reply_agreement pr (r z) t h a b c))
    simp only [ne_eq,eq,not_false_eq_true,if_true]
    dsimp [w]
    by_cases a : missing pr (r z) t h <;> by_cases b : stale pr (r z) t h <;>
      by_cases c : wrong pr (r z) t h <;> simp_all

end
end Frodo.Security.QuantumDecapInstrument
