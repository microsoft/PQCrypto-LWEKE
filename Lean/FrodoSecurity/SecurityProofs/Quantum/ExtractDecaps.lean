import SecurityProofs.Quantum.ExtractFrodo
import SecurityProofs.Figure5.DecapPatch

/-! Figure 5 decapsulation after obtaining a measured compressed-database
record. Verification always reads the actual G₂ table again. The fallback
output and the valid prekey both pass through the Figure 5 F interface. -/
namespace Frodo.Security.QuantumExtractDecaps
open Games OracleComp Figure5Profile QuantumExtract
open Figure5Public (addr)
open Figure5DecapExclusion (finish)
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section
variable {X : Type} [Fintype X] [LinearOrder X]
set_option linter.unusedSectionVars false

structure Public (p : Profile) (X : Type) where
  pk : Pub p
  digest : Field p
  fallback : Field p
  ct : Body p × Salt p
  input : X → List Bool
  db : X → Option (Seed p × Field p)

structure Transcript (p : Profile) (X : Type) extends Public p X where
  sk : Frodo.Algebraic.Mat p.d p.n 8
  H : Tables (Field p) (Seed p) (Field p) (Field p)

def parse (u : Public p X) (x : X) := parseSlice p u.digest u.ct.2 (u.input x)

def picked (pr : Frodo.Ietf.Primitives) (u : Public p X) : Option X :=
  extraction (decapFiber (pke p pr) u.pk u.ct.1 (parse u)) u.db

private theorem first_mem (s : Finset X) (x : X) (h : first s = some x) : x ∈ s := by
  unfold first at h
  split at h
  next ok => exact Option.some.inj h ▸ s.min'_mem ok
  next => contradiction

/-- An extracted address parses and its stored response really encrypts the
decoded message to the target body. Stored and reread responses may differ. -/
theorem recorded (pr : Frodo.Ietf.Primitives) (u : Public p X) (x : X) (h : picked pr u = some x) :
    ∃ m y, parse u x = some m ∧ u.db x = some y ∧ (pke p pr).encrypt u.pk m y.1 = u.ct.1 := by
  have inside := (Finset.mem_filter.mp (first_mem _ x h)).2
  cases ey : u.db x with
  | none => simp [ey,inFiber] at inside
  | some y =>
    cases em : parse u x with
    | none => simp [decapFiber,inFiber,em,ey] at inside
    | some m => exact ⟨m,y,rfl,rfl,by simpa [decapFiber,inFiber,em,ey] using inside⟩

theorem address_of_parse (u : Public p X) {x : X} {m : Field p} (h : parse u x = some m) :
    u.input x = addr (wire p) m u.ct.2 u.digest := by
  unfold parse parseSlice at h
  split at h
  next ok => exact (Option.some.inj h ▸ ok.choose_spec).symm
  next => contradiction

def passes (pr : Frodo.Ietf.Primitives) (t : Transcript p X) (m : Field p) (a : List Bool) : Prop :=
  t.ct.1 = (pke p pr).encrypt t.pk m (t.H.G₂ a).1

def plaintext (pr : Frodo.Ietf.Primitives) (t : Transcript p X) := (pke p pr).decrypt t.sk t.ct.1

def realSuffix (pr : Frodo.Ietf.Primitives) (t : Transcript p X) : Field p ⊕ Field p :=
  let m := plaintext pr t
  let a := addr (wire p) m t.ct.2 t.digest
  if passes pr t m a then .inl (t.H.G₂ a).2 else .inr t.fallback

def simSuffix (pr : Frodo.Ietf.Primitives) (t : Transcript p X) : Field p ⊕ Field p :=
  match picked pr t.toPublic with
  | none => .inr t.fallback
  | some x => match parse t.toPublic x with
    | none => .inr t.fallback
    | some m => if passes pr t m (t.input x) then .inl (t.H.G₂ (t.input x)).2 else .inr t.fallback

def missed (pr : Frodo.Ietf.Primitives) (t : Transcript p X) : Prop :=
  picked pr t.toPublic = none ∧ passes pr t (plaintext pr t) (addr (wire p) (plaintext pr t) t.ct.2 t.digest)

def stale (pr : Frodo.Ietf.Primitives) (t : Transcript p X) : Prop :=
  ∃ x m, picked pr t.toPublic = some x ∧ parse t.toPublic x = some m ∧ ¬passes pr t m (t.input x)

def failure (pr : Frodo.Ietf.Primitives) (t : Transcript p X) : Prop :=
  ∃ x m, picked pr t.toPublic = some x ∧ parse t.toPublic x = some m ∧
    passes pr t m (t.input x) ∧ plaintext pr t ≠ m

theorem suffix_eq (pr : Frodo.Ietf.Primitives) (t : Transcript p X)
    (hm : ¬missed pr t) (hs : ¬stale pr t) (hf : ¬failure pr t) :
    realSuffix pr t = simSuffix pr t := by
  cases h : picked pr t.toPublic with
  | none =>
    have no := fun acc => hm ⟨h,acc⟩
    simp only [realSuffix,simSuffix,h,if_neg no]
  | some x =>
    obtain ⟨m,y,em,_,_⟩ := recorded pr t.toPublic x h
    have valid : passes pr t m (t.input x) := by_contra fun ne => hs ⟨x,m,h,em,ne⟩
    have same : plaintext pr t = m := by_contra fun ne => hf ⟨x,m,h,em,valid,ne⟩
    have ea := address_of_parse t.toPublic em
    simp only [realSuffix,simSuffix,h,em,same,←ea,if_pos valid]

/-- Simulator operation from public data and the measured database. It
rereads the complete G₂ answer so the F input uses the current prekey. -/
def simulated (pr : Frodo.Ietf.Primitives) (u : Public p X) :
    PublicComp (hashSpec (Field p) (Seed p) (Field p) (Field p)) (Field p) := do
  let suffix : Field p ⊕ Field p ← match picked pr u with
    | none => pure (.inr u.fallback)
    | some x => match parse u x with
      | none => pure (.inr u.fallback)
      | some m => do
        let y ← hquery .G₂ (u.input x)
        pure (if u.ct.1 = (pke p pr).encrypt u.pk m y.1 then Sum.inl y.2 else Sum.inr u.fallback)
  hquery .F (finish (wire p) u.ct suffix)

def realKey (pr : Frodo.Ietf.Primitives) (t : Transcript p X) :=
  t.H.F (finish (wire p) t.ct (realSuffix pr t))

def simKey (pr : Frodo.Ietf.Primitives) (t : Transcript p X) :=
  t.H.F (finish (wire p) t.ct (simSuffix pr t))

open private Figure5DecapPatch.chosen Figure5DecapPatch.dec_fixed from SecurityProofs.Figure5.DecapPatch

theorem real_fixed (pr : Frodo.Ietf.Primitives) (t : Transcript p X) :
    fixedTable t.H (sfoDecAt (pke p pr) (wire p) (t.sk,t.pk,t.fallback,t.digest) t.ct) = pure (realKey pr t) :=
by
  rw [Figure5DecapPatch.dec_fixed]
  simp only [Figure5DecapPatch.chosen,realKey,realSuffix,plaintext,passes]
  apply congrArg (fun suffix => pure (t.H.F (finish (wire p) t.ct suffix)))
  have sameIte (q : Prop) (d₁ d₂ : Decidable q) (u v : Field p ⊕ Field p) :
      @ite _ q d₁ u v = @ite _ q d₂ u v :=
    congrArg (fun d => @ite _ q d u v) (Subsingleton.elim d₁ d₂)
  apply sameIte

theorem sim_fixed (pr : Frodo.Ietf.Primitives) (t : Transcript p X) :
    fixedTable t.H (simulated pr t.toPublic) = pure (simKey pr t) := by
  unfold simulated simKey simSuffix
  cases h : picked pr t.toPublic with
  | none => simpa only [pure_bind] using Games.fixed_f t.H _
  | some x =>
    cases e : parse t.toPublic x with
    | none => simp only [e,pure_bind]; exact Games.fixed_f t.H _
    | some m =>
      simp only [e,pure_bind,fixed_bind,fixed_pure,passes]
      rw [Games.fixed_g2 t.H (t.input x), pure_bind]
      by_cases v : t.ct.1 = (pke p pr).encrypt t.pk m (t.H.G₂ (t.input x)).1 <;>
        simp only [v,if_true,if_false] <;> exact Games.fixed_f t.H _

theorem fixed_eq (pr : Frodo.Ietf.Primitives) (t : Transcript p X)
    (hm : ¬missed pr t) (hs : ¬stale pr t) (hf : ¬failure pr t) :
    fixedTable t.H (sfoDecAt (pke p pr) (wire p) (t.sk,t.pk,t.fallback,t.digest) t.ct) =
      fixedTable t.H (simulated pr t.toPublic) := by
  rw [real_fixed,sim_fixed,realKey,simKey,suffix_eq pr t hm hs hf]

/-- Challenge ciphertexts receive the game-level refusal. A permissible
malformed ciphertext still receives the implicit-rejection hash. -/
theorem guarded (pr : Frodo.Ietf.Primitives) (t : Transcript p X) (h : Hist 1 n (Body p × Salt p))
    (safe : t.ct ∉ h.entries 0 → ¬missed pr t ∧ ¬stale pr t ∧ ¬failure pr t) :
    fixedTable t.H (allowedDecaps (saltedFO (pke p pr) (wire p))
      (fun _ : Fin 1 => (t.sk,t.pk,t.fallback,t.digest)) h 0 t.ct) =
    fixedTable t.H (if t.ct ∈ h.entries 0 then pure none else some <$> simulated pr t.toPublic) := by
  by_cases banned : t.ct ∈ h.entries 0
  · simp only [allowedDecaps,if_pos banned]
  · obtain ⟨hm,hs,hf⟩ := safe banned
    simp only [allowedDecaps,if_neg banned,fixed_map]
    exact congrArg (fun v => some <$> v) (fixed_eq pr t hm hs hf)

/-- Event mass for any common discrete measured transcript. -/
def event {I : Type} (μ : PMF I) (P : I → Prop) : ℝ≥0∞ :=
  ∑' i, if P i then μ i else 0

theorem disagreement {I : Type} (μ : PMF I) (pr : Frodo.Ietf.Primitives) (t : I → Transcript p X) :
    event μ (fun i => realKey pr (t i) ≠ simKey pr (t i)) ≤
      event μ (fun i => missed pr (t i)) + event μ (fun i => stale pr (t i)) + event μ (fun i => failure pr (t i)) := by
  unfold event
  rw [←ENNReal.tsum_add,←ENNReal.tsum_add]
  apply ENNReal.tsum_le_tsum
  intro i
  by_cases m : missed pr (t i) <;> by_cases s : stale pr (t i) <;> by_cases f : failure pr (t i)
  all_goals try simp [m,s,f]
  all_goals try split
  all_goals try positivity
  all_goals simp_all [realKey,simKey,suffix_eq pr (t i)]


theorem event_eq {I : Type} (μ : PMF I) (P : I → Prop) :
    event μ P = (μ.map (fun i => decide (P i))) true := by
  rw [event,PMF.map_apply]
  apply tsum_congr
  intro i
  by_cases h : P i <;> simp [h]

/-- Any transcript-dependent decision on the returned shared secret
inherits the same one-sided acceptance-probability bound. -/
theorem decision {I : Type} (μ : PMF I) (pr : Frodo.Ietf.Primitives) (t : I → Transcript p X)
    (accept : I → Field p → Prop) :
    event μ (fun i => accept i (realKey pr (t i))) ≤
      event μ (fun i => accept i (simKey pr (t i))) +
      (event μ (fun i => missed pr (t i)) + event μ (fun i => stale pr (t i)) + event μ (fun i => failure pr (t i))) := by
  apply le_trans _ (add_le_add_right (disagreement μ pr t) _)
  unfold event
  rw [←ENNReal.tsum_add]
  apply ENNReal.tsum_le_tsum
  intro i
  by_cases eq : realKey pr (t i) = simKey pr (t i)
  · simp [eq]
  · by_cases a : accept i (realKey pr (t i)) <;> by_cases b : accept i (simKey pr (t i)) <;> simp [eq,a,b]

end
end Frodo.Security.QuantumExtractDecaps
