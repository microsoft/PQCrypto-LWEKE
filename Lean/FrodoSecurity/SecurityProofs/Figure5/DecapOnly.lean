import SecurityProofs.Figure5.SafeTrace

/-! A one-user participant may obtain the honest challenge, query both G
oracles without restriction, and decapsulate any ciphertext. If its public
F inputs exclude the challenge's serialized ciphertext with every candidate
prekey, its Figure 4 normalized advantage is exactly zero. -/
namespace Frodo.Security.Figure5DecapOnly
open Games OracleComp OracleSpec Figure5Game Figure5DecapExclusion Figure5SafeTrace
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1200000
variable {PK SK C M R D K SS Salt S α : Type}
private abbrev H (D R K SS : Type) := hashSpec D R K SS

/-- The continuation may sample privately, query G₁/G₂, make permitted or
blacklisted decapsulation requests, and query F away from the challenge's
ciphertext. It requests no additional encapsulation. -/
def offCipher (w : Wire PK C M Salt D K S) (ct : C × Salt)
    (p : OracleComp (Source 1 D R K SS C Salt) α) : Prop :=
  p.construct' (fun _ => True) (fun i x _ rest => match i,x,rest with
    | .inl (.inr .F),a,k => (∀ z : K, a ≠ finish w ct (.inl z)) ∧ ∀ v, k v
    | .inr (.inl ()),_,_ => False
    | _,_,k => ∀ v, k v) True

/-- The first game query is the sole challenge. The observer receives the
public key, the full ciphertext and the challenge session key. -/
def first (A : PK → C × Salt → SS → OracleComp (Source 1 D R K SS C Salt) Bool) :
    Attack 1 PK D R K SS C Salt := fun pub => do
  let (ct,z) ← OracleComp.lift (query (spec:=Source 1 D R K SS C Salt) (.inr (.inl ())) (0 : Fin 1))
  A (pub 0) ct z

private theorem coin_lift (d : ProbComp α) (s : Option (List Bool))
    (post : α → Option (List Bool) → Prop) (h : ∀ v, post v s) :
    wp (markOp (D:=D) (R:=R) (K:=K) (SS:=SS)) (liftOriginal (liftM d)) s post := by
  induction d using OracleComp.inductionOn with
  | pure => exact h _
  | failure => trivial
  | query_bind _ _ _ ih => exact fun v => ih v

private theorem avoided (a : List Bool) (p : PublicComp (H D R K SS) α) (h : avoids a p) :
    wp markOp (liftOriginal p) (some a) (fun _ t => t = some a) := by
  induction p using OracleComp.inductionOn with
  | pure => rfl
  | failure => trivial
  | query_bind i x k ih =>
    rcases i with n | (⟨⟩|⟨⟩|⟨⟩)
    · exact fun v => ih v (h v)
    · exact fun v => ih v (h v)
    · exact fun v => ih v (h v)
    · exact ⟨a,rfl,h.1,fun v => ih v (h.2 v)⟩

private theorem lift_bind (p : PublicComp (H D R K SS) α) (f : α → PublicComp (H D R K SS) β) :
    liftOriginal (p >>= f) = (liftOriginal p >>= fun x => liftOriginal (f x)) := simulateQ_bind ..

variable [DecidableEq C] [DecidableEq Salt] [Fintype M] [Nonempty M] [Fintype Salt] [Nonempty Salt]
  [Fintype S] [Nonempty S] [Fintype SS] [Nonempty SS]

private theorem suffix (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S)
    (binding : bindsCiphertext w) (ks : Keys 1 PK SK S D) (ch : C × Salt) (z : K)
    (p : OracleComp (Source 1 D R K SS C Salt) α) (h : Hist 1 1 (C × Salt))
    (logged : ch ∈ h.entries 0) (quiet : offCipher w ch p) :
    wp markOp (markedPlayWith P w (sfoDecAt P w) ks p h) (some (finish w ch (.inl z))) (fun _ _ => True) := by
  induction p using OracleComp.inductionOn with
  | pure => trivial
  | failure => trivial
  | query_bind i x k ih =>
    simp only [markedPlayWith,simulateQ_query_bind,StateT.run_bind,Function.comp_apply]
    rcases i with (n | (⟨⟩|⟨⟩|⟨⟩)) | (⟨⟩ | ⟨⟩)
    · exact fun v => ih v (quiet v)
    · exact fun v => ih v (quiet v)
    · exact fun v => ih v (quiet v)
    · exact ⟨_,rfl,quiet.1 z,fun v => ih v (quiet.2 v)⟩
    · exact False.elim quiet
    · obtain ⟨j,ct⟩ := x
      have H0 : j = 0 := Subsingleton.elim _ _; subst j
      change wp markOp ((liftOriginal (allowedDecaps (saltedFO P w) (fun i => (ks i).2) h 0 ct) >>= fun v => pure (v,h)) >>= _) _ _
      rw [bind_assoc]
      apply bind_wp _ _ _ _ _ (avoided _ _ (literal P w binding _ h 0 ch ct z logged))
      intro v _ eq; subst_vars
      simp only [pure_bind]
      exact ih v (quiet v)

private theorem prepared (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (pk : PK) :
    wp markOp (liftOriginal (prepareEnc (SS:=SS) P w pk)) none
      (fun e t => t = none ∧ ∃ k : K, e.2 = finish w e.1 (.inl k)) := by
  simp only [prepareEnc,lift_bind]
  apply bind_wp _ _ _ _ _ (coin_lift _ none (fun _ t => t = none) (fun _ => rfl))
  rintro m _ rfl
  apply bind_wp _ _ _ _ _ (coin_lift _ none (fun _ t => t = none) (fun _ => rfl))
  rintro s _ rfl
  exact fun d rk => ⟨rfl,rk.2,rfl⟩

private theorem enc_safe (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (pk : PK) :
    wp markOp (markedEnc (SS:=SS) P w pk) none
      (fun e t => ∃ k : K, t = some (finish w e.1 (.inl k))) := by
  unfold markedEnc
  apply bind_wp _ _ _ _ _ (prepared P w pk)
  rintro ⟨ct,a⟩ _ ⟨rfl,k,ha⟩
  exact ⟨rfl,fun _ => ⟨k,congrArg some ha⟩⟩

private theorem keys_safe (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) :
    wp markOp (liftOriginal (drawKeys (saltedFO (SS:=SS) P w).keygen 1)) none (fun _ s => s = none) := by
  simp only [drawKeys,saltedFO,sfoKeyAt,bind_assoc,pure_bind,lift_bind]
  apply bind_wp _ _ _ _ _ (coin_lift _ none (fun _ t => t = none) (fun _ => rfl))
  rintro ⟨pk,sk⟩ _ rfl
  apply bind_wp _ _ _ _ _ (coin_lift _ none (fun _ t => t = none) (fun _ => rfl))
  exact fun _ _ eq _ => eq

private theorem play_safe (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (binding : bindsCiphertext w)
    (ks : Keys 1 PK SK S D) (A : PK → C × Salt → SS → OracleComp (Source 1 D R K SS C Salt) Bool)
    (quiet : ∀ pk ct z, offCipher w ct (A pk ct z)) :
    wp markOp (markedPlayWith P w (sfoDecAt P w) ks (first A (fun i => (ks i).1)) (Hist.empty : Hist 1 1 (C × Salt)))
      none (fun _ _ => True) := by
  simp only [markedPlayWith,first,simulateQ_query_bind,StateT.run_bind,Function.comp_apply]
  erw [simulateQ_query_bind,StateT.run_bind]
  let h : Hist 1 1 (C×Salt) := Hist.empty
  have room : (h.entries 0).length < 1 := Nat.zero_lt_succ 0
  let step : Program D R K SS (((C × Salt) × SS) × Hist 1 1 (C × Salt)) :=
    if r : (h.entries 0).length < 1 then do
      let (ct,z) ← markedEnc P w (ks 0).1
      return ((ct,z),h.record 0 ct r)
    else failure
  change wp markOp (step >>= fun e =>
    markedPlayWith P w (sfoDecAt P w) ks (A (ks 0).1 e.1.1 e.1.2) e.2) none _
  simp only [step,dif_pos room,bind_assoc]
  apply bind_wp _ _ _ _ _ (enc_safe P w (ks 0).1)
  rintro ⟨ct,v⟩ _ ⟨k,rfl⟩
  simp only [pure_bind]
  apply suffix P w binding ks ct k _ (h.record 0 ct room) _ (quiet _ _ _)
  simp

variable [SelectableType D] [SelectableType (R × K)] [SelectableType SS]
  [Fintype D] [Nonempty D] [Fintype (R × K)] [Nonempty (R × K)]

/-- Exact perfect secrecy in the indicated oracle experiment. PKE message
security and decryption correctness are unrestricted. -/
theorem advantage_zero (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (binding : bindsCiphertext w)
    (A : PK → C × Salt → SS → OracleComp (Source 1 D R K SS C Salt) Bool)
    (quiet : ∀ pk ct z, offCipher w ct (A pk ct z))
    (ok : probFailure (runROM (indCCA (saltedFO P w) 1 1 (first A))) = 0) :
    indAdvantage (runROM (indCCA (saltedFO P w) 1 1 (first A))) ok = 0 := by
  have bound := Figure5Game.indCCA_to_overlap P w 1 1 (first A) ok
  have safe : wp markOp (marked P w 1 1 (first A)) none (fun _ _ => True) := by
    unfold marked markedWith
    apply bind_wp _ _ _ _ _ (keys_safe P w)
    rintro ks _ rfl
    apply bind_wp _ _ _ _ (fun _ _ => True) (play_safe P w binding ks A quiet)
    intro _ _ _; trivial
  change _ ≤ (probOutput (UChallenge.touch (Figure5GameStage.labelStage (marked P w 1 1 (first A)))) true).toReal at bound
  exact le_antisymm (bound.trans_eq (by rw [touch_zero _ safe]; rfl)) (by simp only [Games.indAdvantage_eq]; positivity)

end
end Frodo.Security.Figure5DecapOnly

namespace Frodo.Security.Figure5Profile
open Games OracleComp Figure5Game Figure5DecapOnly
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] bytesSampler

/-- At all twelve profiles, a challenge-first observer may use both
derivation oracles and arbitrary decapsulations, provided its public F
queries exclude all final-hash inputs for the challenge ciphertext. -/
theorem decap_off_cipher_zero (p : Profile) (h : Frodo.Ietf.Primitives)
    (A : Pub p → Body p × Salt p → Field p →
      OracleComp (Source 1 (Field p) (Seed p) (Field p) (Field p) (Body p) (Salt p)) Bool)
    (quiet : ∀ pk ct z, offCipher (wire p) ct (A pk ct z))
    (ok : probFailure (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1 (first A))) = 0) :
    indAdvantage (runROM (indCCA (saltedFO (pke p h) (wire p)) 1 1 (first A))) ok = 0 :=
  advantage_zero (pke p h) (wire p) (Figure5DecapExclusion.profile_binds p) A quiet ok

end
end Frodo.Security.Figure5Profile
