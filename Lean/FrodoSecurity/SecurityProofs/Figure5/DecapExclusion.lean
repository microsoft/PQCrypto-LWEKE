import SecurityProofs.Figure5.Profile

/-! A final-hash query made by same-user decapsulation after a challenge
cannot replay that challenge's final-hash address at any Frodo profile. -/
namespace Frodo.Security.Figure5DecapExclusion
open Games OracleSpec OracleComp
open scoped Classical
noncomputable section

variable {PK SK C M Salt D R K S SS α : Type}
abbrev Bits := List Bool

/-- Every F query on every possible continuation avoids the specified address. -/
def avoids (address : Bits) (a : PublicComp (hashSpec D R K SS) α) : Prop :=
  a.construct' (fun _ => True) (fun i x _ next => match i,x,next with
    | .inl _,_,k => ∀ y, k y
    | .inr .G₁,_,k => ∀ y, k y
    | .inr .G₂,_,k => ∀ y, k y
    | .inr .F,x,k => x ≠ address ∧ ∀ y, k y) True

def finish (w : Wire PK C M Salt D K S) (ct : C × Salt) (suffix : K ⊕ S) : Bits :=
  w.ct ct.1 ++ w.salt ct.2 ++ suffix.elim w.key w.fallback

/-- Address equality with an encapsulation hash determines the complete
ciphertext, whether the decapsulator accepts or uses its fallback. -/
def bindsCiphertext (w : Wire PK C M Salt D K S) : Prop :=
  ∀ (ct challenge : C × Salt) (s : K ⊕ S) (k : K),
    finish w ct s = finish w challenge (.inl k) → ct = challenge

theorem profile_binds (p : Frodo.KEM.Profile) : bindsCiphertext (Figure5Profile.wire p) := by
  rintro ⟨c,s⟩ ⟨c',s'⟩ tail k eq
  cases tail with
  | inl v =>
    have h := Figure5Wire.finish_address_inj p (a₁:=(c,s,v)) (a₂:=(c',s',k)) eq
    exact congrArg (fun z => (z.1,z.2.1)) h
  | inr v =>
    have h := Figure5Wire.finish_address_inj p (a₁:=(c,s,v)) (a₂:=(c',s',k)) eq
    exact congrArg (fun z => (z.1,z.2.1)) h

theorem retained (h : Hist u cap α) {challenge : α} (i j : Fin u) (ct : α) (room)
    (logged : challenge ∈ h.entries j) : challenge ∈ (h.record i ct room).entries j := by
  by_cases eq : j = i
  · subst j; simp [logged]
  · simpa only [Hist.record_other _ _ _ _ _ eq] using logged

variable [DecidableEq C] [DecidableEq Salt] [Fintype M] [Nonempty M] [Fintype Salt] [Nonempty Salt]
  [Fintype S] [Nonempty S]

/-- The literal Figure 5 program avoids the logged challenge in *both*
decapsulation hash calls, for every G₂ reply and both F replies. The
Figure 4 refusal case performs no queries. -/
theorem literal (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (binding : bindsCiphertext w)
    (sec : Fin u → SK × PK × S × D) (h : Hist u cap (C × Salt)) (j : Fin u)
    (challenge ct : C × Salt) (k : K) (logged : challenge ∈ h.entries j) :
    avoids (finish w challenge (.inl k)) (allowedDecaps (saltedFO (SS:=SS) P w) sec h j ct) := by
  unfold allowedDecaps
  split
  next => trivial
  next permitted =>
    obtain ⟨c,s⟩ := ct
    obtain ⟨sk,pk,fb,dig⟩ := sec j
    change ∀ rk : R × K, (_ ≠ _ ∧ ∀ _ : SS, _ ≠ _ ∧ ∀ _ : SS, True)
    intro rk
    refine ⟨fun eq => permitted ((binding (c,s) challenge (.inl rk.2) k eq).symm ▸ logged), ?_⟩
    intro _
    exact ⟨fun eq => permitted ((binding (c,s) challenge (.inr fb) k eq).symm ▸ logged), fun _ => trivial⟩

/-- The selected-address program used in the stopped overlap bound also
avoids the logged address on every path, including a rejected ciphertext. -/
theorem selected (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (binding : bindsCiphertext w)
    (sec : Fin u → SK × PK × S × D) (h : Hist u cap (C × Salt)) (j : Fin u)
    (challenge ct : C × Salt) (k : K) (logged : challenge ∈ h.entries j) :
    avoids (finish w challenge (.inl k)) (allowedDecaps
      (Figure5Game.withDecap (SS:=SS) P w (Figure5GameSelected.selectedDec P w)) sec h j ct) := by
  unfold allowedDecaps
  split
  next => trivial
  next permitted =>
    obtain ⟨c,s⟩ := ct
    obtain ⟨sk,pk,fb,dig⟩ := sec j
    change ∀ rk : R × K,
      (w.ct c ++ w.salt s ++ (if c = P.encrypt pk (P.decrypt sk c) rk.1 then w.key rk.2 else w.fallback fb)
        ≠ finish w challenge (.inl k)) ∧ ∀ _ : SS, True
    intro rk
    refine ⟨?_,fun _ => trivial⟩
    split
    · exact fun eq => permitted ((binding (c,s) challenge (.inl rk.2) k eq).symm ▸ logged)
    · exact fun eq => permitted ((binding (c,s) challenge (.inr fb) k eq).symm ▸ logged)

/-- Same-user post-challenge exclusion for both implementations, using the
actual public-key scheme and the complete ciphertext serialization of each
IETF profile. Membership covers any number of intervening challenges. -/
theorem profile (p : Frodo.KEM.Profile) (pr : Frodo.Ietf.Primitives)
    (sec : Fin u → Frodo.Algebraic.Mat p.d p.n 8 × Figure5Profile.Pub p × Figure5Profile.Field p × Figure5Profile.Field p)
    (h : Hist u cap (Figure5Profile.Body p × Figure5Profile.Salt p)) (j : Fin u)
    (challenge ct : Figure5Profile.Body p × Figure5Profile.Salt p) (k : Figure5Profile.Field p)
    (logged : challenge ∈ h.entries j) :
    let P := Figure5Profile.pke p pr
    let w := Figure5Profile.wire p
    let address := finish w challenge (.inl k)
    avoids address (allowedDecaps (saltedFO (SS:=Figure5Profile.Field p) P w) sec h j ct) ∧
      avoids address (allowedDecaps (Figure5Game.withDecap (SS:=Figure5Profile.Field p) P w
        (Figure5GameSelected.selectedDec P w)) sec h j ct) :=
  ⟨literal _ _ (profile_binds p) sec h j challenge ct k logged,
    selected _ _ (profile_binds p) sec h j challenge ct k logged⟩

end
end Frodo.Security.Figure5DecapExclusion
