import SecurityProofs.AppendixC.UEmbedPrivate

/-! Pointwise interpretation of a private-table simulation commutes with
recording an adaptive transcript, for any log and any public-read callback
that commutes with the same interpretation. -/
namespace Frodo.Security.UEmbedPrivate
open Games OracleComp OracleSpec UAfterChallengeST UKeySeparation UChallengeGame USimulation
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false

variable {PK SK M S C R K α L Y : Type}
  [DecidableEq C] [DecidableEq S] [DecidableEq M] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
  [SelectableType K]

theorem eager_recordWith (P : STU.Base PK SK C M R) (j : Fin u) (ks : Keys u PK SK M)
    (T : UEmbedSolver.Rows M C S K)
    (get : Address M C S → OracleComp (Extra M S C R K) K)
    (get' : Address M C S → OracleComp (Short M S C R) K)
    (know : ∀ a, eager T (get a) = get' a)
    (secret : C × S → OracleComp (Extra M S C R K) K)
    (secret' : C × S → OracleComp (Short M S C R) K)
    (hid : ∀ ct, eager T (secret ct) = secret' ct)
    (readPub : Address M C S → L → (K → L → OracleComp (Extra M S C R K) Y) → OracleComp (Extra M S C R K) Y)
    (readPub' : Address M C S → L → (K → L → OracleComp (Short M S C R) Y) → OracleComp (Short M S C R) Y)
    (pub : ∀ a l k k', (∀ y l', eager T (k y l') = k' y l') → eager T (readPub a l k) = readPub' a l k')
    (close : Hist u cap (C × S) → L → Y)
    (A : OracleComp (Source u M S C R K) α) (h : Hist u cap (C × S)) (xs : L) :
    eager T (UEmbedSolver.recordWith P j ks (fun {_} p => liftShort p) get secret readPub close A h xs) =
      UEmbedSolver.recordWith P j ks (fun {_} p => p) get' secret' readPub' close A h xs := by
  induction A using OracleComp.inductionOn generalizing h xs with
  | pure | failure => rfl
  | query_bind i a k ih =>
    rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
    · change eager T (liftShort (OracleComp.lift (query (spec:=Short M S C R) (.inl (.inl n)) a)) >>= _) = _
      rw [eager_bind,eager_lift]
      congr 1
      exact funext fun y => ih y h xs
    · change eager T (liftShort (UEmbedSolver.getG a) >>= _) = _
      rw [eager_bind,eager_lift]
      congr 1
      exact funext fun y => ih y h xs
    · exact pub a xs _ _ (fun y l => ih y h l)
    · change Fin u at a
      change eager T (if room : (h.entries a).length < cap then _ else _) =
        (if room : (h.entries a).length < cap then _ else _)
      split
      next room =>
        rw [eager_bind,eager_lift]
        congr 1; funext ct
        rw [eager_bind,eager_lift]
        congr 1
        exact funext fun z => ih (ct,z) (h.record a ct room) xs
      next => rfl
    · obtain ⟨i,ct⟩ := a
      change eager T (if ct ∈ h.entries i then _ else if i = j then _ else _) =
        (if ct ∈ h.entries i then _ else if i=j then _ else _)
      split
      · exact ih none h xs
      · split
        · rw [eager_bind,hid]
          congr 1; exact funext fun v => ih (some v) h xs
        · rw [eager_bind,eager_lift]
          congr 1; funext m
          rw [eager_bind,know]
          congr 1
          exact funext fun v => ih (some v) h xs

end
end Frodo.Security.UEmbedPrivate
