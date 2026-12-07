import SecurityProofs.Figure5.DecapOnly
import SecurityProofs.Figure5.G2Collision

/-! Reprogramming the prekey half of an honest G₂ reply and the value at
the honest F address is invisible to subsequent same-user decapsulations.
Even a decapsulation that derives the honest G₂ input must reject unless
its complete ciphertext is exactly the blacklisted challenge. -/
namespace Frodo.Security.Figure5DecapPatch
open Games OracleComp OracleSpec Figure5Game Figure5DecapExclusion Figure5Public
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1000000
variable {PK SK C M S D R K Z SS X : Type}

/-- The digest is common to the honest ciphertext and this receiver. -/
def bindsDerivation (w : Wire PK C M S D K Z) : Prop :=
  ∀ d, Function.Injective (fun v : M×S => addr w v.1 v.2 d)

def challengeCT (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (H : Tables D R K SS) (pk : PK) (d : D) (m : M) (s : S) : C×S :=
  (P.encrypt pk m (H.G₂ (addr w m s d)).1,s)

def target (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (H : Tables D R K SS) (pk : PK) (d : D) (m : M) (s : S) :=
  finish w (challengeCT P w H pk d m s) (.inl (H.G₂ (addr w m s d)).2)

structure AgreesAt (H J : Tables D R K SS) (a f : List Bool) : Prop where
  digest : ∀ x, H.G₁ x = J.G₁ x
  coins : (H.G₂ a).1 = (J.G₂ a).1
  derive : ∀ x, x ≠ a → H.G₂ x = J.G₂ x
  final : ∀ x, x ≠ f → H.F x = J.F x

private def chosen (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    [DecidableEq C] (H : Tables D R K SS) (pk : PK) (sk : SK) (d : D) (fb : Z) (ct : C×S) :=
  let m := P.decrypt sk ct.1
  let v := H.G₂ (addr w m ct.2 d)
  finish w ct (if ct.1 = P.encrypt pk m v.1 then .inl v.2 else .inr fb)

private theorem dec_fixed [DecidableEq C] (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (H : Tables D R K SS) (pk : PK) (sk : SK) (d : D) (fb : Z) (ct : C×S) :
    fixedTable H (sfoDecAt P w (sk,pk,fb,d) ct) = pure (H.F (chosen P w H pk sk d fb ct)) := by
  rcases ct with ⟨c,s⟩
  simp only [sfoDecAt, fixed_bind, fixed_pure, chosen, addr, finish]
  rw [fixed_g2, pure_bind, fixed_f, pure_bind, fixed_f, pure_bind]
  by_cases hc : c = P.encrypt pk (P.decrypt sk c) (H.G₂ (w.digest d ++ w.msg (P.decrypt sk c) ++ w.salt s)).1
  · have ht : (c = P.encrypt pk (P.decrypt sk c) (H.G₂ (w.digest d ++ w.msg (P.decrypt sk c) ++ w.salt s)).1) ↔ True := iff_true_intro hc
    simp only [ht, ↓reduceIte, Sum.elim_inl]
  · have hf : (c = P.encrypt pk (P.decrypt sk c) (H.G₂ (w.digest d ++ w.msg (P.decrypt sk c) ++ w.salt s)).1) ↔ False := iff_false_intro hc
    simp only [hf, ↓reduceIte, Sum.elim_inr]

variable [DecidableEq C] [DecidableEq S] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
  [Fintype Z] [Nonempty Z]

/-- Equality of the actual observable decapsulation programs at two tables.
The new prekey and the hash output at the old challenge address may each
be arbitrary. No correctness premise on the encryption scheme is used. -/
theorem same_user (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (bd : bindsDerivation w) (bf : bindsCiphertext w) (H J : Tables D R K SS)
    (pk : PK) (sk : SK) (d : D) (fb : Z) (m : M) (s : S) (h : Hist 1 cap (C×S)) (ct : C×S)
    (logged : challengeCT P w H pk d m s ∈ h.entries 0)
    (agree : AgreesAt H J (addr w m s d) (target P w H pk d m s)) :
    let sec := fun _ : Fin 1 => (sk,pk,fb,d)
    fixedTable H (allowedDecaps (saltedFO P w) sec h 0 ct) =
      fixedTable J (allowedDecaps (saltedFO P w) sec h 0 ct) := by
  intro sec
  unfold allowedDecaps
  split
  · simp
  next permitted =>
    have diff : ct ≠ challengeCT P w H pk d m s := fun eq => permitted (eq ▸ logged)
    have away : ∀ v : K ⊕ Z, finish w ct v ≠ target P w H pk d m s :=
      fun v eq => diff (bf ct _ v _ eq)
    let a := addr w (P.decrypt sk ct.1) ct.2 d
    let b := addr w m s d
    have coin : (H.G₂ a).1 = (J.G₂ a).1 := by
      by_cases eq : a = b
      · rw [eq]; exact agree.coins
      · exact congrArg Prod.fst (agree.derive a eq)
    have same : chosen P w H pk sk d fb ct = chosen P w J pk sk d fb ct := by
      change finish w ct (if ct.1 = P.encrypt pk (P.decrypt sk ct.1) (H.G₂ a).1 then _ else _) =
        finish w ct (if ct.1 = P.encrypt pk (P.decrypt sk ct.1) (J.G₂ a).1 then _ else _)
      rw [coin]
      split
      next yes =>
        by_cases eq : a = b
        · have ms := bd d (a₁:=(P.decrypt sk ct.1,ct.2)) (a₂:=(m,s)) eq
          have hm : P.decrypt sk ct.1 = m := congrArg Prod.fst ms
          have hs : ct.2 = s := congrArg Prod.snd ms
          have c : ct.1 = P.encrypt pk m (H.G₂ b).1 := by
            rw [← eq,coin,← hm]
            exact yes
          exact False.elim (diff (Prod.ext c hs))
        · rw [agree.derive a eq]
      · rfl
    simp only [fixed_map,sec,show (saltedFO (SS:=SS) P w).decaps = sfoDecAt P w from rfl,dec_fixed]
    have unreachable : chosen P w H pk sk d fb ct ≠ target P w H pk d m s := away _
    rw [← same,agree.final _ unreachable]

/-- A public query to one of these two cells is the only permitted source
query whose answer can distinguish the fixed tables after the challenge. -/
def misses (a f : List Bool) (p : OracleComp (Source 1 D R K SS C S) X) : Prop :=
  p.construct' (fun _ => True) (fun i x _ rest => match i,x,rest with
    | .inl (.inr .G₂),x,k => x ≠ a ∧ ∀ v, k v
    | .inl (.inr .F),x,k => x ≠ f ∧ ∀ v, k v
    | .inr (.inl ()),_,_ => False
    | _,_,k => ∀ v, k v) True

variable [Fintype SS] [Nonempty SS]

/-- Distributional identity for the entire adaptive continuation, including
all private coins, G₁, raw off-target queries, and arbitrary decapsulations. -/
theorem continuation (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (bd : bindsDerivation w) (bf : bindsCiphertext w) (H J : Tables D R K SS)
    (pk : PK) (sk : SK) (d : D) (fb : Z) (m : M) (s : S) (h : Hist 1 cap (C×S))
    (logged : challengeCT P w H pk d m s ∈ h.entries 0)
    (agree : AgreesAt H J (addr w m s d) (target P w H pk d m s)) (b : Bool)
    (p : OracleComp (Source 1 D R K SS C S) X) (safe : misses (addr w m s d) (target P w H pk d m s) p) :
    let ks := fun _ : Fin 1 => (pk,sk,pk,fb,d)
    fixedTable H (Games.play (ccaHandler (saltedFO P w) ks b) p h) =
      fixedTable J (Games.play (ccaHandler (saltedFO P w) ks b) p h) := by
  intro ks
  induction p using OracleComp.inductionOn with
  | pure => simp [Games.play]
  | failure => simp [Games.play,fixedTable,StateT.run_failure']
  | query_bind i x k ih =>
    simp only [Games.play,simulateQ_query_bind,StateT.run_bind,Function.comp_apply,fixed_bind]
    rcases i with (n | (⟨⟩|⟨⟩|⟨⟩)) | (⟨⟩ | ⟨⟩)
    · let q := OracleComp.lift (query (spec:=unifSpec) n x)
      change (fixedTable H ((liftM q : PublicComp (hashSpec D R K SS) _) >>= fun y => pure (y,h)) >>= _) =
        (fixedTable J ((liftM q : PublicComp (hashSpec D R K SS) _) >>= fun y => pure (y,h)) >>= _)
      have uniformH (L : Tables D R K SS) : fixedTable L (liftM q) = q := UChallengeGame.unif_forward _ _
      simp only [fixed_bind,fixed_pure,uniformH,bind_assoc,pure_bind]
      exact congrArg _ (funext (fun v => ih v (safe v)))
    · change (fixedTable H (hquery .G₁ x >>= fun y => pure (y,h)) >>= _) =
        (fixedTable J (hquery .G₁ x >>= fun y => pure (y,h)) >>= _)
      rw [fixed_bind, fixed_bind, fixed_g1, fixed_g1, pure_bind, pure_bind, fixed_pure, fixed_pure,
        pure_bind, pure_bind, ← agree.digest x]
      exact ih _ (safe _)
    · change (fixedTable H (hquery .G₂ x >>= fun y => pure (y,h)) >>= _) =
        (fixedTable J (hquery .G₂ x >>= fun y => pure (y,h)) >>= _)
      rw [fixed_bind, fixed_bind, fixed_g2, fixed_g2, pure_bind, pure_bind, fixed_pure, fixed_pure,
        pure_bind, pure_bind, ← agree.derive x safe.1]
      exact ih _ (safe.2 _)
    · change (fixedTable H (hquery .F x >>= fun y => pure (y,h)) >>= _) =
        (fixedTable J (hquery .F x >>= fun y => pure (y,h)) >>= _)
      rw [fixed_bind, fixed_bind, fixed_f, fixed_f, pure_bind, pure_bind, fixed_pure, fixed_pure,
        pure_bind, pure_bind, ← agree.final x safe.1]
      exact ih _ (safe.2 _)
    · exact False.elim safe
    · obtain ⟨j,ct⟩ := x
      have hj : j = 0 := Subsingleton.elim _ _; subst j
      change (fixedTable H (allowedDecaps (saltedFO P w) (fun _ : Fin 1 => (sk,pk,fb,d)) h 0 ct >>= fun y => pure (y,h)) >>= _) =
        (fixedTable J (allowedDecaps (saltedFO P w) (fun _ : Fin 1 => (sk,pk,fb,d)) h 0 ct >>= fun y => pure (y,h)) >>= _)
      simp only [fixed_bind,fixed_pure,bind_assoc,pure_bind]
      rw [same_user P w bd bf H J pk sk d fb m s h ct logged agree]
      exact congrArg _ (funext (fun v => ih v (safe v)))

end
end Frodo.Security.Figure5DecapPatch
