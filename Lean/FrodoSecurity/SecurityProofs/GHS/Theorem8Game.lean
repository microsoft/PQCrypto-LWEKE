import SecurityProofs.GHS.Tagged
import SecurityProofs.AppendixC.UChallengeGame

/-! GHS, published Figure 7, implicit rejection. An adversary sees a point
oracle for each of G and H, including addresses using arbitrary public keys.
In the auxiliary ST/U execution G returns a vector of coins and the ciphertext
has an extra tag. We prove equality of the two games for each fixed table,
including the per-user blacklist, adaptivity and over-budget aborts. -/
namespace Frodo.Security.GHS.Theorem8
open Games OracleComp OracleSpec
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1600000

variable {PK SK M S C R K α : Type} {u cap : ℕ}

abbrev Source (u : ℕ) (PK M S C R K : Type) :=
  UChallengeGame.Source u (PK × M) S C R K
abbrev Attack (u : ℕ) (PK M S C R K : Type) :=
  (Fin u → PK) → OracleComp (Source u PK M S C R K) Bool
abbrev Rows (u : ℕ) (PK M S C R K : Type) :=
  UChallengeGame.Source u M S (PK × C) (PK → R) K

/-- Only the addressed key's coordinate is disclosed to the attacker. -/
def compile (pub : Fin u → PK) (a : OracleComp (Source u PK M S C R K) α) :
    OracleComp (Rows u PK M S C R K) α :=
  a.construct' pure (fun i x _ next => match i,x,next with
    | .inl (.inl n),t,k =>
      OracleComp.lift (query (spec:=Rows u PK M S C R K) (.inl (.inl n)) t) >>= k
    | .inl (.inr (.inl ())),((pk,m),s),k =>
      OracleComp.lift (query (spec:=Rows u PK M S C R K) (.inl (.inr (.inl ()))) (m,s)) >>=
        fun row => k (row pk)
    | .inl (.inr (.inr ())),((pk,m),c,s),k =>
      OracleComp.lift (query (spec:=Rows u PK M S C R K) (.inl (.inr (.inr ()))) (m,(pk,c),s)) >>= k
    | .inr (.inl ()),j,k =>
      OracleComp.lift (query (spec:=Rows u PK M S C R K) (.inr (.inl ())) j) >>=
        fun v => k ((v.1.1.2,v.1.2),v.2)
    | .inr (.inr ()),(j,c,s),k =>
      OracleComp.lift (query (spec:=Rows u PK M S C R K) (.inr (.inr ())) (j,(pub j,c),s)) >>= k)
    failure

def encode (A : Attack u PK M S C R K) (pub : Fin u → PK) : OracleComp (Rows u PK M S C R K) Bool :=
  compile pub (A pub)

variable [DecidableEq C] [DecidableEq S] [DecidableEq PK]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype K] [Nonempty K]

private def readG (pk : PK) (m : M) (s : S) :
    PublicComp (STU.Oracles (PK × M) S C R K) R :=
  OracleComp.lift (query (spec:=PublicOracles (STU.Oracles (PK × M) S C R K)) (.inr (.inl ())) ((pk,m),s))

/-- Figure 7's two point oracles take (public key, message, salt) and
(public key, message or fallback, complete ciphertext), respectively. -/
def kem (P : STU.Base PK SK C M R) :
    KEM (STU.Oracles (PK × M) S C R K) PK ((SK × PK) × M) (C × S) K where
  keygen := do
    let (pk,sk) ← STU.coins P.keygen
    let z ← STU.coins (STU.draw M)
    return (pk,(sk,pk),z)
  encaps pk := do
    let m ← STU.coins (STU.draw M)
    let s ← STU.coins (STU.draw S)
    let r ← readG pk m s
    let ct := (P.enc pk m r,s)
    return (ct, ← STU.f (pk,m) ct)
  decaps key ct := do
    let ((sk,pk),z) := key
    match P.dec sk ct.1 with
    | none => STU.f (pk,z) ct
    | some m =>
      let r ← readG pk m ct.2
      STU.f (pk,if ct.1 = P.enc pk m r then m else z) ct

private theorem readG_eval (g : PK × M → S → R) (f : PK × M → C × S → K)
    (pk : PK) (m : M) (s : S) :
    STU.evaluate g f (readG pk m s) = pure (g (pk,m) s) :=
  simulateQ_query (idOracle ++ₛₒ STU.handler g f : QueryImpl _ ProbComp)
    (query (spec:=PublicOracles (STU.Oracles (PK × M) S C R K)) (.inr (.inl ())) ((pk,m),s))

theorem encaps_eval (P : STU.Base PK SK C M R) (g : PK × M → S → R)
    (f : PK × M → C × S → K) (pk : PK) :
    STU.evaluate g f ((kem P).encaps pk) =
    (do let m ← STU.draw M
        let s ← STU.draw S
        let ct := (P.enc pk m (g (pk,m) s),s)
        return (ct, f (pk,m) ct)) := by
  simp only [kem,STU.eval_bind,STU.eval_coin,readG_eval,STU.eval_f,STU.eval_pure,pure_bind]

theorem decaps_eval (P : STU.Base PK SK C M R) (g : PK × M → S → R)
    (f : PK × M → C × S → K) (pk : PK) (sk : SK) (z : M) (ct : C × S) :
    STU.evaluate g f ((kem P).decaps ((sk,pk),z) ct) =
      pure (f (pk,(STU.checked P (fun m => g (pk,m)) pk sk ct).getD z) ct) := by
  cases e : P.dec sk ct.1 with
  | none => simp [kem,STU.checked,e]
  | some m =>
    simp only [kem,STU.checked,e,STU.eval_bind,readG_eval,STU.eval_f,pure_bind,Option.bind]
    split <;> rfl

/-- Fixing a key, the real and padded decoders agree on the ciphertext
submitted by the compiler, regardless of decryption failures. -/
private theorem checked_eq (P : STU.Base PK SK C M R) (g : PK × M → S → R)
    (pk : PK) (sk : SK) (ct : C × S) :
    STU.checked (tagged P) (fun m s p => g (p,m) s) pk sk ((pk,ct.1),ct.2) =
      STU.checked P (fun m => g (pk,m)) pk sk ct := by
  simp [STU.checked,tagged,STU.Base.enc,STU.Base.dec]

private def tag (pk : PK) (ct : C × S) : (PK × C) × S := ((pk,ct.1),ct.2)

private def history (pub : Fin u → PK) (h : Hist u cap (C × S)) :
    Hist u cap ((PK × C) × S) where
  entries i := (h.entries i).map (tag (pub i))
  bounded i := by simpa using h.bounded i

private theorem history_record (pub : Fin u → PK) (h : Hist u cap (C × S))
    (j : Fin u) (ct : C × S) (room : (h.entries j).length < cap) (room') :
    (history pub h).record j (tag (pub j) ct) room' = history pub (h.record j ct room) := by
  unfold history Hist.record
  congr 1
  funext i
  by_cases e : i = j <;> simp [e]

private theorem history_mem (pub : Fin u → PK) (h : Hist u cap (C × S))
    (j : Fin u) (ct : C × S) :
    tag (pub j) ct ∈ (history pub h).entries j ↔ ct ∈ h.entries j := by
  have inj : Function.Injective (tag (C:=C) (S:=S) (pub j)) := by
    rintro ⟨c,s⟩ ⟨c',s'⟩
    simp [tag]
  exact List.mem_map_of_injective inj

private abbrev Keys (u : ℕ) (PK SK M : Type) := Fin u → PK × (SK × PK) × M

section Play
variable {X Y Z T : Type} [DecidableEq Y] [DecidableEq Z]
private def reply (Q : KEM (STU.Oracles X Z Y T K) PK ((SK × PK) × M) (Y × Z) K)
    (keys : Keys u PK SK M) (b : Bool)
    (q : OracleQuery (UChallengeGame.Source u X Z Y T K) α) (h : Hist u cap (Y × Z)) :
    PublicComp (STU.Oracles X Z Y T K) (α × Hist u cap (Y × Z)) :=
  ((idOracle ++ₛₒ ccaHandler (limit:=cap) Q keys b :
    QueryImpl _ (Handler _ (Hist u cap (Y × Z)))).impl q).run h

private def view (Q : KEM (STU.Oracles X Z Y T K) PK ((SK × PK) × M) (Y × Z) K)
    (g : X → Z → T) (f : X → Y × Z → K)
    (keys : Keys u PK SK M) (b : Bool)
    (a : OracleComp (UChallengeGame.Source u X Z Y T K) α) (h : Hist u cap (Y × Z)) : ProbComp α :=
  STU.evaluate g f (Games.play (ccaHandler Q keys b) a h) >>= fun z => pure z.1

private theorem step (Q : KEM (STU.Oracles X Z Y T K) PK ((SK × PK) × M) (Y × Z) K)
    (g : X → Z → T) (f : X → Y × Z → K)
    (keys : Keys u PK SK M) (b : Bool)
    (i : _) (x : (UChallengeGame.Source u X Z Y T K).domain i)
    (k : (UChallengeGame.Source u X Z Y T K).range i → OracleComp (UChallengeGame.Source u X Z Y T K) α)
    (h : Hist u cap (Y × Z)) :
    view Q g f keys b (OracleComp.lift (query i x) >>= k) h =
    (STU.evaluate g f (reply Q keys b (query (spec:=UChallengeGame.Source u X Z Y T K) i x) h) >>=
      fun z => view Q g f keys b (k z.1) z.2) := by
  change view _ _ _ _ _ ((liftM (query (spec:=UChallengeGame.Source u X Z Y T K) i x) :
    OracleComp (UChallengeGame.Source u X Z Y T K) _) >>= k) _ = _
  simp only [view,Games.play,simulateQ_query_bind,StateT.run_bind,Function.comp_apply,
    STU.eval_bind,bind_assoc]
  rfl

private theorem public_step (Q : KEM (STU.Oracles X Z Y T K) PK ((SK × PK) × M) (Y × Z) K)
    (g : X → Z → T) (f : X → Y × Z → K)
    (keys : Keys u PK SK M) (b : Bool)
    (i : _) (x : (PublicOracles (STU.Oracles X Z Y T K)).domain i)
    (h : Hist u cap (Y × Z)) :
    STU.evaluate g f (reply Q keys b (query (spec:=UChallengeGame.Source u X Z Y T K) (.inl i) x) h) =
      (do let y ← STU.evaluate g f (OracleComp.lift (query (spec:=PublicOracles
            (STU.Oracles X Z Y T K)) i x))
          return (y,h)) := by
  change STU.evaluate _ _ ((StateT.lift (OracleComp.lift (query i x))).run h) = _
  simp only [StateT.run_lift,STU.eval_bind,STU.eval_pure]

private theorem chal_step (Q : KEM (STU.Oracles X Z Y T K) PK ((SK × PK) × M) (Y × Z) K)
    (g : X → Z → T) (f : X → Y × Z → K)
    (keys : Keys u PK SK M) (b : Bool) (j : Fin u) (h : Hist u cap (Y × Z)) :
    STU.evaluate g f (reply Q keys b
      (query (spec:=UChallengeGame.Source u X Z Y T K) (.inr (.inl ())) j) h) =
    (if room : (h.entries j).length < cap then do
      let (ct,k) ← STU.evaluate g f (Q.encaps (keys j).1)
      let fresh ← Games.uniform K
      return ((ct,if b then fresh else k),h.record j ct room)
    else failure) := by
  change STU.evaluate _ _ (Games.challenge j _ h) = _
  by_cases room : (h.entries j).length < cap
  · simp only [Games.challenge,dite_eq_left room,STU.eval_bind,STU.eval_pure,bind_assoc,pure_bind]
    congr 1; funext ct
    congr 1
    exact UChallengeGame.unif_forward (STU.handler g f) (Games.uniform K)
  · simp [Games.challenge,room,STU.evaluate]

private theorem dec_step (Q : KEM (STU.Oracles X Z Y T K) PK ((SK × PK) × M) (Y × Z) K)
    (g : X → Z → T) (f : X → Y × Z → K)
    (keys : Keys u PK SK M) (b : Bool) (j : Fin u) (ct : Y × Z) (h : Hist u cap (Y × Z)) :
    STU.evaluate g f (reply Q keys b
      (query (spec:=UChallengeGame.Source u X Z Y T K) (.inr (.inr ())) (j,ct)) h) =
    (if ct ∈ h.entries j then pure (none,h) else
      STU.evaluate g f (Q.decaps (keys j).2 ct) >>= fun k => pure (some k,h)) := by
  change STU.evaluate _ _ (do
    let r ← allowedDecaps Q (fun j => (keys j).2) h j ct
    return (r,h)) = _
  by_cases e : ct ∈ h.entries j <;>
    simp [allowedDecaps,e,map_eq_bind_pure_comp]
end Play

private theorem public_coin {X Y Z T : Type} (g : X → Z → T) (f : X → Y × Z → K)
    (n : ℕ) (t : Unit) :
    STU.evaluate g f (OracleComp.lift (query (spec:=PublicOracles
      (STU.Oracles X Z Y T K)) (.inl n) t)) =
    (OracleComp.lift (query (spec:=unifSpec) n t)) :=
  simulateQ_query (idOracle ++ₛₒ STU.handler g f : QueryImpl _ ProbComp)
    (query (spec:=PublicOracles (STU.Oracles X Z Y T K)) (.inl n) t)

private theorem public_g {X Y Z T : Type} (g : X → Z → T) (f : X → Y × Z → K)
    (m : X) (s : Z) :
    STU.evaluate g f (OracleComp.lift (query (spec:=PublicOracles
      (STU.Oracles X Z Y T K)) (.inr (.inl ())) (m,s))) = pure (g m s) :=
  STU.eval_g g f m s

private theorem public_f {X Y Z T : Type} (g : X → Z → T) (f : X → Y × Z → K)
    (m : X) (ct : Y × Z) :
    STU.evaluate g f (OracleComp.lift (query (spec:=PublicOracles
      (STU.Oracles X Z Y T K)) (.inr (.inr ())) (m,ct))) = pure (f m ct) :=
  STU.eval_f g f m ct

private theorem row_enc (P : STU.Base PK SK C M R) (g : PK × M → S → R)
    (f : PK × M → C × S → K) (pk : PK) :
    STU.evaluate (fun m s p => g (p,m) s) (fun m ct => f (ct.1.1,m) (ct.1.2,ct.2))
      ((STU.u (STU.st (tagged P))).encaps pk) =
    (do let m ← STU.draw M
        let s ← STU.draw S
        let ct := (P.enc pk m (g (pk,m) s),s)
        return (tag pk ct,f (pk,m) ct)) := by
  simp only [STU.u,STU.st,Games.PKE.enc,STU.eval_bind,STU.eval_pure,STU.eval_coin,STU.eval_f,
    STU.st_enc_evaluates,pure_bind,bind_assoc]
  rfl

private theorem row_dec (P : STU.Base PK SK C M R) (g : PK × M → S → R)
    (f : PK × M → C × S → K) (pk : PK) (sk : SK) (z : M) (ct : C × S) :
    STU.evaluate (fun m s p => g (p,m) s) (fun m ct => f (ct.1.1,m) (ct.1.2,ct.2))
      ((STU.u (STU.st (tagged P))).decaps ((sk,pk),z) (tag pk ct)) =
    pure (f (pk,(STU.checked P (fun m => g (pk,m)) pk sk ct).getD z) ct) := by
  rw [STU.u_st_dec_evaluates]
  unfold tag
  rw [checked_eq]

private theorem keygen_eval (P : STU.Base PK SK C M R) (g : PK × M → S → R)
    (f : PK × M → C × S → K) :
    STU.evaluate g f (kem P).keygen =
      (do let (pk,sk) ← P.keygen; let z ← STU.draw M; return (pk,(sk,pk),z)) := by
  simp only [kem,STU.eval_bind,STU.eval_coin,STU.eval_pure]

private theorem row_keygen (P : STU.Base PK SK C M R) (g : PK × M → S → R)
    (f : PK × M → C × S → K) :
    STU.evaluate (fun m s p => g (p,m) s) (fun m ct => f (ct.1.1,m) (ct.1.2,ct.2))
      (STU.u (STU.st (tagged P))).keygen =
      (do let (pk,sk) ← P.keygen; let z ← STU.draw M; return (pk,(sk,pk),z)) := by
  simp only [STU.u,STU.st,STU.eval_bind,STU.eval_coin,STU.eval_pure,bind_assoc,pure_bind,tagged]

/-- Honest decapsulation can disagree with encapsulation only if the
underlying encryption failed. This holds for every pair of fixed tables. -/
theorem roundTrip_failure_le (P : STU.Base PK SK C M R) (g : PK × M → S → R)
    (f : PK × M → C × S → K) :
    probEvent (STU.evaluate g f (STU.roundTrip (kem P))) (fun k => k.1 ≠ k.2) ≤
    probEvent (STU.honestTape (Salt := S) P) (fun v =>
      let ((pk,sk),_,m,s) := v
      P.dec sk (P.enc pk m (g (pk,m) s)) ≠ some m) := by
  have eq : STU.evaluate g f (STU.roundTrip (kem P)) =
      STU.evaluate (fun m s p => g (p,m) s) (fun m ct => f (ct.1.1,m) (ct.1.2,ct.2))
        (STU.roundTrip (STU.u (STU.st (tagged P)))) := by
    simp only [STU.roundTrip, STU.eval_bind, STU.eval_pure, keygen_eval, row_keygen,
      encaps_eval, row_enc, decaps_eval, row_dec, bind_assoc, pure_bind]
  rw [eq]
  exact STU.roundTrip_failure_le (tagged P) _ _

private theorem play_eq (P : STU.Base PK SK C M R) (g : PK × M → S → R)
    (f : PK × M → C × S → K) (keys : Keys u PK SK M) (b : Bool)
    (consistent : ∀ j, (keys j).2.1.2 = (keys j).1)
    (a : OracleComp (Source u PK M S C R K) α) (h : Hist u cap (C × S)) :
    view (kem P) g f keys b a h =
    view (STU.u (STU.st (tagged P))) (fun m s p => g (p,m) s)
      (fun m ct => f (ct.1.1,m) (ct.1.2,ct.2)) keys b
      (compile (fun j => (keys j).1) a) (history (fun j => (keys j).1) h) := by
  let pub := fun j => (keys j).1
  induction a using OracleComp.inductionOn generalizing h with
  | pure x => rfl
  | failure => rfl
  | query_bind i x k ih =>
    change view _ _ _ _ _ (OracleComp.lift (query (spec:=Source u PK M S C R K) i x) >>= k) _ = _
    rw [step]
    rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
    · change _ = view _ _ _ _ _
        (OracleComp.lift (query (spec:=Rows u PK M S C R K) (.inl (.inl n)) x) >>= _) _
      rw [step,public_step,public_step,public_coin,public_coin]
      simp only [bind_assoc,pure_bind]
      exact congrArg (_ >>= ·) (funext fun y => ih y h)
    · rcases x with ⟨⟨pk,m⟩,s⟩
      change _ = view _ _ _ _ _
        (OracleComp.lift (query (spec:=Rows u PK M S C R K) (.inl (.inr (.inl ()))) (m,s)) >>= _) _
      rw [step,public_step,public_step,public_g,public_g]
      simp only [pure_bind]
      exact ih _ h
    · rcases x with ⟨⟨pk,m⟩,c,s⟩
      change _ = view _ _ _ _ _
        (OracleComp.lift (query (spec:=Rows u PK M S C R K) (.inl (.inr (.inr ()))) (m,(pk,c),s)) >>= _) _
      rw [step,public_step,public_step,public_f,public_f]
      simp only [pure_bind]
      exact ih _ h
    · change Fin u at x
      change _ = view _ _ _ _ _
        (OracleComp.lift (query (spec:=Rows u PK M S C R K) (.inr (.inl ())) x) >>= _) _
      rw [step,chal_step,chal_step]
      by_cases room : (h.entries x).length < cap
      · have room' : ((history pub h).entries x).length < cap := by simpa [history] using room
        rw [dite_eq_left room,dite_eq_left room',encaps_eval,row_enc]
        simp only [bind_assoc,pure_bind]
        congr 1; funext m; congr 1; funext s; congr 1; funext fresh
        rw [history_record]
        exact ih _ _
      · have room' : ¬ ((history pub h).entries x).length < cap := by simpa [history] using room
        rw [dite_eq_right room,dite_eq_right room']
        rfl
    · rcases x with ⟨j,c,s⟩
      change _ = view _ _ _ _ _
        (OracleComp.lift (query (spec:=Rows u PK M S C R K) (.inr (.inr ())) (j,tag (pub j) (c,s))) >>= _) _
      rw [step,dec_step,dec_step]
      have mem := history_mem pub h j (c,s)
      by_cases old : (c,s) ∈ h.entries j
      · rw [ite_eq_left old,ite_eq_left (mem.mpr old),pure_bind,pure_bind]
        exact ih _ _
      · rw [ite_eq_right old,ite_eq_right (mt mem.mp old)]
        have d := decaps_eval P g f (keys j).2.1.2 (keys j).2.1.1 (keys j).2.2 (c,s)
        have d' := row_dec P g f (keys j).2.1.2 (keys j).2.1.1 (keys j).2.2 (c,s)
        change STU.evaluate _ _ ((kem P).decaps (keys j).2 _) = _ at d
        change STU.evaluate _ _ ((STU.u (STU.st (tagged P))).decaps (keys j).2 _) = _ at d'
        rw [consistent j] at d'
        rw [d,d',consistent j]
        simp only [pure_bind]
        exact ih _ _

/-- Keys generated for the two games always contain their own public key.
The continuation may inspect the full secret state. -/
private theorem keys_congr (P : STU.Base PK SK C M R) (g : PK × M → S → R)
    (f : PK × M → C × S → K) (u : ℕ) (l r : Keys u PK SK M → ProbComp α)
    (same : ∀ ks, (∀ j, (ks j).2.1.2 = (ks j).1) → l ks = r ks) :
    (STU.evaluate g f (drawKeys (kem P).keygen u) >>= l) =
    (STU.evaluate (fun m s p => g (p,m) s) (fun m ct => f (ct.1.1,m) (ct.1.2,ct.2))
      (drawKeys (STU.u (STU.st (tagged P))).keygen u) >>= r) := by
  induction u with
  | zero =>
    simp only [drawKeys,STU.eval_pure,pure_bind]
    exact same _ (fun j => Fin.elim0 j)
  | succ u ih =>
    rw [drawKeys,drawKeys]
    simp only [STU.eval_bind,STU.eval_pure,bind_assoc,pure_bind]
    rw [keygen_eval,row_keygen]
    simp only [bind_assoc,pure_bind]
    congr 1; funext ks; congr 1; funext z
    apply ih
    intro tail coherent
    apply same
    intro j
    cases j using Fin.cases with
    | zero => rfl
    | succ i => simpa using coherent i

theorem fixed_game (P : STU.Base PK SK C M R) (A : Attack u PK M S C R K) (cap : ℕ)
    (g : PK × M → S → R) (f : PK × M → C × S → K) :
    STU.evaluate g f (Games.indCCA (kem P) u cap A) =
    STU.evaluate (fun m s p => g (p,m) s) (fun m ct => f (ct.1.1,m) (ct.1.2,ct.2))
      (Games.indCCA (STU.u (STU.st (tagged P))) u cap (encode A)) := by
  simp only [Games.indCCA,Games.indCCAFixed,STU.eval_bind,STU.eval_pure]
  congr 1
  · exact (UChallengeGame.unif_forward _ _).trans (UChallengeGame.unif_forward _ _).symm
  funext b
  apply keys_congr
  intro keys coherent
  have h := play_eq P g f keys b coherent (A (fun j => (keys j).1)) (Hist.empty : Hist u cap (C × S))
  simpa only [view,bind_assoc,pure_bind,encode,history,Hist.empty,List.map_nil] using
    congrArg (fun (p : ProbComp Bool) => p >>= fun guess => pure (guess == b)) h

end
end Frodo.Security.GHS.Theorem8
