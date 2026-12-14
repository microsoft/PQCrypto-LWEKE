import SecurityProofs.GHS.Machine
import SecurityProofs.GHS.PointSolver

/-! A single OW-PCA solver for the public-key-addressed GHS transform.
Each G query reads one point. Each H query makes at most one plaintext
check. The solver keeps the accepted addresses even when they precede
the corresponding challenge. -/
namespace Frodo.Security.GHS.Extract
open Games OracleComp OracleSpec UChallenge UChallengeGame USimulation UCandidateRows
open scoped Classical
noncomputable section
set_option maxHeartbeats 1000000

variable {PK SK M C S R K α : Type} {u cap : ℕ} [NeZero u] [DecidableEq PK]

/-- A key outside the public list cannot pass a tagged plaintext check. -/
def check (p : Fin u → PK) (m : M) (ct : (PK × C) × S)
    (k : Bool → OracleComp (Theorem7.Source u PK M S C R) α) :
    OracleComp (Theorem7.Source u PK M S C R) α :=
  let j := owner p ct
  if p j = ct.1.1 then
    OracleComp.lift (query (spec := Theorem7.Source u PK M S C R)
      (.inr (.inr ())) (j,m,ct.1.2,ct.2)) >>= k
  else k false

variable [DecidableEq C] [DecidableEq S] [SelectableType K] {σ : Type}

abbrev CellReader (σ : Type) (u : ℕ) (PK M S C R K : Type) :=
  σ → (((PK × C) × S) × Option M) →
    (K → σ → OracleComp (Theorem7.Source u PK M S C R) (Fin u × M)) →
    OracleComp (Theorem7.Source u PK M S C R) (Fin u × M)

/-- The visible state contains challenge ciphertexts by user and the list
of successful checks. Neither the hidden messages nor the secret keys
are available here. -/
def bodyWith (get : CellReader σ u PK M S C R K) (p : Fin u → PK) (dummy : M)
    (a : OracleComp (Theorem8.Source u PK M S C R K) α) :
    σ → Hist u cap ((PK × C) × S) → List (Address M (PK × C) S) →
      OracleComp (Theorem7.Source u PK M S C R) (Fin u × M) :=
  a.construct' (fun _ _ h xs => pure (pick p dummy h.entries xs))
    (fun i t _ next cache h xs => match i,t,next with
    | .inl (.inl n),t,k =>
        OracleComp.lift (query (spec := Theorem7.Source u PK M S C R)
          (.inl (.inl n)) t) >>= fun y => k y cache h xs
    | .inl (.inr (.inl ())),a,k =>
        OracleComp.lift (query (spec := Theorem7.Source u PK M S C R)
          (.inl (.inr ())) a) >>= fun y => k y cache h xs
    | .inl (.inr (.inr ())),((pk,m),c,s),k =>
        let ct := ((pk,c),s)
        check p m ct fun ok =>
          get cache (ct, if ok then none else some m) fun y newCache =>
            k y newCache h (if ok then (m,ct)::xs else xs)
    | .inr (.inl ()),j,k =>
        if room : (h.entries j).length < cap then do
          let ct ← OracleComp.lift (query (spec := Theorem7.Source u PK M S C R)
            (.inr (.inl ())) j)
          Theorem7.draw ($ᵗ K) fun z => k (ct,z) cache (h.record j ((p j,ct.1),ct.2) room) xs
        else pure (pick p dummy h.entries xs)
    | .inr (.inr ()),(j,c,s),k =>
        let ct := ((p j,c),s)
        if ct ∈ h.entries j then k none cache h xs
        else get cache (ct,none) fun y newCache => k (some y) newCache h xs)
    (fun _ h xs => pure (pick p dummy h.entries xs))

/-- Eager interpretation for the probability calculation. -/
def body (T : Table M ((PK × C) × S) K) (p : Fin u → PK) (dummy : M)
    (a : OracleComp (Theorem8.Source u PK M S C R K) α) :
    Hist u cap ((PK × C) × S) → List (Address M (PK × C) S) →
      OracleComp (Theorem7.Source u PK M S C R) (Fin u × M) :=
  bodyWith (fun table x k => k (table x) table) p dummy a T

def charge (w : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) → ℕ) :
    ((ℕ ⊕ (Unit ⊕ Unit)) ⊕ (Unit ⊕ Unit)) → ℕ
  | .inl (.inr (.inl ())) => w (.inl (.inr ()))
  | .inl (.inr (.inr ())) => w (.inr (.inr ()))
  | _ => 0

theorem body_budget (w : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) → ℕ)
    (coins : ∀ n, w (.inl (.inl n)) = 0) (chal : w (.inr (.inl ())) = 0)
    (get : CellReader σ u PK M S C R K)
    (free : ∀ cache x k q, (∀ v c, Within w (k v c) q) → Within w (get cache x k) q)
    (cache : σ) (p : Fin u → PK) (dummy : M)
    (a : OracleComp (Theorem8.Source u PK M S C R K) α)
    (h : Hist u cap ((PK × C) × S)) (xs : List (Address M (PK × C) S))
    (q : ℕ) (ha : Within (charge w) a q) : Within w (bodyWith get p dummy a cache h xs) q := by
  induction a using OracleComp.inductionOn generalizing cache h xs q with
  | pure | failure => trivial
  | query_bind i t k ih =>
    obtain ⟨hq,hk⟩ := ha
    rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
    · refine ⟨(coins n).le.trans (Nat.zero_le _), fun y => ?_⟩
      simpa only [coins, Nat.sub_zero] using! ih y cache h xs q (hk y)
    · exact ⟨hq, fun y => ih y cache h xs _ (hk y)⟩
    · rcases t with ⟨⟨pk,m⟩,c,s⟩
      let ct := ((pk,c),s)
      change Within w (check p m ct fun ok =>
        get cache (ct,if ok then none else some m) fun y newCache =>
          bodyWith get p dummy (k y) newCache h (if ok then (m,ct)::xs else xs)) q
      unfold check
      dsimp only
      split
      · exact ⟨hq, fun _ => free _ _ _ _ (fun y c => ih y c h _ _ (hk y))⟩
      · apply free
        exact fun y c => (ih y c h _ _ (hk y)).mono (Nat.sub_le _ _)
    · change Within w (if room : (h.entries t).length < cap then _ >>= _ else pure _) q
      split
      · refine ⟨chal.le.trans (Nat.zero_le _), fun ct => ?_⟩
        apply Theorem7.draw_budget w coins
        intro z
        simpa only [chal, Nat.sub_zero] using! ih ((ct.1,ct.2),z) cache _ _ q (hk _)
      · trivial
    · rcases t with ⟨j,c,s⟩
      change Within w (if ((p j,c),s) ∈ h.entries j then _ else _) q
      split
      · exact ih none cache h xs q (hk _)
      · exact free _ _ _ _ (fun y c => ih (some y) c h xs q (hk _))

theorem charge_g : charge STEventTrace.hashCost = UQueryExtraction.gCost := by
  funext i
  rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩) <;> rfl

theorem charge_pco : charge pcoCost = UQueryExtraction.fCost := by
  funext i
  rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩) <;> rfl

theorem charge_joint :
    charge (STEventTrace.hashCost + pcoCost) = UQueryExtraction.gCost + UQueryExtraction.fCost := by
  funext i
  rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩) <;> rfl

omit [NeZero u] [DecidableEq PK] [DecidableEq C] [DecidableEq S] in
theorem record_messages (h : Hist u cap (Address M (PK × C) S)) (j : Fin u)
    (a : Address M (PK × C) S) (room : (h.entries j).length < cap) :
    messages (h.record j a room) =
      (messages h).record j a.1 (by simpa [messages] using room) := by
  unfold messages Hist.record
  congr 1
  funext i
  by_cases hi : i = j <;> simp [hi]

omit [NeZero u] [DecidableEq PK] [DecidableEq C] [DecidableEq S] in
theorem record_visible (h : Hist u cap (Address M (PK × C) S)) (j : Fin u)
    (a : Address M (PK × C) S) (room : (h.entries j).length < cap) :
    visible (h.record j a room) =
      (visible h).record j a.2 (by simpa [visible] using room) := by
  unfold visible Hist.record
  congr 1
  funext i
  by_cases hi : i = j <;> simp [hi]

variable [DecidableEq M] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]

omit [DecidableEq S] in
theorem check_fixed (P : STU.Base PK SK C M R) (g : M × S → PK → R)
    (ks : Fin u → PK × SK) (h : Hist u cap M) (m : M) (ct : (PK × C) × S)
    (k : Bool → OracleComp (Theorem7.Source u PK M S C R) (Fin u × M)) :
    fixed g (STSecret.play (tagged P) true ks
      (Theorem7.encodeAt (pub ks) (check (pub ks) m ct k)) h) =
    fixed g (STSecret.play (tagged P) true ks
      (Theorem7.encodeAt (pub ks) (k (accepted (decoder P g ks) (m,ct)))) h) := by
  rcases ct with ⟨⟨pk,c⟩,s⟩
  unfold check
  dsimp only
  split
  · rename_i matchKey
    change fixed g (read (m,s) >>= _) = _
    rw [MixedROM.fixed_read]
    simp only [pub] at matchKey
    simp [accepted,decoder,AdaptivePCO.checked_iff,tagged,STU.Base.enc,STU.Base.dec,matchKey,pub]
    rfl
  · rename_i different
    simp only [pub] at different
    simp [accepted,decoder,AdaptivePCO.checked_iff,tagged,STU.Base.enc,STU.Base.dec,Ne.symm different]

omit [SelectableType K] in
private theorem finish (P : STU.Base PK SK C M R) (g : M × S → PK → R)
    (ks : Fin u → PK × SK) (T : Table M ((PK × C) × S) K) (dummy : M)
    (h : Hist u cap (Address M (PK × C) S)) (xs : List (Address M (PK × C) S)) :
    fixed g (STSecret.play (tagged P) true ks
      (Theorem7.encodeAt (pub ks) (pure (pick (pub ks) dummy (visible h).entries
        (xs.filter (accepted (decoder P g ks)))))) (messages h)) =
    (UCandidateRows.rows (decoder P g ks) T (pure (xs,h)) >>= fun z =>
      pure (decide (won (pub ks) dummy (decoder P g ks) z))) := by
  rw [rows_pure,pure_bind]
  let result := pick (pub ks) dummy (visible h).entries (xs.filter (accepted (decoder P g ks)))
  change (pure (decide (result.2 ∈ (messages h).entries result.1)) : ProbComp Bool) = _
  apply congrArg (pure : Bool → ProbComp Bool)
  exact Bool.eq_iff_iff.mpr (by simp only [decide_eq_true_eq]; rfl)

/-- For every fixed pair of tables, the solver's actual OW success bit
equals the score of the transcript machine. This holds also for repeated
public keys, with the same deterministic owner choice on both sides. -/
theorem body_fixed (P : STU.Base PK SK C M R) (g : M × S → PK → R)
    (ks : Fin u → PK × SK) (T : Table M ((PK × C) × S) K) (dummy : M)
    (a : OracleComp (Theorem8.Source u PK M S C R K) α)
    (h : Hist u cap (Address M (PK × C) S)) (xs : List (Address M (PK × C) S)) :
    fixed g (STSecret.play (tagged P) true ks (Theorem7.encodeAt (pub ks)
      (body T (pub ks) dummy a (visible h) (xs.filter (accepted (decoder P g ks))))) (messages h)) =
    (UCandidateRows.rows (decoder P g ks) T (machine P g ks a h xs) >>= fun z =>
      pure (decide (won (pub ks) dummy (decoder P g ks) z))) := by
  induction a using OracleComp.inductionOn generalizing h xs with
  | pure | failure => exact finish P g ks T dummy h xs
  | query_bind i t k ih =>
    rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
    · cases t
      change fixed g (coin n () >>= _) = (UCandidateRows.rows _ _ (draw _ >>= _) >>= _)
      rw [MixedROM.fixed_coin,rows_bind,rows_draw,bind_assoc]
      congr 1
      funext y
      exact ih y h xs
    · rcases t with ⟨⟨pk,m⟩,s⟩
      change fixed g (read (m,s) >>= _) = _
      rw [MixedROM.fixed_read]
      exact ih (g (m,s) pk) h xs
    · rcases t with ⟨⟨pk,m⟩,c,s⟩
      let ct := ((pk,c),s)
      let d := decoder P g ks
      let ys := xs.filter (accepted d)
      let next := fun ok : Bool =>
        body T (pub ks) dummy (k (T (ct,if ok then none else some m))) (visible h)
          (if ok then (m,ct)::ys else ys)
      change fixed g (STSecret.play (tagged P) true ks (Theorem7.encodeAt (pub ks)
        (check (pub ks) m ct next)) (messages h)) =
        (UCandidateRows.rows d T (known (m,ct) >>= _) >>= _)
      rw [check_fixed,rows_bind,rows_known,pure_bind]
      have step := ih (T (ct,if d ct = some m then none else some m)) h ((m,ct)::xs)
      simp only [List.filter_cons,accepted,decide_eq_true_eq] at step
      simpa only [next,ys,d,accepted,decide_eq_true_eq] using! step
    · change fixed g (STSecret.play (tagged P) true ks (Theorem7.encodeAt (pub ks)
        (if room : ((visible h).entries t).length < cap then _ else _)) (messages h)) =
        (UCandidateRows.rows _ _ (if room : (h.entries t).length < cap then _ else _) >>= _)
      by_cases room : (h.entries t).length < cap
      · have vr : ((visible h).entries t).length < cap := by simpa [visible] using room
        have mr : ((messages h).entries t).length < cap := by simpa [messages] using room
        rw [dite_eq_left vr,dite_eq_left room]
        change fixed g (if ok : ((messages h).entries t).length < cap then _ else failure) = _
        rw [dite_eq_left mr]
        change fixed g (liftM (Games.uniform M) >>= _) =
          (UCandidateRows.rows _ _ (draw _ >>= _) >>= _)
        rw [UQueryExtraction.fixed_draw,rows_bind,rows_draw,bind_assoc]
        congr 1
        funext m
        change fixed g (liftM (Games.uniform S) >>= _) =
          (UCandidateRows.rows _ _ (draw _ >>= _) >>= _)
        rw [UQueryExtraction.fixed_draw,rows_bind,rows_draw,bind_assoc]
        congr 1
        funext s
        change fixed g (read (m,s) >>= _) = (UCandidateRows.rows _ _ (draw _ >>= _) >>= _)
        rw [MixedROM.fixed_read,rows_bind,rows_draw,bind_assoc]
        let pk := pub ks t
        let c := P.enc pk m (g (m,s) pk)
        let addr := (m,(pk,c),s)
        let ys := xs.filter (accepted (decoder P g ks))
        change fixed g (STSecret.play (tagged P) true ks (Theorem7.encodeAt (fun j => (ks j).1)
          (Theorem7.draw ($ᵗ K) fun z => body T (pub ks) dummy (k ((c,s),z))
            ((visible h).record t addr.2 vr) ys)) ((messages h).record t m mr)) = _
        rw [Theorem7.draw_fixed]
        congr 1
        funext z
        have step := ih ((c,s),z) (h.record t addr room) xs
        rw [record_messages,record_visible] at step
        exact step
      · have vr : ¬ ((visible h).entries t).length < cap := by simpa [visible] using room
        rw [dite_eq_right vr,dite_eq_right room]
        exact finish P g ks T dummy h xs
    · rcases t with ⟨j,c,s⟩
      let ct := ((pub ks j,c),s)
      change fixed g (STSecret.play (tagged P) true ks (Theorem7.encodeAt (pub ks)
        (if ct ∈ (visible h).entries j then _ else _)) (messages h)) =
        (UCandidateRows.rows _ _ (if ct ∈ (visible h).entries j then _ else hidden _ >>= _) >>= _)
      split
      · exact ih none h xs
      · rw [rows_bind,rows_hidden,pure_bind]
        exact ih (some (T (ct,none))) h xs

end
end Frodo.Security.GHS.Extract
