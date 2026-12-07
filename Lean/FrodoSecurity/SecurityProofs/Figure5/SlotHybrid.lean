import SecurityProofs.Figure5.Prefix

/-! Hybrid over the challenge slots of a single user. Slot numbers start at
zero. A one-challenge participant runs all other encapsulations itself and
enforces the original blacklist on its forwarded decapsulations. -/
namespace Frodo.Security.Figure5SlotHybrid
open Games OracleComp OracleSpec
open scoped Classical ENNReal
noncomputable section
set_option maxHeartbeats 1000000
set_option linter.unusedSectionVars false
variable {I PK SK C K X : Type} {H : OracleSpec I} [DecidableEq C] [Fintype K] [Nonempty K]
abbrev Src (H : OracleSpec I) (C K : Type) := PublicOracles H ++ₒ ccaSpec 1 C K
abbrev Att (H : OracleSpec I) (PK C K : Type) := (Fin 1 → PK) → OracleComp (Src H C K) Bool

def issue (P : KEM H PK SK C K) (pk : PK) (b : Bool) : PublicComp H (C×K) := do
  let (ct,k) ← P.encaps pk
  let fresh ← liftM (uniform K)
  return (ct,if b then fresh else k)

def script (P : KEM H PK SK C K) (ks : Fin 1 → PK×SK) (which : Nat → Bool)
    (A : OracleComp (Src H C K) X) : Hist 1 cap C → PublicComp H X :=
  A.construct' (fun x _ => pure x) (fun i t _ k h => match i,t,k with
    | .inl j,x,f => OracleComp.lift (query (spec:=PublicOracles H) j x) >>= fun v => f v h
    | .inr (.inl ()),j,f => if room : (h.entries j).length < cap then do
        let e ← issue P (ks j).1 (which (h.entries j).length)
        f e (h.record j e.1 room)
      else failure
    | .inr (.inr ()),(j,c),f => allowedDecaps P (fun i => (ks i).2) h j c >>= fun v => f v h)
    (fun _ => failure)

def embed (P : KEM H PK SK C K) (pub : Fin 1 → PK) (slot : ℕ)
    (A : OracleComp (Src H C K) X) : Hist 1 cap C → OracleComp (Src H C K) X :=
  A.construct' (fun x _ => pure x) (fun i t _ k h => match i,t,k with
    | .inl j,x,f => OracleComp.lift (query (spec:=Src H C K) (.inl j) x) >>= fun v => f v h
    | .inr (.inl ()),j,f => if room : (h.entries j).length < cap then do
        let e ← if (h.entries j).length = slot then
          OracleComp.lift (query (spec:=Src H C K) (.inr (.inl ())) j)
          else Figure5Public.forward (ccaSpec 1 C K) (issue P (pub j) (decide ((h.entries j).length < slot)))
        f e (h.record j e.1 room)
      else failure
    | .inr (.inr ()),(j,c),f => if c ∈ h.entries j then f none h else
        OracleComp.lift (query (spec:=Src H C K) (.inr (.inr ())) (j,c)) >>= fun v => f v h)
    (fun _ => failure)

def eval (P : KEM H PK SK C K) (ks : Fin 1 → PK×SK) (b : Bool) (A : OracleComp (Src H C K) X)
    (h : Hist 1 cap C) : PublicComp H X :=
  play (ccaHandler P ks b) A h >>= fun v => pure v.1


private theorem raw (P : KEM H PK SK C K) (ks : Fin 1 → PK×SK) (b : Bool) (h : Hist 1 cap C)
    (i : ℕ⊕I) (x : (PublicOracles H).domain i) (k : (PublicOracles H).range i → OracleComp (Src H C K) X) :
    eval P ks b (OracleComp.lift (query (spec:=Src H C K) (.inl i) x) >>= k) h =
      (OracleComp.lift (query (spec:=PublicOracles H) i x) >>= fun y => eval P ks b (k y) h) := by
  unfold eval play
  erw [simulateQ_query_bind,StateT.run_bind]
  simp only [Function.comp_apply,bind_assoc]
  change ((OracleComp.lift (query (spec:=PublicOracles H) i x) >>= fun y => pure (y,h)) >>= _) = _
  simp only [bind_assoc,pure_bind]

private theorem forward (P : KEM H PK SK C K) (ks : Fin 1 → PK×SK) (b : Bool) (h : Hist 1 cap C)
    (p : PublicComp H Y) (k : Y → OracleComp (Src H C K) X) :
    eval P ks b (Figure5Public.forward (ccaSpec 1 C K) p >>= k) h = (p >>= fun v => eval P ks b (k v) h) := by
  induction p using OracleComp.inductionOn with
  | pure | failure => simp [Figure5Public.forward,eval,play,StateT.run_failure']
  | query_bind i x f ih =>
    change eval P ks b ((OracleComp.lift (query (spec:=Src H C K) (.inl i) x) >>= fun v =>
      Figure5Public.forward (ccaSpec 1 C K) (f v)) >>= k) h = _
    rw [bind_assoc, raw]
    exact congrArg (OracleComp.lift (query (spec := PublicOracles H) i x) >>= ·) (funext ih)

private theorem enc (P : KEM H PK SK C K) (ks : Fin 1 → PK×SK) (b : Bool) (h : Hist 1 cap C) (j : Fin 1)
    (k : C×K → OracleComp (Src H C K) X) :
    eval P ks b (OracleComp.lift (query (spec:=Src H C K) (.inr (.inl ())) j) >>= k) h =
      if room : (h.entries j).length < cap then
        issue P (ks j).1 b >>= fun y => eval P ks b (k y) (h.record j y.1 room)
      else failure := by
  unfold eval play
  erw [simulateQ_query_bind,StateT.run_bind]
  simp only [Function.comp_apply,bind_assoc]
  change ((Games.challenge j _ h) >>= _) = _
  rw [Games.challenge]
  split
  · simp only [issue,bind_assoc,pure_bind]
  · simp

private theorem dec (P : KEM H PK SK C K) (ks : Fin 1 → PK×SK) (b : Bool) (h : Hist 1 cap C)
    (j : Fin 1) (c : C) (k : Option K → OracleComp (Src H C K) X) :
    eval P ks b (OracleComp.lift (query (spec:=Src H C K) (.inr (.inr ())) (j,c)) >>= k) h =
      (allowedDecaps P (fun i => (ks i).2) h j c >>= fun y => eval P ks b (k y) h) := by
  unfold eval play
  erw [simulateQ_query_bind,StateT.run_bind]
  simp only [Function.comp_apply,bind_assoc]
  change ((allowedDecaps P (fun i => (ks i).2) h j c >>= fun y => pure (y,h)) >>= _) = _
  simp only [bind_assoc,pure_bind]

theorem actual (P : KEM H PK SK C K) (ks : Fin 1 → PK×SK) (b : Bool)
    (A : OracleComp (Src H C K) X) (h : Hist 1 cap C) : eval P ks b A h = script P ks (fun _ => b) A h := by
  induction A using OracleComp.inductionOn generalizing h with
  | pure | failure => simp [eval,play,script,OracleComp.construct',StateT.run_failure']
  | query_bind i x k ih =>
    rcases i with j | (uj | uj)
    · erw [raw]; exact congrArg _ (funext fun y => ih y h)
    · cases uj; erw [enc]; by_cases room : (h.entries x).length < cap
      · rw [dif_pos room]; change _ = if z : _ then _ else _
        rw [dif_pos room]; exact congrArg _ (funext fun y => ih y _)
      · change _ = if z : _ then _ else _
        simp only [room,dif_neg,not_false_eq_true]
    · cases uj; obtain ⟨j,c⟩ := x
      erw [dec]; exact congrArg _ (funext fun y => ih y h)

/-- The externally issued ciphertext, if any, is in the simulated blacklist.
Before reaching the designated slot, the external challenge is still unused. -/
def Tracks (slot : ℕ) (h : Hist 1 cap C) (t : Hist 1 1 C) :=
  (∀ c ∈ t.entries 0, c ∈ h.entries 0) ∧ ((h.entries 0).length ≤ slot → t.entries 0 = [])

private theorem extend_local {h : Hist 1 cap C} {t : Hist 1 1 C} (ok : Tracks n h t)
    (c : C) (room : (h.entries 0).length < cap) : Tracks n (h.record 0 c room) t := by
  refine ⟨fun x hx => by simpa using (List.mem_cons_of_mem c (ok.1 x hx)),?_⟩
  intro length
  apply ok.2
  simp only [Hist.record_self,List.length_cons] at length
  omega

private theorem extend_external {h : Hist 1 cap C} {t : Hist 1 1 C} (ok : Tracks n h t) (c : C)
    (eq : (h.entries 0).length = n) (room : (h.entries 0).length < cap) (ext : (t.entries 0).length < 1) :
    Tracks n (h.record 0 c room) (t.record 0 c ext) := by
  constructor
  · simp only [Hist.record_self,List.mem_cons]
    exact fun x hx => hx.imp_right (ok.1 x)
  · simp [eq]

def mode (slot : ℕ) (b : Bool) (n : ℕ) : Bool := if n=slot then b else decide (n<slot)

theorem embed_law (P : KEM H PK SK C K) (ks : Fin 1 → PK×SK) (b : Bool) (slot : ℕ)
    (A : OracleComp (Src H C K) X) (h : Hist 1 cap C) (t : Hist 1 1 C) (ok : Tracks slot h t) :
    eval P ks b (embed P (fun i => (ks i).1) slot A h) t = script P ks (mode slot b) A h := by
  induction A using OracleComp.inductionOn generalizing h t with
  | pure | failure => simp [embed,eval,play,script,OracleComp.construct',StateT.run_failure']
  | query_bind i x k ih =>
    rcases i with j | (uj | uj)
    · change eval P ks b (OracleComp.lift (query (spec:=Src H C K) (.inl j) x) >>= _) t = _
      rw [raw]; exact congrArg _ (funext fun y => ih y h t ok)
    · cases uj
      change Fin 1 at x
      have e : x = (0 : Fin 1) := Subsingleton.elim _ _; subst x
      change eval P ks b (if room : _ then _ else _) t = (if room : _ then _ else _)
      by_cases room : (h.entries 0).length < cap
      · rw [dif_pos room,dif_pos room]
        by_cases ext : (h.entries 0).length = slot
        · rw [if_pos ext,enc]
          have free : (t.entries 0).length < 1 := by simp [ok.2 ext.le]
          rw [dif_pos free]
          simp only [mode,ext,if_true]
          exact congrArg _ (funext fun y => ih y _ _ (extend_external ok y.1 ext room free))
        · rw [if_neg ext,forward]
          simp only [mode,ext,if_false]
          exact congrArg _ (funext fun y => ih y _ _ (extend_local ok y.1 room))
      · rw [dif_neg room,dif_neg room]
        simp [eval,play,StateT.run_failure']
    · cases uj; obtain ⟨j,c⟩ := x
      have e : j = 0 := Subsingleton.elim _ _; subst j
      change eval P ks b (if c ∈ h.entries 0 then _ else _) t =
          (allowedDecaps P (fun i => (ks i).2) h 0 c >>= _)
      by_cases blocked : c ∈ h.entries 0
      · simp only [blocked,if_true,allowedDecaps,pure_bind]
        exact ih none h t ok
      · have allowed : c ∉ t.entries 0 := fun hit => blocked (ok.1 c hit)
        rw [if_neg blocked,dec]
        simp only [allowedDecaps,allowed,blocked,if_false]
        exact congrArg _ (funext fun y => ih y h t ok)

end
end Frodo.Security.Figure5SlotHybrid
