import SecurityProofs.Figure5.GameScore

/-! A user hybrid for the literal Figure 4 KEM oracles. A one-user
attacker relays the selected user's challenge and decapsulation queries.
It runs the other receivers with their own histories in the shared ROM. -/
namespace Frodo.Security.Figure5UserHybrid
open Games OracleComp OracleSpec SimOracle
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 650000
variable {I : Type} {H : OracleSpec I} {PK SK C K X Y : Type}
  [DecidableEq C] [Fintype K] [Nonempty K]
abbrev Source (u : ℕ) (H : OracleSpec I) (C K : Type) := PublicOracles H ++ₒ ccaSpec u C K
abbrev Attack (u : ℕ) (H : OracleSpec I) (PK C K : Type) := (Fin u → PK) → OracleComp (Source u H C K) Bool

def row (P : KEM H PK SK C K) (pk : PK) (b : Bool) : PublicComp H (C×K) := do
  let (ct,v) ← P.encaps pk
  let fresh ← liftM (uniform K)
  return (ct,if b then fresh else v)

def ask {O : OracleSpec I} (i : I) (x : O.domain i) : OracleComp O (O.range i) :=
  OracleComp.lift (query i x)

def walk {J : Type} {O : OracleSpec J} (pub : (i : ℕ ⊕ I) → (PublicOracles H).domain i → OracleComp O ((PublicOracles H).range i))
    (enc : Fin u → OracleComp O (C×K)) (dec : Hist u cap C → Fin u → C → OracleComp O (Option K))
    (A : OracleComp (Source u H C K) X) : Hist u cap C → OracleComp O X :=
  A.construct' (fun v _ => pure v) (fun i x _ k h => match i,x,k with
    | .inl i,x,k => pub i x >>= fun v => k v h
    | .inr (.inl ()),j,k => if room : (h.entries j).length < cap then do
        let reply ← enc j
        k reply (h.record j reply.1 room)
      else failure
    | .inr (.inr ()),(j,ct),k => dec h j ct >>= fun z => k z h) (fun _ => failure)

/-- The original multi-user queries with an independently chosen branch for
each receiver. The output is the raw adversary guess before scoring. -/
def run (P : KEM H PK SK C K) (ks : Fin u → PK×SK) (branch : Fin u → Bool)
    (A : OracleComp (Source u H C K) X) (h : Hist u cap C) : PublicComp H X :=
  walk (fun i x => ask i x) (fun i => row P (ks i).1 (branch i))
    (fun h i ct => allowedDecaps P (fun j => (ks j).2) h i ct) A h

/-- Constant branches are the unmodified Figure 4 oracle implementation. -/
theorem run_play (P : KEM H PK SK C K) (ks : Fin u → PK×SK) (b : Bool)
    (A : OracleComp (Source u H C K) X) (h : Hist u cap C) :
    run P ks (fun _ => b) A h = (Games.play (ccaHandler P ks b) A h >>= fun z => pure z.1) := by
  induction A using OracleComp.inductionOn generalizing h with
  | pure | failure => rfl
  | query_bind i a k ih =>
    simp only [Games.play,simulateQ_query_bind,StateT.run_bind,Function.comp_apply,bind_assoc] at ih ⊢
    rcases i with i | (⟨⟩|⟨⟩)
    · change (ask i a >>= fun v => run P ks _ (k v) h) = _
      change _ = ((ask (O:=PublicOracles H) i a >>= fun v => pure (v,h)) >>= _)
      simp only [bind_assoc,pure_bind]
      exact congrArg (fun f => ask i a >>= f) (funext fun v => ih v h)
    · change (if r : _ then _ else failure) = _
      by_cases room : (h.entries a).length < cap
      · rw [dif_pos room]
        change (row P (ks a).1 b >>= fun v => run P ks (fun _ => b) (k v) (h.record a v.1 room)) = ((if r : _ then _ else failure) >>= _)
        rw [dif_pos room]
        simp only [row,bind_assoc,pure_bind]
        congr 1
        funext v
        congr 1
        funext z
        exact ih (v.1, if b then z else v.2) (h.record a v.1 room)
      · rw [dif_neg room]
        change failure = ((if r : _ then _ else failure) >>= _)
        rw [dif_neg room,failure_bind]
    · obtain ⟨j,ct⟩ := a
      change (allowedDecaps P _ h j ct >>= _) = ((allowedDecaps P _ h j ct >>= _) >>= _)
      simp only [bind_assoc,pure_bind]
      exact congrArg (fun f => allowedDecaps P _ h j ct >>= f) (funext fun v => ih v h)

def inject (p : PublicComp H X) : OracleComp (Source 1 H C K) X :=
  simulateQ (⟨fun | .query i x => ask (O:=Source 1 H C K) (.inl i) x⟩ : QueryImpl (PublicOracles H) _) p

def targetEnc : OracleComp (Source 1 H C K) (C×K) := ask (O:=Source 1 H C K) (.inr (.inl ())) (0 : Fin 1)
def targetDec (ct : C) : OracleComp (Source 1 H C K) (Option K) := ask (O:=Source 1 H C K) (.inr (.inr ())) (0,ct)

def emulate (P : KEM H PK SK C K) (j : Fin u) (locals : ∀ i, i ≠ j → PK×SK)
    (A : OracleComp (Source u H C K) X) (h : Hist u cap C) : OracleComp (Source 1 H C K) X :=
  walk (fun i x => ask (O:=Source 1 H C K) (.inl i) x)
    (fun i => if eq : i = j then targetEnc else inject (row P (locals i eq).1 (decide (i.val < j.val))))
    (fun h i ct => if eq : i = j then targetDec ct else
      inject (if ct ∈ h.entries i then pure none else some <$> P.decaps (locals i eq).2 ct)) A h

theorem emulate_enc (P : KEM H PK SK C K) (j a : Fin u) (locals : ∀ i, i ≠ j → PK×SK)
    (k : C×K → OracleComp (Source u H C K) X) (h : Hist u cap C) :
    emulate P j locals (ask (O:=Source u H C K) (.inr (.inl ())) a >>= k) h =
    if room : (h.entries a).length < cap then
      (if eq : a = j then targetEnc else inject (row P (locals a eq).1 (decide (a.val<j.val)))) >>=
        fun v => emulate P j locals (k v) (h.record a v.1 room)
    else failure := rfl

theorem run_enc (P : KEM H PK SK C K) (ks : Fin u → PK×SK) (branch : Fin u → Bool) (a : Fin u)
    (k : C×K → OracleComp (Source u H C K) X) (h : Hist u cap C) :
    run P ks branch (ask (O:=Source u H C K) (.inr (.inl ())) a >>= k) h =
      if room : (h.entries a).length < cap then
        row P (ks a).1 (branch a) >>= fun v => run P ks branch (k v) (h.record a v.1 room)
      else failure := rfl

/-- Branch used by the adjacent hybrids at user j. -/
def branchAt (j : Fin u) (b : Bool) (i : Fin u) : Bool := if i=j then b else decide (i.val<j.val)

theorem run_inject (P : KEM H PK SK C K) (ks : Fin 1 → PK×SK) (b : Bool)
    (p : PublicComp H Y) (k : Y → OracleComp (Source 1 H C K) X) (h : Hist 1 cap C) :
    run P ks (fun _ => b) (inject p >>= k) h =
      (p >>= fun v => run P ks (fun _ => b) (k v) h) := by
  induction p using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind i x f ih =>
    simp only [inject,simulateQ_query_bind,bind_assoc] at ih ⊢
    exact congrArg (fun t => ask (O:=PublicOracles H) i x >>= t) (funext ih)

/-- Exact equality of open ROM programs, with arbitrary public calls,
abort, repeated requests, and histories. The relay uses only non-target
secrets, and its target history agrees with the external challenger's. -/
theorem emulate_run (P : KEM H PK SK C K) (j : Fin u) (locals : ∀ i, i ≠ j → PK×SK)
    (ks : Fin u → PK×SK) (agrees : ∀ i (hi : i ≠ j), locals i hi = ks i)
    (target : Fin 1 → PK×SK) (here : target 0 = ks j) (b : Bool)
    (A : OracleComp (Source u H C K) X) (h : Hist u cap C) (h₁ : Hist 1 cap C)
    (sync : h₁.entries 0 = h.entries j) :
    run P target (fun _ => b) (emulate P j locals A h) h₁ = run P ks (branchAt j b) A h := by
  induction A using OracleComp.inductionOn generalizing h h₁ with
  | pure | failure => rfl
  | query_bind idx a k ih =>
    rcases idx with i | (ui|ui)
    · exact congrArg (fun f => ask (O:=PublicOracles H) i a >>= f) (funext fun v => ih v h h₁ sync)
    · cases ui
      erw [emulate_enc,run_enc]
      by_cases room : (h.entries a).length < cap
      · rw [dif_pos room,dif_pos room]
        by_cases atTarget : a = j
        · subst a
          rw [dif_pos rfl]
          unfold targetEnc
          rw [run_enc]
          rw [dif_pos (sync ▸ room : (h₁.entries 0).length < cap),here]
          simp only [branchAt,if_true]
          congr 1
          funext v
          apply ih
          simpa only [Hist.record_self] using congrArg (List.cons v.1) sync
        · rw [dif_neg atTarget,run_inject,agrees a atTarget]
          simp only [branchAt,if_neg atTarget]
          congr 1
          funext v
          apply ih
          simpa [Hist.record_other _ _ _ _ _ (Ne.symm atTarget)] using sync
      · rw [dif_neg room,dif_neg room]
        rfl
    · cases ui
      obtain ⟨i,ct⟩ := a
      change run P target _ ((if eq : i = j then targetDec ct else inject _) >>= _) h₁ =
        (allowedDecaps P _ h i ct >>= _)
      by_cases atTarget : i = j
      · subst i
        rw [dif_pos rfl]
        change (allowedDecaps P (fun i => (target i).2) h₁ 0 ct >>= _) = _
        simp only [allowedDecaps,sync,here]
        congr 1
        funext v
        exact ih v h h₁ sync
      · rw [dif_neg atTarget,run_inject,agrees i atTarget]
        exact congrArg (fun f => allowedDecaps P (fun i => (ks i).2) h i ct >>= f)
          (funext fun v => ih v h h₁ sync)

end
end Frodo.Security.Figure5UserHybrid
