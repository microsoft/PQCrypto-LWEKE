import SecurityProofs.AppendixC.URepeatedEvent

/-! First overlaps of Figure 8's untagged final hash. User labels are
visible only to the proof. Public guesses are checked against the owner of
the matching challenge, even when the public query came first. -/
namespace Frodo.Security.UMultiTouch
open OracleComp OracleSpec Games UChallengeGame DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

inductive Request (J D : Type) where
  | publicF (a : D) (accept : J → Bool)
  | decaps (j : J) (a : D)
  | challenge (j : J) (a : D)

inductive Reason where
  | candidate | incorrect | earlierSame | earlierOther | laterSame | laterOther | repeated
  deriving DecidableEq, Repr

abbrev Prog (J D K α : Type) := PublicComp (Request J D →ₒ K) α
abbrev Cert (D : Type) := Option (Reason × D)
variable {J D K α β : Type}

def project : Request J D → D ⊕ D
  | .publicF a _ | .decaps _ a => .inl a
  | .challenge _ a => .inr a

def tagged (t : Request J D) : Prog J D K K := OracleComp.lift (query (Sum.inr ()) t)

def forget (p : Prog J D K α) : UChallenge.Prog D K α :=
  simulateQ (spec := PublicOracles (Request J D →ₒ K))
    ⟨fun | query i x => match i,x with
      | .inl n,t => OracleComp.lift (query (Sum.inl n) t)
      | .inr (),a => label (project a)⟩ p

inductive SourceOfRead (J : Type) where
  | pub (accept : J → Bool)
  | dec (j : J)

abbrev Seen (J D K : Type) := D → Option (K × SourceOfRead J)

def latest : SourceOfRead J → SourceOfRead J → SourceOfRead J
  | .pub f, _ | .dec _, .pub f => .pub f
  | .dec j, .dec _ => .dec j

def publicReason (b : Bool) : Reason := if b then .candidate else .incorrect

def classify [DecidableEq J] (later : Bool) (r : SourceOfRead J) (owner : J) : Reason :=
  match r with
  | .pub f => publicReason (f owner)
  | .dec j => if later then (if j = owner then .laterSame else .laterOther)
    else (if j = owner then .earlierSame else .earlierOther)

variable [DecidableEq J] [DecidableEq D] [SelectableType K]

def ordinary (c : Seen J D K) (own : D → Option J) (a : D) (src : SourceOfRead J)
    (k : K → Seen J D K → ProbComp (Cert D)) : ProbComp (Cert D) :=
  match own a with
  | some j => pure (some (classify true src j,a))
  | none => match c a with
    | some (v,old) => k v (Function.update c a (some (v,latest src old)))
    | none => ($ᵗ K) >>= fun v => k v (Function.update c a (some (v,src)))

def diagnoseTree : FreeMonad (OracleQuery (PublicOracles (Request J D →ₒ K))) α →
    Seen J D K → (D → Option J) → ProbComp (Cert D)
  | .pure _, _, _ => pure none
  | .roll (.query (.inl n) t) k, c, own =>
    (OracleComp.lift (query (spec:=unifSpec) n t)) >>= fun y => diagnoseTree (k y) c own
  | .roll (.query (.inr ()) t) k, c, own =>
    match (t : Request J D) with
    | .publicF a f => ordinary c own a (.pub f) (fun v c' => diagnoseTree (k v) c' own)
    | .decaps j a => ordinary c own a (.dec j) (fun v c' => diagnoseTree (k v) c' own)
    | .challenge j a =>
      match own a with
      | some _ => pure (some (.repeated,a))
      | none => match c a with
        | some (_,src) => pure (some (classify false src j,a))
        | none => ($ᵗ K) >>= fun y => diagnoseTree (k y) c (Function.update own a (some j))

def diagnose (p : Prog J D K α) := diagnoseTree p.run (fun _ => none) (fun _ => none)

def Agrees (ic : UChallenge.Cache D K) (c : Seen J D K) := ∀ a, ic () a = (c a).map Prod.fst

def Domain (h : Finset D) (own : D → Option J) := ∀ a, a ∈ h ↔ (own a).isSome

theorem agrees_hit {ic : UChallenge.Cache D K} {c : Seen J D K} (cok : Agrees ic c)
    (a : D) (v : K) (old src : SourceOfRead J) (h : c a = some (v,old)) :
    Agrees ic (Function.update c a (some (v,src))) := by
  intro x
  by_cases e : x = a
  · subst x; simp [cok a,h]
  · simpa [Function.update_of_ne e] using cok x

theorem agrees_miss {ic : UChallenge.Cache D K} {c : Seen J D K} (cok : Agrees ic c)
    (a : D) (v : K) (src : SourceOfRead J) :
    Agrees (ic.cacheQuery () a v) (Function.update c a (some (v,src))) := by
  intro x
  by_cases e : x = a
  · subst x; simp
  · simpa [e, Function.update_of_ne e] using cok x

theorem domain_insert {h : Finset D} {own : D → Option J} (hok : Domain h own) (a : D) (j : J) :
    Domain (insert a h) (Function.update own a (some j)) := by
  intro x
  by_cases e : x = a
  · subst x; simp
  · simp [Function.update_of_ne e,e,hok x]

/-- With ordinary events enabled this is the original overlap test. With
only repeats enabled it is the repeated-challenge test. -/
private def testTree (keep : Bool) (p : FreeMonad (OracleQuery (PublicOracles ((D ⊕ D) →ₒ K))) α)
    (ic : UChallenge.Cache D K) (h : Finset D) :=
  if keep then UChallenge.detectTree p ic h else URepeated.watchTree p ic h

private def score (keep : Bool) : Cert D → Bool
  | none => false
  | some (.repeated,_) => true
  | some _ => keep

private theorem score_classify (keep b : Bool) (src : SourceOfRead J) (owner : J) (a : D) :
    score keep (some (classify b src owner,a)) = keep := by
  cases src with
  | pub f => cases e : f owner <;> simp [classify,publicReason,e,score]
  | dec j => cases b <;> by_cases e : j = owner <;> simp [classify,e,score]

local notation "Tree" => FreeMonad (OracleQuery (PublicOracles ((D ⊕ D) →ₒ K)))

private theorem test_chance (keep : Bool) (n : ℕ) (x : (unifSpec).domain n) (k : Fin (n+1) → Tree α)
    (ic : UChallenge.Cache D K) (h : Finset D) :
    testTree keep (.roll (query (spec:=PublicOracles ((D ⊕ D) →ₒ K)) (.inl n) x) k) ic h = (liftM (query (spec:=unifSpec) n x) >>= fun y =>
      testTree keep (k y) ic h) := by cases keep <;> rfl

private theorem test_public (keep : Bool) (a : D) (k : K → Tree α)
    (ic : UChallenge.Cache D K) (h : Finset D) :
    testTree keep (.roll (query (spec:=PublicOracles ((D ⊕ D) →ₒ K)) (.inr ()) (Sum.inl a)) k) ic h =
      (if a ∈ h then pure keep else match ic () a with
       | some y => testTree keep (k y) ic h
       | none => ($ᵗ K) >>= fun y => testTree keep (k y) (ic.cacheQuery () a y) h) := by
  cases keep <;> simp only [testTree,UChallenge.detectTree,URepeated.watchTree,URepeated.firstTree,
    Bool.false_eq_true,if_false,if_true,Bool.not_true] <;>
    by_cases hit : a ∈ h <;> simp [hit] <;> cases ic () a <;> rfl

private theorem test_challenge (keep : Bool) (a : D) (k : K → Tree α)
    (ic : UChallenge.Cache D K) (h : Finset D) :
    testTree keep (.roll (query (spec:=PublicOracles ((D ⊕ D) →ₒ K)) (.inr ()) (Sum.inr a)) k) ic h =
      (if a ∈ h then pure true else if (ic () a).isSome then pure keep else
        ($ᵗ K) >>= fun y => testTree keep (k y) ic (insert a h)) := by
  cases keep with
  | false => rfl
  | true => by_cases e : a ∈ h <;> simp [testTree,UChallenge.detectTree,e]

private theorem ordinary_project (keep : Bool) (ic : UChallenge.Cache D K) (h : Finset D) (a : D)
    (c : Seen J D K) (own : D → Option J) (src : SourceOfRead J)
    (cok : Agrees ic c) (hok : Domain h own)
    (f : K → UChallenge.Cache D K → ProbComp Bool) (g : K → Seen J D K → ProbComp (Cert D))
    (agree : ∀ y ic' c', Agrees ic' c' → f y ic' = score keep <$> g y c') :
    (if a ∈ h then pure keep else match ic () a with
      | some y => f y ic
      | none => ($ᵗ K) >>= fun y => f y (ic.cacheQuery () a y)) =
      score keep <$> ordinary c own a src g := by
  simp only [ordinary,hok a,cok a]
  cases o : own a with
  | some j => simp [score_classify]
  | none =>
    cases hc : c a with
    | some z =>
      obtain ⟨v,s⟩ := z
      simp only [Option.isSome_none,Bool.false_eq_true,if_false,Option.map_some]
      exact agree v _ _ (agrees_hit cok a v s _ hc)
    | none =>
      simp only [Option.isSome_none,Bool.false_eq_true,if_false,(show (none : Option (K × SourceOfRead J)).map Prod.fst = none by rfl),map_bind,Function.comp_def]
      congr 1; funext y
      exact agree y _ _ (agrees_miss cok a y src)

private theorem correspond (keep : Bool) (p : Prog J D K α) (ic : UChallenge.Cache D K) (h : Finset D)
    (c : Seen J D K) (own : D → Option J) (cok : Agrees ic c) (hok : Domain h own) :
    testTree keep (forget p).run ic h = score keep <$> diagnoseTree p.run c own := by
  induction p using OracleComp.inductionOn generalizing ic h c own with
  | pure => cases keep <;> simp [forget,testTree,UChallenge.detectTree,URepeated.watchTree,URepeated.firstTree,diagnoseTree,score]
  | failure => cases keep <;> simp [forget,testTree,UChallenge.detectTree,URepeated.watchTree,URepeated.firstTree,diagnoseTree,score]
  | query_bind i x k ih =>
    cases i with
    | inl n =>
      change testTree keep (.roll (query (spec:=PublicOracles ((D ⊕ D) →ₒ K)) (.inl n) x) (fun y => (forget (k y)).run)) ic h =
        score keep <$> (OracleComp.lift (query (spec:=unifSpec) n x) >>= fun y => diagnoseTree (k y).run c own)
      rw [test_chance]
      simp only [map_bind,Function.comp_def]
      congr 1; funext y; exact ih y _ _ _ _ cok hok
    | inr idx =>
      cases idx
      cases x with
      | publicF a v =>
        change testTree keep (.roll (query (spec:=PublicOracles ((D ⊕ D) →ₒ K)) (Sum.inr ()) (Sum.inl a)) (fun y => (forget (k y)).run)) ic h =
          score keep <$> diagnoseTree (.roll (query (spec:=PublicOracles (Request J D →ₒ K)) (Sum.inr ()) (Request.publicF a v)) (fun y => (k y).run)) c own
        rw [test_public]
        simp only [diagnoseTree]
        exact ordinary_project keep ic h a c own (.pub v) cok hok _ _ (fun y i' c' e => ih y i' h c' own e hok)
      | decaps j a =>
        change testTree keep (.roll (query (spec:=PublicOracles ((D ⊕ D) →ₒ K)) (Sum.inr ()) (Sum.inl a)) (fun y => (forget (k y)).run)) ic h =
          score keep <$> diagnoseTree (.roll (query (spec:=PublicOracles (Request J D →ₒ K)) (Sum.inr ()) (Request.decaps j a)) (fun y => (k y).run)) c own
        rw [test_public]
        simp only [diagnoseTree]
        exact ordinary_project keep ic h a c own (.dec j) cok hok _ _ (fun y i' c' e => ih y i' h c' own e hok)
      | challenge j a =>
        change testTree keep (.roll (query (spec:=PublicOracles ((D ⊕ D) →ₒ K)) (Sum.inr ()) (Sum.inr a)) (fun y => (forget (k y)).run)) ic h =
          score keep <$> diagnoseTree (.roll (query (spec:=PublicOracles (Request J D →ₒ K)) (Sum.inr ()) (Request.challenge j a)) (fun y => (k y).run)) c own
        rw [test_challenge]
        simp only [diagnoseTree]
        change (if a ∈ h then pure true else if (ic () a).isSome then pure keep else
          ($ᵗ K) >>= fun y => testTree keep (forget (k y)).run ic (insert a h)) =
          score keep <$> (match own a with
            | some _ => pure (some (.repeated,a))
            | none => match c a with
              | some (_,src) => pure (some (classify false src j,a))
              | none => ($ᵗ K) >>= fun y => diagnoseTree (k y).run c (Function.update own a (some j)))
        simp only [hok a,cok a]
        cases o : own a with
        | some j => simp [score]
        | none =>
          cases hc : c a with
          | some z => rcases z with ⟨v,s⟩; simp [score_classify]
          | none =>
            simp only [Option.isSome_none,(show (none : Option (K × SourceOfRead J)).map Prod.fst = none by rfl), Bool.false_eq_true,or_self,if_false,map_bind,Function.comp_def]
            congr 1; funext y; exact ih y _ _ _ _ cok (domain_insert hok a j)

/-- The provenance observer stops on exactly the same paths as the marked hash experiment. -/
theorem touch_eq (p : Prog J D K α) :
    UChallenge.touch (forget p) = Option.isSome <$> diagnose p :=
  by
    have e : score true = (Option.isSome : Cert D → Bool) := by
      funext z; rcases z with _ | ⟨r,a⟩; · rfl
      cases r <;> rfl
    simpa only [testTree,if_true,e,diagnose,UChallenge.touch] using
      correspond true p ∅ ∅ (fun _ => none) (fun _ => none) (fun _ => rfl) (fun _ => by simp)


def hasReason (r : Reason) : Cert D → Prop
  | some (w,_) => w = r
  | none => False

/-- The repeated certificate has exactly the probability of an honest-honest
collision as the first overlap of the untagged game. -/
theorem repeated_eq (p : Prog J D K α) :
    probEvent (diagnose p) (hasReason .repeated) = probOutput (URepeated.watch (forget p)) true := by
  have e := correspond false p ∅ ∅ (fun _ => none) (fun _ => none) (fun _ => rfl) (fun _ => by simp)
  change URepeated.watch (forget p) = score false <$> diagnose p at e
  rw [e,probOutput_map_eq_tsum_ite,probEvent_eq_tsum_ite]
  apply tsum_congr
  rintro (_ | ⟨r,a⟩)
  · simp [score,hasReason]
  · cases r <;> simp [score,hasReason]

end
end Frodo.Security.UMultiTouch
