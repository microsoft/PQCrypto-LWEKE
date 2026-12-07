import SecurityProofs.Figure5.GameSyntax

/-! Put markers on the final hash calls of honest Figure 5 challenges.
Every other public or internal oracle call runs via the original unaltered
Figure 5 code, including both decapsulation hash candidates. -/
namespace Frodo.Security.Figure5Game
open Games OracleSpec OracleComp SimOracle
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 450000
variable {PK SK C M R D K SS Salt S α : Type}
  [DecidableEq C] [DecidableEq Salt] [Fintype M] [Nonempty M] [Fintype Salt] [Nonempty Salt]
  [Fintype S] [Nonempty S] [Fintype SS] [Nonempty SS]

abbrev Expanded (PK SK S D : Type) := SK × PK × S × D
abbrev Keys (u : Nat) (PK SK S D : Type) := Fin u → PK × Expanded PK SK S D
private abbrev H (D R K SS : Type) := hashSpec D R K SS
private abbrev HistC (u cap : ℕ) (C Salt : Type) := Hist u cap (C × Salt)

def prepareEnc (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (pk : PK) :
    PublicComp (H D R K SS) ((C × Salt) × List Bool) := do
  let m ← liftM (uniform M)
  let s ← liftM (uniform Salt)
  let digest ← originalQuery .G₁ (w.pk pk)
  let (r,k) ← originalQuery .G₂ (w.digest digest ++ w.msg m ++ w.salt s)
  let c := P.encrypt pk m r
  return ((c,s),w.ct c ++ w.salt s ++ w.key k)

def markedEnc (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (pk : PK) :
    Program D R K SS ((C × Salt) × SS) := do
  let (ct,a) ← liftOriginal (prepareEnc P w pk)
  let v ← hidden a
  return (ct,v)

private theorem recover_enc (b : Bool) (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (pk : PK) :
    restore b (markedEnc (SS:=SS) P w pk) =
    (do let (ct,v) ← (saltedFO (SS:=SS) P w).encaps pk
        let z ← liftM (uniform SS)
        return (ct,if b then z else v)) := by
  unfold markedEnc
  simp only [restore_bind,restore_lift,restore_hidden,restore_pure,bind_assoc,pure_bind]
  simp only [prepareEnc,saltedFO,sfoEncAt,bind_assoc,pure_bind]
  rfl

/-- Keep the Figure 5 key generator and encapsulator, while supplying a
decapsulation implementation whose fixed-table behavior can be compared separately. -/
abbrev Decap (PK SK C Salt S D R K SS : Type) :=
  Expanded PK SK S D → C × Salt → PublicComp (hashSpec D R K SS) SS

def withDecap (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S)
    (decap : Decap PK SK C Salt S D R K SS) :
    KEM (hashSpec D R K SS) PK (Expanded PK SK S D) (C × Salt) SS :=
  { saltedFO P w with decaps := decap }

def stateQuery (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (decap : Decap PK SK C Salt S D R K SS) (ks : Keys u PK SK S D) :
    QueryImpl (Source u D R K SS C Salt) (StateT (HistC u cap C Salt) (Program D R K SS)) where
  impl | query i t => match i,t with
    | .inl i,a => liftM (liftOriginal (OracleComp.lift (query (spec:=PublicOracles (H D R K SS)) i a)))
    | .inr (.inl ()),j => fun h => if room : (h.entries j).length < cap then do
        let (ct,z) ← markedEnc P w (ks j).1
        return ((ct,z),h.record j ct room)
      else failure
    | .inr (.inr ()),(j,ct) => fun h => do
        let v ← liftOriginal (allowedDecaps (withDecap P w decap) (fun i => (ks i).2) h j ct)
        return (v,h)

def markedPlayWith (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (decap : Decap PK SK C Salt S D R K SS)
    (ks : Keys u PK SK S D) (A : OracleComp (Source u D R K SS C Salt) α)
    (h : Hist u cap (C×Salt)) : Program D R K SS (α × Hist u cap (C×Salt)) :=
  (simulateQ (stateQuery P w decap ks) A).run h

private def actualQuery (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (decap : Decap PK SK C Salt S D R K SS) (ks : Keys u PK SK S D) (b : Bool) :
    QueryImpl (Source u D R K SS C Salt) (Handler (H D R K SS) (HistC u cap C Salt)) :=
  idOracle ++ₛₒ ccaHandler (limit:=cap) (withDecap P w decap) ks b

private theorem recover_query (b : Bool) (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (decap : Decap PK SK C Salt S D R K SS) (ks : Keys u PK SK S D)
    (i : (ℕ ⊕ HashIndex) ⊕ (Unit ⊕ Unit)) (a : (Source u D R K SS C Salt).domain i) (h : HistC u cap C Salt) :
    restore b (((stateQuery P w decap ks).impl (query (spec:=Source u D R K SS C Salt) i a)).run h) =
      (((actualQuery P w decap ks b).impl (query (spec:=Source u D R K SS C Salt) i a)).run h) := by
  rcases i with i | (⟨⟩ | ⟨⟩)
  · change restore b ((StateT.lift (liftOriginal (OracleComp.lift (query (spec:=PublicOracles (H D R K SS)) i a)))).run h) =
      (StateT.lift (OracleComp.lift (query (spec:=PublicOracles (H D R K SS)) i a))).run h
    simp only [StateT.run_lift,restore_bind,restore_lift,restore_pure]
  · by_cases room : (h.entries a).length < cap
    · change restore b (if r : _ then _ else failure) = (if r : _ then _ else failure)
      rw [dif_pos room,dif_pos room,restore_bind,recover_enc]
      simp only [bind_assoc,pure_bind,restore_pure]
      rfl
    · change restore b (if r : _ then _ else failure) = (if r : _ then _ else failure)
      rw [dif_neg room,dif_neg room,restore_failure]
  · obtain ⟨j,ct⟩ := a
    change restore b (liftOriginal (allowedDecaps (withDecap P w decap) (fun i => (ks i).2) h j ct) >>= _) = _
    rw [restore_bind,restore_lift]
    simp only [restore_pure]
    rfl

theorem recover_playWith (b : Bool) (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (decap : Decap PK SK C Salt S D R K SS) (ks : Keys u PK SK S D)
    (A : OracleComp (Source u D R K SS C Salt) α) (h : Hist u cap (C×Salt)) :
    restore b (markedPlayWith P w decap ks A h) = Games.play (ccaHandler (withDecap P w decap) ks b) A h := by
  induction A using OracleComp.inductionOn generalizing h with
  | pure v => exact restore_pure ..
  | failure => exact restore_failure ..
  | query_bind i a k ih =>
    simp only [markedPlayWith,Games.play,simulateQ_query_bind,StateT.run_bind,Function.comp_apply,restore_bind]
    apply congrArg₂ (fun (v : PublicComp (H D R K SS) _) f => v >>= f)
    · exact recover_query b P w decap ks i a h
    · funext z; exact ih z.1 z.2

/-- Full multiuser challenge-labelled program. Key generation and the adversary
share the same three random oracles. No input outside the wire encodings is
excluded. The output is the adversary's guess before Figure 4 scoring. -/
def markedWith (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (decap : Decap PK SK C Salt S D R K SS) (u cap : ℕ)
    (A : Attack u PK D R K SS C Salt) : Program D R K SS Bool := do
  let ks ← liftOriginal (drawKeys (saltedFO (SS:=SS) P w).keygen u)
  let (v,_) ← markedPlayWith P w decap ks (A fun i => (ks i).1) (Hist.empty : Hist u cap (C×Salt))
  return v

theorem fixed_branchWith (b : Bool) (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (decap : Decap PK SK C Salt S D R K SS)
    (u cap : ℕ) (A : Attack u PK D R K SS C Salt) :
    Games.indCCAFixed (withDecap P w decap) u cap b A =
      (restore b (markedWith P w decap u cap A) >>= fun v => pure (v == b)) := by
  simp only [Games.indCCAFixed,markedWith,restore_bind,restore_lift,recover_playWith,restore_pure,bind_assoc,pure_bind]
  rfl

/-- The literal Figure 5 branch, with both decapsulation hashes. -/
def marked (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (u cap : ℕ)
    (A : Attack u PK D R K SS C Salt) : Program D R K SS Bool :=
  markedWith P w (sfoDecAt P w) u cap A

theorem fixed_branch (b : Bool) (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S)
    (u cap : ℕ) (A : Attack u PK D R K SS C Salt) :
    Games.indCCAFixed (saltedFO P w) u cap b A =
      (restore b (marked P w u cap A) >>= fun v => pure (v == b)) :=
  fixed_branchWith b P w (sfoDecAt P w) u cap A

end
end Frodo.Security.Figure5Game
