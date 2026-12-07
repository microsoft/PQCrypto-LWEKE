import SecurityProofs.Figure5.Mask
import SecurityProofs.Figure5.EarlierFinalGame

/-! One user's private state before its first encapsulation is represented
by a list of typed replies. The post phase uses the replies to recover its
old continuation without querying the oracles again. A source that returns
early ignores the subsequently issued challenge. -/
namespace Frodo.Security.Figure5OneChallengeForm
open Games OracleComp OracleSpec Figure5Game USimulation
open Figure5DecapGuess (Full gCost fCost)
open Figure5Mask (Q)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1000000
variable {PK D R K SS C S : Type}
abbrev Src (D R K SS C S X : Type) := OracleComp (Full D R K SS C S) X
abbrev Log (D R K SS C S : Type) := List (Σ i, (Q D R K SS C S).range i)
abbrev Phase (D R K SS C S : Type) := (C×S)×SS → Src D R K SS C S Bool

def split (p : Src D R K SS C S Bool) : OracleComp (Q D R K SS C S) (Log D R K SS C S) :=
  p.construct' (fun _ => pure []) (fun i x _ next => match i,x,next with
    | .inl i,x,n => do let v ← OracleComp.lift (query (spec:=Q D R K SS C S) (.inl i) x)
                       let xs ← n v
                       return ⟨.inl i,v⟩::xs
    | .inr (.inl ()),_,_ => pure []
    | .inr (.inr ()),(_,ct),n => do let v ← OracleComp.lift (query (spec:=Q D R K SS C S) (.inr ()) ct)
                                    let xs ← n v
                                    return ⟨.inr (),v⟩::xs) failure

private def read (i : (ℕ ⊕ HashIndex) ⊕ Unit)
    (k : (Q D R K SS C S).range i → Log D R K SS C S → Phase D R K SS C S) :
    Log D R K SS C S → Phase D R K SS C S
  | ⟨j,v⟩::xs => fun e => if eq : j = i then k (eq ▸ v) xs e else failure
  | [] => fun _ => failure

def resume (p : Src D R K SS C S Bool) : Log D R K SS C S → Phase D R K SS C S :=
  p.construct' (fun y _ _ => pure y) (fun i x k next => match i,x,k,next with
    | .inl i,_,_,n => read (.inl i) n
    | .inr (.inl ()),_,k,_ => fun _ => k
    | .inr (.inr ()),_,_,n => read (.inr ()) n) (fun _ _ => failure)

def pre (A : Attack 1 PK D R K SS C S) : Figure5Mask.Pre PK D R K SS C S (Log D R K SS C S) :=
  fun pk => split (A fun _ => pk)

def post (A : Attack 1 PK D R K SS C S) : Figure5Mask.Post PK D R K SS C S (Log D R K SS C S) :=
  fun xs pk ct z => resume (A fun _ => pk) xs (ct,z)

def normalized (A : Attack 1 PK D R K SS C S) := Figure5Mask.participant (pre A) (post A)

def preCost (k : (ℕ ⊕ HashIndex) ⊕ (Unit ⊕ Unit) → ℕ) : (ℕ ⊕ HashIndex) ⊕ Unit → ℕ
  | .inl i => k (.inl i) | .inr () => k (.inr (.inr ()))

theorem split_budget (p : Src D R K SS C S Bool) (cost : (ℕ ⊕ HashIndex) ⊕ (Unit ⊕ Unit) → ℕ) (q : ℕ)
    (ok : Within cost p q) : Within (preCost cost) (split p) q := by
  induction p using OracleComp.inductionOn generalizing q with
  | pure | failure => trivial
  | query_bind i x k ih =>
    obtain ⟨head,tail⟩ := ok
    rcases i with i | (⟨⟩|⟨⟩)
    · refine ⟨head,fun v => ?_⟩
      exact Within.map (ih v _ (tail v)) _
    · trivial
    · obtain ⟨j,ct⟩ := x
      refine ⟨head,fun v => ?_⟩
      exact Within.map (ih v _ (tail v)) _

/-- Even a prefix code supplied as an arbitrary parameter obeys the
original query budget. Traversal emits no queries while reading its code. -/
theorem resume_budget (p : Src D R K SS C S Bool) (cost : (ℕ ⊕ HashIndex) ⊕ (Unit ⊕ Unit) → ℕ) (q : ℕ)
    (ok : Within cost p q) (xs : Log D R K SS C S) (e : (C×S)×SS) : Within cost (resume p xs e) q := by
  induction p using OracleComp.inductionOn generalizing xs q with
  | pure | failure => trivial
  | query_bind i x k ih =>
    have tail (v) := Within.mono (ok.2 v) (Nat.sub_le ..)
    rcases i with i | (⟨⟩|⟨⟩)
    · cases xs with
      | nil => trivial
      | cons v xs =>
        rcases v with ⟨j,v⟩
        change Within cost (if eq : j = .inl i then _ else _) q
        split
        · exact ih _ _ (tail _) _
        · trivial
    · exact tail e
    · cases xs with
      | nil => trivial
      | cons v xs =>
        rcases v with ⟨j,v⟩
        change Within cost (if eq : j = .inr () then _ else _) q
        split
        · exact ih _ _ (tail _) _
        · trivial

def rebuild (p : Src D R K SS C S Bool) : Src D R K SS C S Bool := do
  let xs ← Figure5Mask.send (split p)
  let e ← OracleComp.lift (query (spec:=Full D R K SS C S) (.inr (.inl ())) (0:Fin 1))
  resume p xs e

theorem normal_eq (A : Attack 1 PK D R K SS C S) (ks : Fin 1 → PK) :
    normalized A ks = rebuild (A ks) := by
  have eq : (fun _ : Fin 1 => ks 0) = ks := by funext i; rw [Subsingleton.elim i 0]
  simp only [normalized,Figure5Mask.participant,pre,post,Figure5DecapOnly.first,rebuild,eq]

theorem rebuild_pure (v : Bool) : rebuild (D:=D) (R:=R) (K:=K) (SS:=SS) (C:=C) (S:=S) (pure v) =
    OracleComp.lift (query (spec:=Full D R K SS C S) (.inr (.inl ())) (0:Fin 1)) >>= fun _ => pure v := rfl

theorem rebuild_failure : rebuild (D:=D) (R:=R) (K:=K) (SS:=SS) (C:=C) (S:=S) failure = failure := rfl

private theorem send_bind (p : OracleComp (Q D R K SS C S) X) (k : X → OracleComp (Q D R K SS C S) Y) :
    Figure5Mask.send (p >>= k) = (Figure5Mask.send p >>= fun v => Figure5Mask.send (k v)) := simulateQ_bind ..

private theorem send_pure (t : X) : Figure5Mask.send (pure t : OracleComp (Q D R K SS C S) X) = pure t := rfl

private theorem send_public (i : ℕ ⊕ HashIndex) (x : (PublicOracles (hashSpec D R K SS)).domain i) :
    Figure5Mask.send (OracleComp.lift (query (spec:=Q D R K SS C S) (.inl i) x)) =
      OracleComp.lift (query (spec:=Full D R K SS C S) (.inl i) x) := simulateQ_query ..

theorem rebuild_public (i : ℕ ⊕ HashIndex) (x : (PublicOracles (hashSpec D R K SS)).domain i)
    (k : (PublicOracles (hashSpec D R K SS)).range i → Src D R K SS C S Bool) :
    rebuild (OracleComp.lift (query (spec:=Full D R K SS C S) (.inl i) x) >>= k) =
      (OracleComp.lift (query (spec:=Full D R K SS C S) (.inl i) x) >>= fun y => rebuild (k y)) := by
  unfold rebuild
  change (Figure5Mask.send (OracleComp.lift (query (spec:=Q D R K SS C S) (.inl i) x) >>= fun y => split (k y) >>= fun xs => pure (⟨.inl i,y⟩::xs)) >>= _) = _
  simp only [send_bind,bind_assoc,send_pure,pure_bind,send_public]
  congr 1; funext v; congr 1; funext xs; congr 1; funext e
  change (if eq : (Sum.inl i : (ℕ ⊕ HashIndex) ⊕ Unit) = .inl i then _ else _) = _
  rw [dif_pos rfl]; rfl

theorem rebuild_decap (ct : C×S) (k : Option SS → Src D R K SS C S Bool) :
    rebuild (OracleComp.lift (query (spec:=Full D R K SS C S) (.inr (.inr ())) (0,ct)) >>= k) =
      (OracleComp.lift (query (spec:=Full D R K SS C S) (.inr (.inr ())) (0,ct)) >>= fun y => rebuild (k y)) := by
  unfold rebuild
  change (Figure5Mask.send (OracleComp.lift (query (spec:=Q D R K SS C S) (.inr ()) ct) >>= fun y => split (k y) >>= fun xs => pure (⟨.inr (),y⟩::xs)) >>= _) = _
  simp only [send_bind,bind_assoc,send_pure,pure_bind]
  rfl

theorem rebuild_challenge (k : (C×S)×SS → Src D R K SS C S Bool) :
    rebuild (OracleComp.lift (query (spec:=Full D R K SS C S) (.inr (.inl ())) (0:Fin 1)) >>= k) =
      OracleComp.lift (query (spec:=Full D R K SS C S) (.inr (.inl ())) (0:Fin 1)) >>= k := rfl

end
end Frodo.Security.Figure5OneChallengeForm
