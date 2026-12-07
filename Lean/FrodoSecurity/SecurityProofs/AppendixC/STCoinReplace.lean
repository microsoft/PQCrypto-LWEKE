import SecurityProofs.AppendixC.UChallengeBound
import SecurityProofs.AppendixC.SaltPostprocess
import SecurityProofs.AppendixC.STFigure6
import SecurityProofs.AppendixC.STU

/-! Figure 7 after public simulation of plaintext checking. Every user addresses
the same coin oracle by (message, salt). Secret challenges carry a mark that is
removed in the real game and replaced by private encryption coins in the ideal game. -/
namespace Frodo.Security.STCoinReplace
open Games OracleComp OracleSpec STChallenge UChallenge
noncomputable section
open scoped Classical
set_option linter.unusedSectionVars false

abbrev H (M S R : Type) := (M × S) →ₒ R
abbrev Full (u : ℕ) (M S C R : Type) := PublicOracles (H M S R) ++ₒ pcaSpec u M (C × S)
abbrev Seen (u c : ℕ) (M : Type) := Hist u c M
variable {PK SK C M S R α : Type} [DecidableEq C] [DecidableEq M] [Fintype M] [Nonempty M]

/-- The attacker still has its public G, private coins, and the Figure 6
challenge. Each formerly secret plaintext-check call is now simulated by a
public re-encryption check, including when the query uses a challenge ciphertext. -/
def compile (P : STU.Base PK SK C M R) (keys : Fin u → PK) (A : OracleComp (Full u M S C R) α) :
    OracleComp (PublicOracles (H M S R) ++ₒ OWSpec u (C × S)) α :=
  A.construct' pure (fun i x _ next => match i, x, next with
    | .inl i,a,k => OracleComp.lift (query (spec:=PublicOracles (H M S R) ++ₒ OWSpec u (C × S)) (Sum.inl i) a) >>= k
    | .inr (.inl ()),j,k => OracleComp.lift (query (spec:=PublicOracles (H M S R) ++ₒ OWSpec u (C × S)) (Sum.inr ()) j) >>= k
    | .inr (.inr ()),(j,m,c,s),k => do
      let r ← OracleComp.lift (query (spec:=PublicOracles (H M S R) ++ₒ OWSpec u (C × S)) (Sum.inl (Sum.inr ())) (m,s))
      k (decide (c = P.enc (keys j) m r))) failure

variable [Fintype S] [Nonempty S] [SelectableType R]

/-- In the challenge-only interface the decryption field is unreachable.
The salted ciphertext includes the same freshly sampled salt in both worlds. -/
def scheme (P : STU.Base PK SK C M R) (Salt : Type) [Fintype Salt] [Nonempty Salt] (fresh : Bool) :
    Games.PKE (H M Salt R) PK SK (C × Salt) M where
  keygen := liftM P.keygen
  encrypt pk m := do
    let s ← liftM (Games.uniform Salt)
    let r ← if fresh then liftM ($ᵗ R) else read (m,s)
    return (P.enc pk m r,s)
  decrypt sk ct := pure (P.dec sk ct.1)

def tag (z : (M × S) ⊕ (M × S)) : Prog (M × S) R R :=
  liftM (query (spec:=PublicOracles (((M × S) ⊕ (M × S)) →ₒ R)) (.inr ()) z)

private theorem erase_chal (b : Bool) (a : M × S) :
    erase (K:=R) b (tag (.inr a)) =
      (if b then (liftM ($ᵗ R) : PublicComp (H M S R) R) else read a) := by
  rw [tag,erase,simulateQ_query]
  rfl

def forward : QueryImpl (PublicOracles (H M S R)) (Prog (M × S) R) where
  impl | query i a => match i,a with
    | .inl n,x => liftM (query (spec:=PublicOracles (((M × S) ⊕ (M × S)) →ₒ R)) (.inl n) x)
    | .inr (),z => tag (.inl z)

def markedPlay (P : STU.Base PK SK C M R) (pub : Fin u → PK)
    (A : OracleComp (PublicOracles (H M S R) ++ₒ OWSpec u (C × S)) α) :
    Seen u cap M → Prog (M × S) R (α × Seen u cap M) :=
  A.construct' (fun z h => pure (z,h)) (fun i x _ next h => match i,x,next with
    | .inl i,a,k => forward.impl (query i a) >>= fun y => k y h
    | .inr (),j,k => if room : (h.entries j).length < cap then do
        let m ← liftM (Games.uniform M)
        let s ← liftM (Games.uniform S)
        let r ← tag (.inr (m,s))
        k (P.enc (pub j) m r,s) (h.record j m room)
      else failure) (fun _ => failure)

def marked (P : STU.Base PK SK C M R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Full u M S C R) (Fin u × M)) : Prog (M × S) R Bool := do
  let keys ← drawKeys (liftM P.keygen) u
  let pub := fun i => (keys i).1
  let ((j,m),h) ← markedPlay P pub (compile P pub (A pub)) (Hist.empty : Seen u cap M)
  return decide (m ∈ h.entries j)

private theorem erase_coins (b : Bool) (p : ProbComp α) :
    erase (D:=M × S) (K:=R) b (liftM p) = liftM p := by
  induction p using OracleComp.inductionOn with
  | pure x => simp
  | failure => simp
  | query_bind j a k ih =>
    change erase b ((liftM (query (spec:=PublicOracles (((M × S) ⊕ (M × S)) →ₒ R)) (.inl j) a)) >>=
      fun y => (liftM (k y) : Prog (M × S) R α)) = _
    rw [erase_bind]
    change (coin j a >>= fun x => erase b (liftM (k x))) = _
    simp only [ih,monadLift_bind]
    rfl

private theorem erase_keys (P : STU.Base PK SK C M R) (b : Bool) (u : ℕ) :
    erase (D:=M × S) (K:=R) b (drawKeys (liftM P.keygen) u) = drawKeys (scheme P S b).keygen u := by
  induction u with
  | zero => simp [drawKeys]
  | succ u ih => simp only [drawKeys,erase_bind,erase_pure,erase_coins,ih,scheme]

theorem embed_public (P : Games.PKE (H M S R) PK SK (C × S) M) (keys : Fin u → PK × SK)
    (i : ℕ ⊕ Unit) (x : (PublicOracles (H M S R)).domain i)
    (k : (PublicOracles (H M S R)).range i → OracleComp (PublicOracles (H M S R) ++ₒ OWSpec u (C × S)) α)
    (h : Seen u cap M) :
    play (pcaHandler P keys) (STFigure6.embed (liftM (query (spec:=PublicOracles (H M S R) ++ₒ OWSpec u (C × S)) (.inl i) x) >>= k)) h =
      (liftM (query (spec:=PublicOracles (H M S R)) i x) >>= fun y => play (pcaHandler P keys) (STFigure6.embed (k y)) h) := by
  change play _ (liftM (query (spec:=Full u M S C R) (.inl i) x) >>= _) h = _
  simp only [play,simulateQ_query_bind,StateT.run_bind,Function.comp_apply]
  change (((StateT.lift (OracleComp.lift (query i x))).run h) >>= _) = _
  simp only [StateT.run_lift,bind_assoc,pure_bind]
  rfl

theorem embed_challenge (P : Games.PKE (H M S R) PK SK (C × S) M) (keys : Fin u → PK × SK)
    (j : Fin u) (k : C × S → OracleComp (PublicOracles (H M S R) ++ₒ OWSpec u (C × S)) α)
    (h : Seen u cap M) :
    play (pcaHandler P keys) (STFigure6.embed (liftM (query (spec:=PublicOracles (H M S R) ++ₒ OWSpec u (C × S)) (.inr ()) j) >>= k)) h =
      (if room : (h.entries j).length < cap then do
        let m ← liftM (Games.uniform M)
        let ct ← P.enc (keys j).1 m
        play (pcaHandler P keys) (STFigure6.embed (k ct)) (h.record j m room)
       else failure) := by
  change play _ (liftM (query (spec:=Full u M S C R) (.inr (.inl ())) j) >>= _) h = _
  simp only [play,simulateQ_query_bind,StateT.run_bind,Function.comp_apply]
  change ((challenge j _ h) >>= _) = _
  by_cases room : (h.entries j).length < cap
  · simp only [challenge,dif_pos room,bind_assoc,pure_bind]; rfl
  · simp [challenge,room]

private theorem erase_play (P : STU.Base PK SK C M R) (b : Bool) (ks : Fin u → PK × SK)
    (A : OracleComp (PublicOracles (H M S R) ++ₒ OWSpec u (C × S)) α) (h : Seen u cap M) :
    erase b (markedPlay P (fun j => (ks j).1) A h) =
      play (pcaHandler (scheme P S b) ks) (STFigure6.embed A) h := by
  induction A using OracleComp.inductionOn generalizing h with
  | pure x => rfl
  | failure => rfl
  | query_bind i x k ih =>
    cases i with
    | inl i =>
      rw [embed_public]
      change erase b (forward.impl (query i x) >>= _) = _
      rw [erase_bind]
      congr 1
      · rcases i with n | ⟨⟩ <;> simp only [forward,tag,erase,simulateQ_query] <;> rfl
      · funext y; exact ih y h
    | inr i =>
      cases i
      rw [embed_challenge]
      by_cases room : (h.entries x).length < cap
      · change erase b (if hh : (h.entries x).length < cap then _ else _) = _
        rw [dif_pos room,dif_pos room]
        cases b <;> simp only [scheme,PKE.enc,erase_bind,erase_coins,erase_chal,bind_assoc,pure_bind,
          Bool.false_eq_true,if_false,if_true] <;>
          (congr 1; funext m; congr 1; funext s; congr 1; funext r; exact ih _ _)
      · change erase b (if hh : (h.entries x).length < cap then _ else _) = _
        simp [room]

/-- Both interpretations are the existing full Figure 6 game with its private
message history and cap, for the explicitly compiled public check simulation. -/
theorem erase_marked (P : STU.Base PK SK C M R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Full u M S C R) (Fin u × M)) (b : Bool) :
    erase b (marked P u cap A) = Games.owPCA (scheme P S b) u cap
      (fun pub => STFigure6.embed (compile P pub (A pub))) := by
  unfold marked Games.owPCA Games.owPCATrace
  simp only [erase_bind,erase_pure,erase_keys,bind_assoc,pure_bind]
  congr 1
  funext keys
  rw [erase_play]

variable [DecidableEq S] [Fintype R]
/-- The cost of replacing all challenge encryption coins is the probability of
an overlap in the stopped independent-coins experiment. -/
theorem coin_gap (P : STU.Base PK SK C M R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Full u M S C R) (Fin u × M)) :
    let g := fun b => runROM (Games.owPCA (scheme P S b) u cap (fun pub => STFigure6.embed (compile P pub (A pub))))
    |Games.searchAdvantage (g false) - Games.searchAdvantage (g true)| ≤
      (probOutput (touch (marked P u cap A)) true).toReal := by
  intro g
  have h := challenge_gap (marked P u cap A)
  simpa only [world,erase_marked,g,searchAdvantage] using h

theorem search_to_indCPA (P : STU.Base PK SK C M R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Full u M S C R) (Fin u × M)) (dummy : M)
    (ok : probFailure (runROM (Games.indCPA (scheme P S true) u cap
      (reduction (cap:=cap) dummy (fun pub => compile P pub (A pub))))) = 0) :
    Games.searchAdvantage (runROM (Games.owPCA (scheme P S false) u cap
      (fun pub => STFigure6.embed (compile P pub (A pub))))) ≤
      Games.indAdvantage (runROM (Games.indCPA (scheme P S true) u cap
        (reduction (cap:=cap) dummy (fun pub => compile P pub (A pub))))) ok +
        (cap:ℝ)/Fintype.card M + (probOutput (touch (marked P u cap A)) true).toReal := by
  have gap := coin_gap P u cap A
  dsimp only at gap
  have up := (abs_le.mp gap).2
  have bound := STFigure6.challenge_only_owPCA_to_indCPA (scheme P S true)
    (fun pub => compile P pub (A pub)) dummy ok
  linarith

/-- Base PKE with independent uniform encryption randomness; the public G
interface is available to the adversary. Base encryption does not query it. -/
def basePKE (P : STU.Base PK SK C M R) : Games.PKE (H M S R) PK SK C M where
  keygen := liftM P.keygen
  encrypt pk m := do return P.enc pk m (← liftM ($ᵗ R))
  decrypt sk c := pure (P.dec sk c)

theorem fresh_eq (P : STU.Base PK SK C M R) :
    scheme P S true = SaltPostprocess.prepend (basePKE P) (liftM (Games.uniform S)) := by
  unfold scheme basePKE SaltPostprocess.prepend
  simp only [PKE.enc,PKE.dec,if_true,bind_assoc,pure_bind]

def toBase (P : STU.Base PK SK C M R) (cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Full u M S C R) (Fin u × M)) (dummy : M) :=
  SaltPostprocess.reduce cap (liftM (Games.uniform S) : PublicComp (H M S R) S)
    (reduction (cap:=cap) dummy (fun pub => compile P pub (A pub)))

/-- The ideal-world IND reduction needs just the original base encryption
scheme. Its wrapper supplies the independent published salt on each valid
challenge. This step starts after public re-encryption has replaced the
secret check; the remaining first-overlap event is explicit. -/
theorem to_base_ind (P : STU.Base PK SK C M R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Full u M S C R) (Fin u × M)) (dummy : M)
    (ok : probFailure (runROM (Games.indCPA (basePKE P) u cap (toBase P cap A dummy))) = 0) :
    Games.searchAdvantage (runROM (Games.owPCA (scheme P S false) u cap
      (fun pub => STFigure6.embed (compile P pub (A pub))))) ≤
      Games.indAdvantage (runROM (Games.indCPA (basePKE P) u cap (toBase P cap A dummy))) ok +
        (cap:ℝ)/Fintype.card M + (probOutput (touch (marked P u cap A)) true).toReal := by
  have eqn : Games.indCPA (scheme P S true) u cap (reduction (cap:=cap) dummy (fun pub => compile P pub (A pub))) =
      Games.indCPA (basePKE P) u cap (toBase P cap A dummy) := by
    rw [fresh_eq,SaltPostprocess.indCPA_eq]
    rfl
  have ok' : probFailure (runROM (Games.indCPA (scheme P S true) u cap
      (reduction (cap:=cap) dummy (fun pub => compile P pub (A pub))))) = 0 := by rw [eqn]; exact ok
  have h := search_to_indCPA P u cap A dummy ok'
  simpa only [Games.indAdvantage,eqn] using h

end
end Frodo.Security.STCoinReplace
