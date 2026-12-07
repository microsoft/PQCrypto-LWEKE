import SecurityProofs.Figure5.MaskLaw
import SecurityProofs.Figure5.MaskPublicPrefix

/-! Move a genuine two-phase attacker behind a single challenge. Stop with a
fixed guess on a prechallenge decapsulation of the future ciphertext. -/
namespace Frodo.Security.Figure5MaskReplay
open Games OracleComp OracleSpec Figure5Game Figure5DecapGuess Figure5DecapGuessROMGame Figure5DecapGuessCCA USimulation
open Figure5Mask (Oracles Pre Post Q)
open scoped Classical ENNReal
noncomputable section
set_option maxHeartbeats 1200000
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K Z SS X : Type}

def remember (i : (ℕ ⊕ HashIndex) ⊕ Unit) (x : (Q D R K SS C S).domain i) (seen : List (C×S)) : List (C×S) :=
  match i,x with | .inl _,_ => seen | .inr (),ct => ct::seen

/-- Record every attempted prechallenge decapsulation, retaining the prefix of
queries even when the program subsequently fails. -/
def trace [DecidableEq C] (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK) (sk : SK) (fb : Z)
    (a : OracleComp (Q D R K SS C S) X) : List (C×S) → PublicComp (Oracles D R K SS) (Option X × List (C×S)) :=
  a.construct' (fun x seen => pure (some x,seen)) (fun i x _ k seen => do
    let v ← (Figure5Mask.expandQuery P w pk sk fb).impl (query i x)
    k v (remember i x seen)) (fun seen => pure (none,seen))

/-- The real prefix and the subsequent honest challenge use one shared ROM. -/
def replayGame [DecidableEq C] [DecidableEq S] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
    [Fintype Z] [Nonempty Z] [Fintype SS] [Nonempty SS]
    [SelectableType D] [SelectableType (R×K)] [SelectableType SS]
    (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pre : Pre PK D R K SS C S X) : ProbComp Bool := do
  let (pk,sk) ← P.keygen
  let fb ← uniform Z
  runROM (do
    let (_,seen) ← trace P w pk sk fb (pre pk) []
    let (ct,_) ← (saltedFO (SS:=SS) P w).encaps pk
    return decide (ct ∈ seen))

/-- Run a prefix after seeing the challenge. Honest decapsulation is forwarded
for each earlier candidate until the candidate is the issued ciphertext. -/
def guard [DecidableEq C] [DecidableEq S] (ct : C×S) (k : X → OracleComp (Full D R K SS C S) Bool)
    (a : OracleComp (Q D R K SS C S) X) : OracleComp (Full D R K SS C S) Bool :=
  a.construct' k (fun i x _ next => match i,x,next with
    | .inl j,x,f => OracleComp.lift (query (spec:=Full D R K SS C S) (.inl j) x) >>= f
    | .inr (),y,f => if y = ct then pure true else OracleComp.lift (query (spec:=Full D R K SS C S) (.inr (.inr ())) (0,y)) >>= f) failure

def observer [DecidableEq C] [DecidableEq S] (pre : Pre PK D R K SS C S X) (post : Post PK D R K SS C S X) :
    Observer PK D R K SS C S := fun pk ct z => guard ct (fun x => post x pk ct z) (pre pk)

def projected (cost : (ℕ⊕HashIndex)⊕(Unit⊕Unit) → ℕ) : (ℕ⊕HashIndex)⊕Unit → ℕ
  | .inl i => cost (.inl i) | .inr () => cost (.inr (.inr ()))

/-- Cutting off a future replay never increases any nonnegative query count. -/
theorem guard_budget [DecidableEq C] [DecidableEq S] (cost : (ℕ⊕HashIndex)⊕(Unit⊕Unit) → ℕ)
    (ct : C×S) (k : X → OracleComp (Full D R K SS C S) Bool) (a : OracleComp (Q D R K SS C S) X) (q : ℕ)
    (h : Within cost (Figure5Mask.send a >>= k) q) : Within cost (guard ct k a) q := by
  induction a using OracleComp.inductionOn generalizing q with
  | pure | failure => exact h
  | query_bind i x ta ih =>
    rcases i with i|⟨⟩
    · change Within cost ((OracleComp.lift (query (spec:=Full D R K SS C S) (.inl i) x) >>= fun v => Figure5Mask.send (ta v)) >>= k) q at h
      rw [bind_assoc] at h
      exact ⟨h.1,fun v => ih v _ (h.2 v)⟩
    · change Within cost ((OracleComp.lift (query (spec:=Full D R K SS C S) (.inr (.inr ())) (0,x)) >>= fun v => Figure5Mask.send (ta v)) >>= k) q at h
      rw [bind_assoc] at h
      change Within cost (if x = ct then pure true else _) q
      split
      · trivial
      · exact ⟨h.1,fun v => ih v _ (h.2 v)⟩

theorem send_budget (cost : (ℕ⊕HashIndex)⊕(Unit⊕Unit) → ℕ) (a : OracleComp (Q D R K SS C S) X) (q : ℕ)
    (hp : Within (projected cost) a q) : Within cost (Figure5Mask.send a) q := by
  induction a using OracleComp.inductionOn generalizing q with
  | pure | failure => trivial
  | query_bind i x k ih =>
    rcases i with i|⟨⟩ <;> exact ⟨hp.1,fun v => ih v _ (hp.2 v)⟩

end
end Frodo.Security.Figure5MaskReplay
