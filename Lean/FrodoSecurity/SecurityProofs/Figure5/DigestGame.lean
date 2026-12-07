import SecurityProofs.Figure5.Digest

/-! The one-user experiment with an explicitly programmable G₁ digest,
including arbitrary public-oracle programs before and after the challenge. -/
namespace Frodo.Security.Figure5Digest
open Games OracleComp OracleSpec Figure5Public Figure5Game
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {D R K SS PK SK C S M Z X Y : Type}

abbrev Before (PK D R K SS X : Type) := PK → PublicComp (Raw D R K SS) X
abbrev After (PK C S D R K SS X : Type) := X → PK → C×S → SS → PublicComp (Raw D R K SS) Bool

/-- Public queries can be interleaved before and after the challenge.
The suffix receives the state chosen by the prefix and the challenge pair. -/
def staged (pre : Before PK D R K SS X) (post : After PK C S D R K SS X) (pub : Fin 1 → PK) :
    OracleComp (Source 1 D R K SS C S) Bool := do
  let x ← Figure5Public.forward (ccaSpec 1 (C×S) SS) (pre (pub 0))
  let (ct,z) ← OracleComp.lift (query (spec:=Source 1 D R K SS C S) (.inr (.inl ())) (0:Fin 1))
  Figure5Public.forward (ccaSpec 1 (C×S) SS) (post x (pub 0) ct z)

def given (w : Wire PK C M S D K Z) (pre : D → Figure5Prefix.Prefix PK R K SS X)
    (post : D → Figure5Prefix.Suffix PK C S R K SS X) : Attack 1 PK D R K SS C S :=
  staged (fun pk => do
    let d ← hquery .G₁ (w.pk pk)
    let x ← embed (pre d pk)
    pure (d,x)) (fun dx pk ct z => embed (post dx.1 dx.2 pk ct z))

def frozen (w : Wire PK C M S D K Z) (d : D) : Wire PK C M S D K Z :=
  { w with digest := fun _ => w.digest d }

variable [DecidableEq C] [DecidableEq S] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
  [Fintype Z] [Nonempty Z] [Fintype SS] [Nonempty SS]

def transcript (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pre : Before PK D R K SS X) (post : After PK C S D R K SS X) (pk : PK) (b : Bool) :
    PublicComp (Raw D R K SS) Bool := do
  let x ← pre pk
  let (ct,v) ← (saltedFO (SS:=SS) P w).encaps pk
  let z ← liftM (uniform SS)
  let ans ← post x pk ct (if b then z else v)
  pure (ans == b)

private theorem next_public {I J : Type} {O : OracleSpec I} {Q : OracleSpec J}
    (handler : QueryImpl Q (Handler O Y)) (p : PublicComp O X)
    (f : X → OracleComp (PublicOracles O ++ₒ Q) Bool) (s : Y) :
    Games.play handler (Figure5Public.forward Q p >>= f) s =
      (p >>= fun x => Games.play handler (f x) s) := by
  unfold Games.play
  rw [simulateQ_bind,StateT.run_bind]
  change (Games.play handler (Figure5Public.forward Q p) s >>= _) = _
  rw [public_play]; simp only [bind_assoc,pure_bind,Function.comp_def]

private theorem game_step (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pre : Before PK D R K SS X) (post : After PK C S D R K SS X)
    (b : Bool) (ks : Keys 1 PK SK Z D) :
    (Games.play (ccaHandler (saltedFO P w) ks b) (staged pre post fun j => (ks j).1)
      (Hist.empty : Hist 1 1 (C×S)) >>= fun v => pure (v.1 == b)) = transcript P w pre post (ks 0).1 b := by
  unfold staged transcript
  rw [next_public,bind_assoc]
  apply congrArg (fun f => pre (ks 0).1 >>= f); funext x
  unfold Games.play
  erw [simulateQ_query_bind,StateT.run_bind]
  simp only [bind_assoc,Function.comp_def]
  let h : Hist 1 1 (C×S) := Hist.empty
  change ((Games.challenge (0 : Fin 1) _ h) >>= _) = _
  rw [Games.challenge,dif_pos (show (h.entries 0).length < 1 by exact Nat.zero_lt_succ 0)]
  simp only [bind_assoc,pure_bind]
  apply congrArg (fun f => (saltedFO (SS:=SS) P w).encaps (ks 0).1 >>= f)
  funext e; obtain ⟨ct,v⟩ := e
  apply congrArg (fun f => (liftM (uniform SS) : PublicComp (Raw D R K SS) SS) >>= f)
  funext z
  change (Games.play _ (Figure5Public.forward (ccaSpec 1 (C×S) SS) (post x (ks 0).1 ct (if b then z else v))) _
      >>= fun y => pure (y.1 == b)) = _
  rw [public_play]
  simp only [bind_assoc,pure_bind]

private theorem open_source (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pre : Before PK D R K SS X) (post : After PK C S D R K SS X) :
    indCCA (saltedFO P w) 1 1 (staged pre post) =
      (do let b ← liftM (uniform Bool)
          let k ← liftM P.keygen
          let _ ← (liftM (uniform Z) : PublicComp (Raw D R K SS) Z)
          let _ ← hquery .G₁ (w.pk k.1)
          transcript P w pre post k.1 b) := by
  simp only [indCCA,indCCAFixed,drawKeys,pure_bind,bind_assoc]
  apply congrArg (fun f => (liftM (uniform Bool) : PublicComp (Raw D R K SS) Bool) >>= f); funext b
  change ((saltedFO P w).keygen >>= fun pair => _) = _
  simp_rw [game_step]
  simp only [saltedFO,sfoKeyAt,bind_assoc,pure_bind]
  rfl

variable [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

/-- The first honest key hash is operator conditioning for any two-stage
participant. The private setup law retains its actual random bit, base
keypair and fallback sampler. -/
theorem closed_staged (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pre : Before PK D R K SS X) (post : After PK C S D R K SS X) :
    runROM (indCCA (saltedFO P w) 1 1 (staged pre post)) =
      (uniform Bool >>= fun b => P.keygen >>= fun k => uniform Z >>= fun _ => ($ᵗ D) >>= fun d =>
        runROM (force (w.pk k.1) d (transcript P w pre post k.1 b))) := by
  rw [open_source]
  simp only [closed_coin]
  congr 1; funext b
  congr 1; funext k
  congr 1; funext _
  exact reveal_first (w.pk k.1) (fun _ => transcript P w pre post k.1 b)

end
end Frodo.Security.Figure5Digest
