import SecurityProofs.Figure5.PublicSetup
import SecurityProofs.Figure5.GameScore
import SecurityProofs.AppendixC.URepeated

/-! Challenge-first Figure 5 with the real raw three-oracle ROM. Public
post-challenge G₂/F queries may be any bitstrings. The monitored event is a
query at the actual digest/message/salt input of G₂. -/
namespace Frodo.Security.Figure5Public
open Games OracleComp OracleSpec DeferredSampling Figure5Split USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {D R K SS PK SK C M S Z α : Type}

def watch (a : Bits) (p : Post R K SS α) : Post R K SS Bool :=
  p.construct' (fun _ => pure false) (fun i x _ next => match i,x,next with
    | .inl (),b,k => if b = a then pure true else OracleComp.lift (query (.inl ()) b) >>= k
    | .inr (),b,k => OracleComp.lift (query (.inr ()) b) >>= k) (pure false)

theorem watch_run (a : Bits) (G : Bits → R×K) (v : R×K) (p : Post R K SS α) :
    run (Function.update G a v) (watch a p) = reveal a G p := by
  induction p using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind j b k ih =>
    rcases j with ⟨⟩|⟨⟩
    · change run _ (if b = a then pure true else
          OracleComp.lift (query (spec:=Spec Bits Bits R K SS) (.inl ()) b) >>= fun y => watch a (k y)) =
          (if b = a then pure true else reveal a G (k (G b)))
      by_cases e : b = a
      · rw [if_pos e,if_pos e]; rfl
      · rw [if_neg e,if_neg e]
        change run _ (watch a (k (Function.update G a v b))) = _
        rw [Function.update_of_ne e]; exact ih _
    · change (OracleComp.lift (query (spec:=Bits →ₒ SS) () b) >>= _) = _
      exact congrArg (fun f => OracleComp.lift (query (spec:=Bits →ₒ SS) () b) >>= f) (funext ih)

def tailRead (a : Bits) (k : SS → Post R K SS α) : Post R K SS α :=
  OracleComp.lift (query (spec:=Spec Bits Bits R K SS) (.inr ()) a) >>= k

private theorem as_real (G : Bits → R×K) (a : Bits) (r : R) (enc : K ↪ Bits)
    (A : SS → Post R K SS Bool) [Fintype K] [Nonempty K] [SelectableType K] [SelectableType SS] :
    mean (fun k : K => Pr (lazyGame ∅ (run (Function.update G a (r,k)) (tailRead (enc k) A)))) =
      Pr (real a G r enc A) := by
  unfold real; rw [Pr,uniform_then]; rfl

variable [Fintype D] [Nonempty D] [SelectableType D] [Fintype R] [Nonempty R] [SelectableType R]
  [Fintype K] [Nonempty K] [SelectableType K] [Fintype SS] [Nonempty SS] [SelectableType SS]
  [SelectableType (R×K)] [DecidableEq SS]

def realAt (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK) (m : M) (s : S)
    (A : Observe C S R K SS) : PublicComp (H D R K SS) Bool := do
  let (ct,z) ← sfoEncAt P w pk m s
  embed (A ct z)

def randomAt (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK) (m : M) (s : S)
    (A : Observe C S R K SS) : PublicComp (H D R K SS) Bool := do
  let (ct,_) ← sfoEncAt (SS:=SS) P w pk m s
  let z ← liftM ($ᵗ SS)
  embed (A ct z)

def addr (w : Wire PK C M S D K Z) (m : M) (s : S) (d : D) := w.digest d ++ w.msg m ++ w.salt s

/-- The ideal challenge word is fresh. Stop before returning the first
observer query at the very G₂ input used by the honest challenge. -/
def revealAt (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK) (m : M) (s : S)
    (A : Observe C S R K SS) : PublicComp (H D R K SS) Bool := do
  let z ← liftM ($ᵗ SS)
  setup (w.pk pk) (addr w m s) (fun d r _ => watch (addr w m s d) (A (P.encrypt pk m r,s) z))

private def independent (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK) (m : M) (s : S)
    (A : Observe C S R K SS) : PublicComp (H D R K SS) Bool := do
  let z ← liftM ($ᵗ SS)
  setup (w.pk pk) (addr w m s) (fun _ r _ => A (P.encrypt pk m r,s) z)

local instance fh (i : HashIndex) : Fintype ((H D R K SS).range i) := by
  cases i <;> dsimp [H,hashSpec,OracleSpec.range] <;> infer_instance
local instance nh (i : HashIndex) : Nonempty ((H D R K SS).range i) := by
  cases i <;> dsimp [H,hashSpec,OracleSpec.range] <;> infer_instance

private theorem random_erase (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK) (m : M)
    (s : S) (A : Observe C S R K SS) :
    Pr (runROM (randomAt P w pk m s A)) = Pr (runROM (independent P w pk m s A)) := by
  apply congrArg ENNReal.toReal
  apply ROMExt.probOutput_congr
  intro T
  apply congrArg (fun p : ProbComp Bool => probOutput p true)
  unfold randomAt independent setup sfoEncAt
  simp only [JointROM.fixed,simulateQ_bind,simulateQ_pure,hquery,simulateQ_query_bind,
    Function.comp_def,bind_assoc,pure_bind]
  rfl

private theorem real_setup (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK) (m : M)
    (s : S) (A : Observe C S R K SS) : realAt P w pk m s A =
      setup (w.pk pk) (addr w m s) (fun _ r k =>
        tailRead (w.ct (P.encrypt pk m r) ++ w.salt s ++ w.key k) (A (P.encrypt pk m r,s))) := by
  simp only [realAt,sfoEncAt,setup,addr,bind_assoc,pure_bind]
  congr 1

theorem closed_coin {I X Y : Type} {O : OracleSpec I} [DecidableEq I] [O.DecidableEq]
    [∀ i, SelectableType (O.range i)] (d : ProbComp X) (k : X → PublicComp O Y) :
    runROM ((liftM d : PublicComp O X) >>= k) = (d >>= fun x => runROM (k x)) := by
  induction d using OracleComp.inductionOn with
  | pure => simp
  | failure => simp [runROM,StateT.run'_eq,StateT.run_failure']
  | query_bind n t f ih =>
    cases t
    simp only [monadLift_bind, bind_assoc]
    have hl : JointROM.close (∅ : O.QueryCache)
        ((liftM (liftM (query (spec:=unifSpec) n ()) : ProbComp _) : PublicComp O _) >>=
          fun y => (liftM (f y) : PublicComp O X) >>= k) =
        (liftM (query (spec:=unifSpec) n ()) : ProbComp _) >>=
          fun y => JointROM.close ∅ ((liftM (f y) : PublicComp O X) >>= k) :=
      JointROM.private_step ∅ n () (fun y => (liftM (f y) : PublicComp O X) >>= k)
    exact hl.trans (congrArg _ (funext ih))

private theorem order {X Y V W : Type} [Fintype X] [Fintype Y] [Fintype V] [Fintype W]
    (f : X → Y → V → W → SS → ℝ) :
    mean (fun z => mean (fun x => mean (fun y => mean (fun v => mean (fun w => f x y v w z))))) =
      mean (fun x => mean (fun y => mean (fun v => mean (fun w => mean (f x y v w))))) := by
  rw [mean_comm]; apply congrArg mean; funext x
  rw [mean_comm]; apply congrArg mean; funext y
  rw [mean_comm]; apply congrArg mean; funext v
  rw [mean_comm]

private theorem mix_setup_mean (pub : Bits) (a : D → Bits) (p : SS → D → R → K → Post R K SS Bool)
    (cv : Finset Bits) (cov : ∀ z d r k, support (p z d r k) ⊆ cv) :
    Pr (runROM ((liftM ($ᵗ SS) : PublicComp (H D R K SS) SS) >>= fun z => setup pub a (p z))) =
      mean (fun d => mean (fun T : cv → R×K => mean (fun r => mean (fun k => mean (fun z =>
        Pr (lazyGame ∅ (run (Function.update (base cv T) (a d) (r,k)) (p z d r k)))))))) := by
  rw [closed_coin,Pr,uniform_then,← order]
  exact congrArg mean (funext fun z => setup_mean pub a (p z) cv (cov z))

/-- The real and independent post-challenge word in the literal Figure 5
encapsulation can be distinguished only by asking G₂ at the challenge input
or guessing the independent prekey in one of the qF final-hash requests. -/
theorem wire_gap_raw (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (inj : Function.Injective w.key) (pk : PK) (m : M) (s : S) (A : Observe C S R K SS)
    (qF : ℕ) (budget : ∀ ct z, Within cost (A ct z) qF) :
    |Pr (runROM (realAt P w pk m s A)) - Pr (runROM (randomAt P w pk m s A))| ≤
      Pr (runROM (revealAt P w pk m s A)) + (qF:ℝ) / Fintype.card K := by
  let a := addr w m s
  let B := fun r => A (P.encrypt pk m r,s)
  let cv := Finset.univ.biUnion (fun d : D => Finset.univ.biUnion (fun r : R =>
    Finset.univ.biUnion (fun z : SS => support (B r z) ∪ support (watch (a d) (B r z)))))
  have cov (d : D) (r : R) (z : SS) : support (B r z) ∪ support (watch (a d) (B r z)) ⊆ cv :=
    fun _ h => Finset.mem_biUnion.mpr ⟨d,by simp, Finset.mem_biUnion.mpr
      ⟨r,by simp,Finset.mem_biUnion.mpr ⟨z,by simp,h⟩⟩⟩
  let pre := fun r => w.ct (P.encrypt pk m r) ++ w.salt s
  let enc := fun r => finalAddress (pre r) (⟨w.key,inj⟩ : K ↪ Bits)
  let av := fun (f : D → (cv → R×K) → R → ℝ) => mean (fun d => mean fun T => mean (f d T))
  let re := fun d (T : cv → R×K) r => Pr (real (a d) (base cv T) r (enc r) (B r))
  let idl := fun d (T : cv → R×K) r => Pr (ideal (a d) (base cv T) r (B r))
  let seen := fun d (T : cv → R×K) r => Pr (revealed (a d) (base cv T) (B r))
  have hr : Pr (runROM (realAt P w pk m s A)) = av re := by
    rw [real_setup,setup_mean _ _ _ cv]
    · apply congrArg mean; funext d; apply congrArg mean; funext T; apply congrArg mean; funext r
      exact as_real (base cv T) (a d) r (enc r) (B r)
    · intro d r k b hb
      change b ∈ Finset.univ.biUnion (fun z : SS => support (B r z)) at hb
      obtain ⟨z,_,hz⟩ := Finset.mem_biUnion.mp hb
      exact cov d r z (Finset.mem_union_left _ hz)
  have hi : Pr (runROM (randomAt P w pk m s A)) = av idl := by
    rw [random_erase,independent,mix_setup_mean _ _ _ cv (fun z d r k => Finset.subset_union_left.trans (cov d r z))]
    apply congrArg mean; funext d; apply congrArg mean; funext T; apply congrArg mean; funext r
    dsimp only [av,idl,ideal,Pr]; simp_rw [uniform_then]; rfl
  have he : Pr (runROM (revealAt P w pk m s A)) = av seen := by
    rw [revealAt,mix_setup_mean _ _ _ cv (fun z d r k => Finset.subset_union_right.trans (cov d r z))]
    apply congrArg mean; funext d; apply congrArg mean; funext T; apply congrArg mean; funext r
    change mean (fun k : K => mean (fun z : SS => Pr (lazyGame ∅
      (run (Function.update (base cv T) (a d) (r,k)) (watch (a d) (B r z)))))) =
      Pr (revealed (a d) (base cv T) (B r))
    simp only [watch_run,mean_const,revealed,Pr,uniform_then]
  rw [hr,hi,he]
  let b := (qF:ℝ) / Fintype.card K
  have bound (d : D) (T : cv → R×K) (r : R) : |re d T r - idl d T r| ≤ seen d T r + b :=
    gap (a d) (base cv T) r (enc r) (B r) qF (budget _)
  unfold av
  rw [mean_sub]; apply (abs_mean_le _).trans
  calc
    _ ≤ mean (fun d => mean (fun T => mean (seen d T) + b)) := by
      apply mean_le; intro d; rw [mean_sub]; apply (abs_mean_le _).trans
      apply mean_le; intro T; rw [mean_sub]
      exact (abs_mean_le _).trans ((mean_le _ _ (bound d T)).trans_eq (URepeated.mean_plus b (seen d T)))
    _ = _ := by simp only [URepeated.mean_plus,b]

variable [DecidableEq C] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype Z] [Nonempty Z]

/-- Give the observer one ciphertext from the saltedFO encapsulator. On the
random branch retain the real ciphertext and replace the shared word. -/
def branch (random : Bool) (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pk : PK) (A : Observe C S R K SS) : PublicComp (H D R K SS) Bool := do
  let (ct,z) ← (saltedFO (SS:=SS) P w).encaps pk
  if random then do
    let fresh ← liftM ($ᵗ SS)
    embed (A ct fresh)
  else embed (A ct z)

def revealBranch (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK)
    (A : Observe C S R K SS) : ProbComp Bool := do
  let m ← uniform M
  let s ← uniform S
  runROM (revealAt P w pk m s A)

private theorem branch_draw (b : Bool) (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pk : PK) (A : Observe C S R K SS) :
    runROM (branch b P w pk A) =
      (uniform M >>= fun m => uniform S >>= fun s =>
        runROM (if b then randomAt P w pk m s A else realAt P w pk m s A)) := by
  cases b <;> simp only [branch,saltedFO,bind_assoc,closed_coin,Bool.false_eq_true,if_false,if_true,
    randomAt,realAt]

/-- The challenge message and salt are sampled by the actual Figure 5
encapsulator. Only injectivity of the serialized prekey is required. -/
theorem saltedFO_gap (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (inj : Function.Injective w.key) (pk : PK) (A : Observe C S R K SS)
    (qF : ℕ) (budget : ∀ ct z, Within cost (A ct z) qF) :
    |Pr (runROM (branch false P w pk A)) - Pr (runROM (branch true P w pk A))| ≤
      Pr (revealBranch P w pk A) + (qF:ℝ) / Fintype.card K := by
  simp only [branch_draw,if_true,Bool.false_eq_true,if_false,revealBranch]
  let b := (qF:ℝ) / Fintype.card K
  have hb : 0 ≤ b := by dsimp [b]; positivity
  apply mixture_gap (uniform M) _ _ _ b hb
  exact fun m => mixture_gap (uniform S) _ _ _ b hb
    (fun s => wire_gap_raw P w inj pk m s A qF budget)

end
end Frodo.Security.Figure5Public
