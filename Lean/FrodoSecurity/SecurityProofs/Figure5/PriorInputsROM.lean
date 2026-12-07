import SecurityProofs.Figure5.PriorInputs

/-! At the literal Figure 5 challenge instruction, the per-step probability
bound holds after conditioning on the entire partial three-oracle cache. -/
namespace Frodo.Security.Figure5PriorInputs
open Games OracleComp OracleSpec Figure5Game DeferredSampling UCCAAverage
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K Z SS X Y : Type}
abbrev Raw (D R K SS : Type) := hashSpec D R K SS
variable [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

private theorem pass (c : (Raw D R K SS).QueryCache) (p : ProbComp X) (f : X → PublicComp (Raw D R K SS) Y) :
    JointROM.close c ((liftM p : PublicComp (Raw D R K SS) X) >>= f) = (p >>= fun x => JointROM.close c (f x)) := by
  induction p using OracleComp.inductionOn with
  | pure | failure => simp [JointROM.close,StateT.run'_eq,StateT.run_failure']
  | query_bind n x k ih =>
    change JointROM.close c (((OracleComp.lift (query (spec:=PublicOracles (Raw D R K SS)) (.inl n) x)) >>=
      fun v => (liftM (k v) : PublicComp _ X)) >>= f) = _
    rw [bind_assoc]
    erw [JointROM.private_step (H:=Raw D R K SS) c n x]
    rw [bind_assoc]
    exact congrArg _ (funext ih)

private theorem atG₂ (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK) (c : (Raw D R K SS).QueryCache)
    (old : Finset Bits) (d : D) (m : M) (s : S) :
    JointROM.close c (do
      let v ← originalQuery .G₂ (Figure5Public.addr w m s d)
      return decide (finish w (P.encrypt pk m v.1) s v.2 ∈ old)) =
      readG₂ P w pk (c .G₂) old d m s := by
  let a := Figure5Public.addr w m s d
  cases eq : c .G₂ a with
  | some v =>
    erw [JointROM.hit_step (H:=Raw D R K SS) c .G₂ a v eq]
    dsimp only [a] at eq
    simp [JointROM.close,readG₂,answer,eq]
  | none =>
    erw [JointROM.miss_step (H:=Raw D R K SS) c .G₂ a eq]
    dsimp only [a] at eq
    simp [JointROM.close,readG₂,answer,eq]

private theorem atG₁ (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK) (c : (Raw D R K SS).QueryCache)
    (old : Finset Bits) (m : M) (s : S) :
    JointROM.close c (do
      let d ← originalQuery .G₁ (w.pk pk)
      let v ← originalQuery .G₂ (Figure5Public.addr w m s d)
      return decide (finish w (P.encrypt pk m v.1) s v.2 ∈ old)) =
      (answer (c .G₁ (w.pk pk)) >>= fun d => readG₂ P w pk (c .G₂) old d m s) := by
  cases eq : c .G₁ (w.pk pk) with
  | some v =>
    erw [JointROM.hit_step (H:=Raw D R K SS) c .G₁ _ v eq]
    simpa [answer] using atG₂ P w pk c old v m s
  | none =>
    erw [JointROM.miss_step (H:=Raw D R K SS) c .G₁ _ eq]
    apply congrArg (fun f => ($ᵗ D) >>= f); funext d
    have h := atG₂ P w pk (c.cacheQuery .G₁ (w.pk pk) d) old d m s
    exact h

variable [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]

/-- Full output equality for the raw-address test before the challenge's
final F read. G₁ hits and misses both leave the previous G₂ cells intact. -/
theorem prepare_law (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK) (c : (Raw D R K SS).QueryCache)
    (old : Finset Bits) :
    JointROM.close c (prepareEnc P w pk >>= fun e => pure (decide (e.2 ∈ old))) =
    (do let m ← uniform M
        let s ← uniform S
        let d ← answer (c .G₁ (w.pk pk))
        readG₂ P w pk (c .G₂) old d m s) := by
  simp only [prepareEnc,bind_assoc,pure_bind]
  rw [pass]
  apply congrArg (fun f => uniform M >>= f); funext m
  rw [pass]
  apply congrArg (fun f => uniform S >>= f); funext s
  exact atG₁ P w pk c old m s

variable [Fintype R] [Nonempty R] [Fintype K] [Nonempty K] [Fintype D]

theorem prepare_bound (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK)
    (separate : Figure5G2Collision.Separated w) (binds : Binds w) (c : (Raw D R K SS).QueryCache)
    (oldG oldF : Finset Bits) (covers : ∀ a, (c .G₂ a).isSome → a ∈ oldG) :
    (probOutput (JointROM.close c (prepareEnc P w pk >>= fun e => pure (decide (e.2 ∈ oldF)))) true).toReal ≤
      (oldG.card:ℝ)/((Fintype.card M:ℝ)*Fintype.card S) + (oldF.card:ℝ)/((Fintype.card S:ℝ)*Fintype.card K) := by
  rw [prepare_law]
  let d := answer (c .G₁ (w.pk pk))
  let f := fun m s v => readG₂ P w pk (c .G₂) oldF v m s
  let coins := uniform M >>= fun m => uniform S >>= fun s => (pure (m,s) : ProbComp _)
  have swap := STChance.output_comm coins d (fun z v => f z.1 z.2 v) true
  simp only [coins,bind_assoc,pure_bind] at swap
  change (probOutput (uniform M >>= fun m => uniform S >>= fun s => d >>= f m s) true).toReal ≤ _
  rw [swap]
  apply STChance.bounded_continuation _ _ _ (by positivity)
  intro v
  rw [uniform_mass]; simp_rw [uniform_mass]
  exact conditional P w pk separate binds (c .G₂) oldG oldF covers v

end
end Frodo.Security.Figure5PriorInputs
