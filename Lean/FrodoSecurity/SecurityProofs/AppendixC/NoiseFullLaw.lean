import SecurityProofs.Shared.NoiseTapeLaw

/-! A finite family of independently sampled, persistent expansion rows can
be revealed in the order chosen by the adversary. The proof is on the full
output law and permits coefficient distributions with infinite support. -/
namespace Frodo.Security.NoiseFullLaw
open OracleComp OracleSpec AdaptiveNoise
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {D X R : Type} (Seed Slot : D → Type)
abbrev Assignment (X : Type) := (a : Sigma Seed) → Slot a.1 → X

def fixedTree (T : Assignment Seed Slot X) : Program Seed Slot X R → PMF R
  | .pure r => PMF.pure r
  | .roll (.query (.inl d) seed) k => fixedTree T (k (T ⟨d,seed⟩))
  | .roll (.query (.inr n) _) k => (PMF.uniformOfFintype (Fin (n+1))).bind fun v => fixedTree T (k v)

private def fill (c : Cache Seed Slot X) (T : Assignment Seed Slot X) : Assignment Seed Slot X :=
  fun a => (c a.1 a.2).getD (T a)

variable [DecidableEq (Sigma Seed)] [∀ d, Fintype (Slot d)]

private theorem fill_update (c : Cache Seed Slot X) (d : D) (s : Seed d) (v : Slot d → X)
    (fresh : c d s = none) (T : Assignment Seed Slot X) :
    fill Seed Slot c (Function.update T ⟨d,s⟩ v) = fill Seed Slot (c.cacheQuery d s v) T := by
  funext ⟨d',s'⟩
  by_cases same : d' = d
  · subst d'
    by_cases ss : s' = s
    · subst s'; simp [fill, fresh]
    · have ne : (⟨d,s'⟩ : Sigma Seed) ≠ ⟨d,s⟩ := by simpa using ss
      simp [fill, Function.update_of_ne ne, ss]
  · have ne : (⟨d',s'⟩ : Sigma Seed) ≠ ⟨d,s⟩ := fun h => same (congrArg Sigma.fst h)
    simp [fill, Function.update_of_ne ne, same]

/-- Online expansion and a partially revealed full table have the same law
for every oracle tree and partial cache. The only property used of the
initial full table is independence under replacement of a chosen row. -/
theorem tree_law (μ : PMF X) (ρ : PMF (Assignment Seed Slot X))
    (swap : ∀ (a : Sigma Seed) (f : Assignment Seed Slot X → (Slot a.1 → X) → PMF R),
      ρ.bind (fun T => f T (T a)) =
        ((Hybrid.inds (Fintype.card (Slot a.1)) (fun _ => μ)).map (asSlots Slot a.1)).bind
          (fun v => ρ.bind (fun T => f (Function.update T a v) v)))
    (p : Program Seed Slot X R) (c : Cache Seed Slot X) :
    ρ.bind (fun T => fixedTree Seed Slot (fill Seed Slot c T) p) = runTree Seed Slot μ p c := by
  induction p generalizing c with
  | pure v =>
    change (ρ.bind fun _ => PMF.pure v) = PMF.pure v
    simp
  | roll q k ih =>
    cases q with
    | query j t =>
      cases j with
      | inr n =>
        change ρ.bind (fun T => (PMF.uniformOfFintype (Fin (n+1))).bind (fun v => fixedTree Seed Slot (fill Seed Slot c T) (k v))) =
          (PMF.uniformOfFintype (Fin (n+1))).bind _
        rw [PMF.bind_comm]
        exact congrArg (PMF.uniformOfFintype (Fin (n+1))).bind (funext fun v => ih v c)
      | inl d =>
        cases hv : c d t with
        | some v =>
          change ρ.bind (fun T => fixedTree Seed Slot (fill Seed Slot c T) (k (fill Seed Slot c T ⟨d,t⟩))) = _
          have hit (T : Assignment Seed Slot X) : fill Seed Slot c T ⟨d,t⟩ = v := by simp [fill,hv]
          simp only [hit,runTree,runQuery,hv]
          exact ih v c
        | none =>
          change ρ.bind (fun T => fixedTree Seed Slot (fill Seed Slot c T) (k (fill Seed Slot c T ⟨d,t⟩))) = _
          have fresh (T : Assignment Seed Slot X) : fill Seed Slot c T ⟨d,t⟩ = T ⟨d,t⟩ := by simp [fill,hv]
          simp only [fresh,runTree,runQuery,hv]
          rw [swap ⟨d,t⟩ (fun T v => fixedTree Seed Slot (fill Seed Slot c T) (k v)),PMF.bind_map]
          apply congrArg (Hybrid.inds _ (fun _ => μ)).bind; funext xs
          simp only [fill_update Seed Slot c d t _ hv]
          exact ih (asSlots Slot d xs) (c.cacheQuery d t (asSlots Slot d xs))

open Frodo.KEM (Profile)
private theorem coin_eval (n : ℕ) (q : Fin (n+1) → ProbComp R) :
    (evalDist (($[0..n]) >>= q)).run = (PMF.uniformOfFintype (Fin (n+1))).bind (fun v => (evalDist (q v)).run) := by
  rw [evalDist_bind,evalDist_uniformFin]
  simp [OptionT.bind,OptionT.lift,OptionT.mk,OptionT.run,bind,pure,PMF.bind_bind,PMF.pure_bind,Function.comp_def]


/-- Replay of the Frodo-specific OracleComp uses its actual VCVio fixed-table
interpreter, preserving its explicit failure result. -/
theorem profile_eval (p : Profile) (T : Assignment (profileSeed p) (slots p.n) ℤ)
    (q : OracleComp (profileOracle p) R) :
    (evalDist (NoiseTape.fixed (fun d s => T ⟨d,s⟩) q)).run = fixedTree (profileSeed p) (slots p.n) T q.run := by
  induction q using OracleComp.inductionOn with
  | pure v =>
    change (evalDist (pure v : ProbComp R)).run = PMF.pure (some v)
    rw [evalDist_pure]; rfl
  | failure =>
    change (evalDist (failure : ProbComp R)).run = PMF.pure none
    rw [evalDist_failure]; rfl
  | query_bind i a k ih =>
    cases i with
    | inl d =>
      unfold NoiseTape.fixed
      rw [simulateQ_query_bind]
      change (evalDist ((pure (T ⟨d,a⟩) : ProbComp _) >>= _)).run = _
      rw [pure_bind]
      exact ih _
    | inr n =>
      cases a
      change (evalDist (($[0..n]) >>= fun v => NoiseTape.fixed _ (k v))).run =
        (PMF.uniformOfFintype (Fin (n+1))).bind _
      rw [coin_eval]
      exact congrArg (PMF.uniformOfFintype (Fin (n+1))).bind (funext ih)

end
end Frodo.Security.NoiseFullLaw
