import SecurityProofs.Figure5.PrefixBound

/-! Condition the three shared Figure 5 random oracles on the honest
public-key digest. Only the one G₁ cell is fixed. Every off-key G₁ cell
and the G₂/F tables retain their original lazy random-oracle semantics. -/
namespace Frodo.Security.Figure5Digest
open Games OracleSpec OracleComp Figure5Public Figure5Game
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {D R K SS X : Type}
abbrev Raw (D R K SS : Type) := hashSpec D R K SS

def handler (a : Bits) (d : D) : QueryImpl (PublicOracles (Raw D R K SS)) (PublicComp (Raw D R K SS)) where
  impl | query i v => match i,v with
  | .inl n,t => OracleComp.lift (query (spec:=PublicOracles (Raw D R K SS)) (.inl n) t)
  | .inr .G₁,x => if x = a then pure d else hquery .G₁ x
  | .inr .G₂,x => hquery .G₂ x
  | .inr .F,x => hquery .F x

def force (a : Bits) (d : D) (p : PublicComp (Raw D R K SS) X) := simulateQ (handler a d) p

private abbrev Cache (D R K SS : Type) := (Raw D R K SS).QueryCache

variable [SelectableType D] [SelectableType (R×K)] [SelectableType SS]

private theorem other (c : Cache D R K SS) (a : Bits) (d : D) (i : HashIndex)
    (x : (Raw D R K SS).domain i) (y : (Raw D R K SS).range i)
    (ne : (⟨i,x⟩ : (j : HashIndex) × (Raw D R K SS).domain j) ≠ ⟨.G₁,a⟩) :
    ((c.cacheQuery .G₁ a d).cacheQuery i x y) = ((c.cacheQuery i x y).cacheQuery .G₁ a d) := by
  funext j z
  cases i <;> cases j <;> simp_all [QueryCache.cacheQuery,Function.update,Raw,OracleSpec.domain,hashSpec]
  by_cases h : z = a <;> by_cases e : z = x <;> simp_all [Function.update]

private theorem value (c : Cache D R K SS) (a : Bits) (d : D) (i : HashIndex)
    (x : (Raw D R K SS).domain i)
    (ne : (⟨i,x⟩ : (j : HashIndex) × (Raw D R K SS).domain j) ≠ ⟨.G₁,a⟩) :
    (c.cacheQuery .G₁ a d) i x = c i x := by
  cases i <;> simp_all [QueryCache.cacheQuery,Function.update,Raw,OracleSpec.domain,hashSpec]

/-- An actual pre-populated G₁ cache cell agrees with the explicit
programming interpreter on every continuation, from every initial cache. -/
theorem conditioned (a : Bits) (d : D) (p : PublicComp (Raw D R K SS) X) (c : Cache D R K SS) :
    JointROM.close (c.cacheQuery .G₁ a d) p = JointROM.close c (force a d p) := by
  induction p using OracleComp.inductionOn generalizing c with
  | pure | failure => simp [force,JointROM.close,StateT.run'_eq,StateT.run_failure']
  | query_bind j t k ih =>
    rcases j with n | i
    · change JointROM.close _ (OracleComp.lift (query (spec:=PublicOracles (Raw D R K SS)) (.inl n) t) >>= k) = _
      erw [JointROM.private_step (H:=Raw D R K SS)]
      simp only [force,simulateQ_query_bind,Function.comp_def]
      erw [JointROM.private_step (H:=Raw D R K SS)]
      exact congrArg _ (funext fun v => ih v c)
    · let cell := (⟨i,t⟩ : (j : HashIndex) × (Raw D R K SS).domain j)
      by_cases h : cell = ⟨.G₁,a⟩
      · rcases i with ⟨⟩|⟨⟩|⟨⟩ <;> simp_all only [cell,Sigma.mk.inj_iff,heq_eq_eq,true_and,Sigma.mk.injEq,
          reduceCtorEq,false_and]
        subst t
        erw [JointROM.hit_step (H:=Raw D R K SS) (c.cacheQuery .G₁ a d) .G₁ a d (by simp)]
        simpa [force,handler,simulateQ_query_bind] using ih d c
      · have forwards : (handler (R:=R) (K:=K) (SS:=SS) a d).impl (query (.inr i) t) =
            OracleComp.lift (query (spec:=PublicOracles (Raw D R K SS)) (.inr i) t) := by
          cases i <;> simp_all [cell,handler,hquery]
        simp only [force,simulateQ_query_bind,forwards,Function.comp_def]
        cases reply : c i t with
        | some y =>
          erw [JointROM.hit_step (H:=Raw D R K SS) _ i t y ((value c a d i t h).trans reply),
              JointROM.hit_step (H:=Raw D R K SS) c i t y reply]
          exact ih y c
        | none =>
          erw [JointROM.miss_step (H:=Raw D R K SS) _ i t ((value c a d i t h).trans reply),
              JointROM.miss_step (H:=Raw D R K SS) c i t reply]
          apply congrArg (fun f => ($ᵗ ((Raw D R K SS).range i)) >>= f)
          funext y
          rw [other c a d i t y h]
          exact ih y _

/-- First reveal the honest digest at the public-key bytes. Thereafter a fresh
private uniform digest and a single forced cell reproduce the complete raw
experiment, including failures and caches shared across phases. -/
theorem reveal_first (a : Bits) (p : D → PublicComp (Raw D R K SS) X) :
    runROM (hquery .G₁ a >>= p) = (($ᵗ D) >>= fun d => runROM (force a d (p d))) := by
  change JointROM.close ∅ ((liftM (query (spec:=PublicOracles (Raw D R K SS)) (.inr .G₁) a)) >>= p) = _
  erw [JointROM.miss_step (H:=Raw D R K SS) ∅ .G₁ a (by rfl)]
  exact congrArg _ (funext fun d => conditioned a d (p d) ∅)

end
end Frodo.Security.Figure5Digest
