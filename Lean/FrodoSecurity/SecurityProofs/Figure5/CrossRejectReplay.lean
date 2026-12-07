import SecurityProofs.Figure5.CrossRejectBudget

/-! A stopped replay of a public or selected-decapsulation F input at an
earlier challenge address having a receiver fallback suffix. -/
namespace Frodo.Security.Figure5CrossReject
open OracleComp OracleSpec Games Figure5Game USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

variable {D R K SS α β σ : Type}
abbrev Bits := List Bool

/-- On every path where each returned G₂ prekey avoids the forbidden set,
no challenge carries a forbidden address. -/
def guarded [DecidableEq K] (bad : Finset K) (suspect : Bits → Prop) (a : Program D R K SS α) : Prop :=
  a.construct' (fun _ => True) (fun i x _ next => match i,x,next with
    | .inl (.inr .G₂),_,k => ∀ v : R×K, v.2 ∉ bad → k v
    | .inr (),addr,k => ¬ suspect addr ∧ ∀ y, k y
    | .inl (.inl _),_,k => ∀ y, k y
    | .inl (.inr .G₁),_,k => ∀ y, k y
    | .inl (.inr .F),_,k => ∀ y, k y) True

/-- Keep the set of previous challenge inputs. An ordinary F read can be a
rejection replay only if its full address is one of those inputs and has a
receiver's fallback as the encoded suffix. -/
def replayStep [SelectableType (R×K)] (suspect : Bits → Prop) [DecidablePred suspect]
    (other : Replies D R K SS σ) (i : (ℕ ⊕ HashIndex) ⊕ Unit) (x : (Marked D R K SS).domain i)
    (next : (Marked D R K SS).range i → Cache R K → Finset Bits → σ → ProbComp Bool)
    (c : Cache R K) (h : Finset Bits) (st : σ) : ProbComp Bool :=
  match i,x,next with
    | .inl (.inr .G₂),addr,k => match c addr with
      | some v => k v c h st
      | none => ($ᵗ (R×K)) >>= fun v => k v (Function.update c addr (some v)) h st
    | .inl (.inl n),t,k => other (.inl (.inl n)) t st >>= fun (v,s) => k v c h s
    | .inl (.inr .G₁),t,k => other (.inl (.inr .G₁)) t st >>= fun (v,s) => k v c h s
    | .inl (.inr .F),t,k => if t ∈ h ∧ suspect t then pure true else
        other (.inl (.inr .F)) t st >>= fun (v,s) => k v c h s
    | .inr (),t,k => other (.inr ()) t st >>= fun (v,s) => k v c (insert t h) s

def replay [SelectableType (R×K)] (suspect : Bits → Prop) [DecidablePred suspect]
    (other : Replies D R K SS σ) (a : Program D R K SS α) : Cache R K → Finset Bits → σ → ProbComp Bool :=
  a.construct' (fun _ _ _ _ => pure false) (fun i x _ next => replayStep suspect other i x next)
    (fun _ _ _ => pure false)

theorem replay_query [SelectableType (R×K)] (suspect : Bits → Prop) [DecidablePred suspect]
    (other : Replies D R K SS σ) (i : (ℕ ⊕ HashIndex) ⊕ Unit) (x : (Marked D R K SS).domain i)
    (k : (Marked D R K SS).range i → Program D R K SS α) (c : Cache R K) (h : Finset Bits) (st : σ) :
    replay suspect other (liftM (query (spec:=Marked D R K SS) i x) >>= k) c h st =
      replayStep suspect other i x (fun v => replay suspect other (k v)) c h st := rfl

private theorem mix_le (d : ProbComp X) (p q : X → ProbComp Bool)
    (h : ∀ x, probOutput (p x) true ≤ probOutput (q x) true) :
    probOutput (d >>= p) true ≤ probOutput (d >>= q) true := by
  simp only [probOutput_bind_eq_tsum]
  exact ENNReal.tsum_le_tsum (fun x => mul_le_mul_left' (h x) _)

theorem replay_le [DecidableEq K] [SelectableType (R×K)] (bad : Finset K) (suspect : Bits → Prop)
    [DecidablePred suspect] (other : Replies D R K SS σ) (a : Program D R K SS α)
    (c : Cache R K) (h : Finset Bits) (st : σ) (g : guarded bad suspect a)
    (ok : ∀ x v, c x = some v → v.2 ∉ bad) (safe : ∀ z ∈ h, ¬ suspect z) :
    probOutput (replay suspect other a c h st) true ≤ probOutput (monitor bad other a c st) true := by
  induction a using OracleComp.inductionOn generalizing c h st with
  | pure | failure => exact le_rfl
  | query_bind i x k ih =>
    rcases i with (n | (⟨⟩|⟨⟩|⟨⟩)) | ⟨⟩
    · exact mix_le _ _ _ (fun vs => ih vs.1 c h vs.2 (g _) ok safe)
    · exact mix_le _ _ _ (fun vs => ih vs.1 c h vs.2 (g _) ok safe)
    · change probOutput (match c x with | some v => _ | none => _) true ≤
          probOutput (match c x with | some v => _ | none => _) true
      cases hx : c x with
      | some v => exact ih v c h st (g v (ok x v hx)) ok safe
      | none =>
        apply mix_le
        intro v
        change probOutput _ true ≤ probOutput (if v.2 ∈ bad then pure true else _) true
        split
        next => simpa using (probOutput_le_one (oa:=replay suspect other (k v) _ h st) (x:=true))
        next hv =>
          apply ih _ _ _ _ (g v hv) _ safe
          intro x' v' eq
          by_cases same : x'=x
          · subst x'; simp only [Function.update_self,Option.some.injEq] at eq; exact eq ▸ hv
          · exact ok x' v' (by simpa [Function.update_of_ne same] using eq)
    · change probOutput (if x ∈ h ∧ suspect x then pure true else _) true ≤ _
      rw [if_neg (fun both => safe x both.1 both.2)]
      exact mix_le _ _ _ (fun vs => ih vs.1 c h vs.2 (g _) ok safe)
    · exact mix_le _ _ _ (fun vs => ih vs.1 c (insert x h) vs.2 (g.2 _) ok (by
        intro z hz; rcases Finset.mem_insert.mp hz with eq|old
        · exact eq ▸ g.1
        · exact safe z old))

end
end Frodo.Security.Figure5CrossReject
