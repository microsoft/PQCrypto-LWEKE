import SecurityProofs.Figure5.DecapExclusion
import SecurityProofs.AppendixC.UCCAAverage

/-! A rejected ciphertext can overlap a challenge final-hash address only
when the ciphertexts and the challenge prekey and receiver fallback agree.
Adaptive G₂ reads use a joint uniform (coins,prekey) reply on cache misses. -/
namespace Frodo.Security.Figure5CrossReject
open Games OracleComp OracleSpec Figure5Game Figure5DecapExclusion DeferredSampling USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

/-- A postchallenge rejection under another user requires the receiver's exact
fallback, as well as a replay of the full challenge ciphertext. This holds for
every profile, including every eFrodo profile with empty salt. -/
theorem reject_eq (p : Frodo.KEM.Profile) (ct challenge : Figure5Profile.Body p × Figure5Profile.Salt p)
    (fb k : Figure5Profile.Field p) :
    finish (Figure5Profile.wire p) ct (.inr fb) = finish (Figure5Profile.wire p) challenge (.inl k) ↔
      ct = challenge ∧ fb = k := by
  rcases ct with ⟨c,s⟩
  rcases challenge with ⟨b,t⟩
  constructor
  · intro h
    have all := Figure5Wire.finish_address_inj p (a₁:=(c,s,fb)) (a₂:=(b,t,k)) h
    exact ⟨congrArg (fun z => (z.1,z.2.1)) all,congrArg (fun z => z.2.2) all⟩
  · rintro ⟨h,rfl⟩
    cases h; rfl

variable {D R K SS α σ : Type}

abbrev Cache (R K : Type) := List Bool → Option (R × K)

/-- Every other operation is allowed to inspect the full preceding state
and use arbitrary private coins. It can abort at a stopped-game boundary. -/
abbrev Replies (D R K SS σ : Type) :=
  (i : (ℕ ⊕ HashIndex) ⊕ Unit) → (Marked D R K SS).domain i → σ →
    ProbComp ((Marked D R K SS).range i × σ)

def cost : (ℕ ⊕ HashIndex) ⊕ Unit → ℕ
  | .inl (.inr .G₂) => 1
  | _ => 0

/-- Stop on the first fresh prekey that is equal to any receiver fallback.
The private state for the other oracles and the G₂ reply cache persist
through all adaptive calls. -/
def monitor [DecidableEq K] [SelectableType (R×K)] (bad : Finset K) (other : Replies D R K SS σ)
    (a : Program D R K SS α) : Cache R K → σ → ProbComp Bool :=
  a.construct' (fun _ _ _ => pure false) (fun i x _ next c st => match i,x,next with
    | .inl (.inr .G₂), addr, k =>
      match c addr with
      | some v => k v c st
      | none => do
        let v ← $ᵗ (R×K)
        if v.2 ∈ bad then return true
        k v (Function.update c addr (some v)) st
    | .inl (.inl n), t, k => other (.inl (.inl n)) t st >>= fun (v,s) => k v c s
    | .inl (.inr .G₁), t, k => other (.inl (.inr .G₁)) t st >>= fun (v,s) => k v c s
    | .inl (.inr .F), t, k => other (.inl (.inr .F)) t st >>= fun (v,s) => k v c s
    | .inr (), t, k => other (.inr ()) t st >>= fun (v,s) => k v c s)
    (fun _ _ => pure false)

private theorem indicator_mean [Fintype R] [Nonempty R] [Fintype K] [DecidableEq K] (bad : Finset K) :
    mean (fun v : R×K => if v.2 ∈ bad then (1:ℝ) else 0) = (bad.card:ℝ)/Fintype.card K := by
  rw [mean_prod]
  have law : mean (fun k : K => if k ∈ bad then (1:ℝ) else 0) = bad.card / Fintype.card K := by
    simp [mean,← Finset.sum_filter]
  exact (mean_const (X:=R) _).trans law

/-- The upper bound holds conditionally on arbitrary fixed fallbacks. In
particular other queries may reveal information about all of them, and a
later G₂ address may depend on everything returned so far. -/
theorem monitor_bound [Fintype R] [Nonempty R] [Fintype K] [Nonempty K] [DecidableEq K]
    [SelectableType (R×K)] (bad : Finset K) (other : Replies D R K SS σ) (a : Program D R K SS α)
    (c : Cache R K) (st : σ) (q : ℕ) (h : Within cost a q) :
    (probOutput (monitor bad other a c st) true).toReal ≤ (q:ℝ) * ((bad.card:ℝ)/Fintype.card K) := by
  let δ := (bad.card:ℝ)/Fintype.card K
  have nn : 0 ≤ δ := by dsimp [δ]; positivity
  induction a using OracleComp.inductionOn generalizing c st q with
  | pure | failure =>
    change (probOutput (pure false : ProbComp Bool) true).toReal ≤ _
    simp only [probOutput_pure,decide_false,Bool.false_eq_true,ite_false,ENNReal.toReal_zero]
    simpa using mul_nonneg (Nat.cast_nonneg q) nn
  | query_bind i x k ih =>
    rcases h with ⟨hq,hk⟩
    have oth (z : cost i = 0) :
        (probOutput (other i x st >>= fun (v,s) => monitor bad other (k v) c s) true).toReal ≤ (q:ℝ)*δ := by
      apply STChance.bounded_continuation _ _ _ (mul_nonneg (Nat.cast_nonneg _) nn)
      intro t
      exact ih t.1 c t.2 q (by have hkt := hk t.1; rw [z, Nat.sub_zero] at hkt; exact hkt)
    rcases i with (n| (⟨⟩|⟨⟩|⟨⟩))|⟨⟩
    case inl.inl | inl.inr.G₁ | inl.inr.F | inr => exact oth rfl
    change 1 ≤ q at hq
    have rest (v : R×K) (c' : Cache R K) := ih v c' st (q-1) (hk v)
    have nq : ((q-1:ℕ):ℝ) = (q:ℝ)-1 := by rw [Nat.cast_sub hq,Nat.cast_one]
    change (probOutput (match c x with
      | some v => monitor bad other (k v) c st
      | none => ($ᵗ (R×K)) >>= fun v =>
        if v.2 ∈ bad then pure true else monitor bad other (k v) (Function.update c x (some v)) st) true).toReal ≤ _
    cases hc : c x with
    | some v =>
      apply (rest v c).trans
      exact mul_le_mul_of_nonneg_right (by exact_mod_cast Nat.sub_le q 1) nn
    | none =>
      rw [uniform_then]
      calc
        _ ≤ mean (fun v : R×K => (if v.2 ∈ bad then (1:ℝ) else 0) + ((q-1:ℕ):ℝ)*δ) := by
          apply mean_le; intro v
          by_cases hv : v.2 ∈ bad
          · simp [hv]; positivity
          · simpa [hv] using rest v (Function.update c x (some v))
        _ = _ := by rw [UCCAAverage.mean_add,indicator_mean,mean_const,nq]; dsimp [δ]; ring

end
end Frodo.Security.Figure5CrossReject
