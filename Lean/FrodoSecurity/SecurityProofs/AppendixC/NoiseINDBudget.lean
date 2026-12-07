import SecurityProofs.AppendixC.NoiseINDGame
import SecurityProofs.Shared.NoiseTapeBudget

/-! Expansion requests in the ordinary left-or-right IND-CPA game. Each
new user costs one key expansion. Each permitted LR query costs one
encryption expansion. Manual expansion requests are counted separately. -/
namespace Frodo.Security.NoiseINDGame
open OracleSpec OracleComp Games USimulation AdaptiveNoise STChallenge
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {p : Profile} {Z PK SK M C α : Type} [SelectableType (NoiseTape.Seed p)]

/-- Count explicit expansion requests by domain. The enclosing game handles
the cost of its own key generation and the LR challenge interface. -/
def callWeight (k e : ℕ) : (((ℕ ⊕ Unit) ⊕ Unit) ⊕ Domain) → ℕ
  | .inr .key => k
  | .inr .enc => e
  | _ => 0

theorem play_budget (P : NoiseTape.Model p Z PK SK C M) (pub : Fin u → PK) (b : Bool)
    (B : OracleComp (Calls p u M C) α) (post : α → Bool) (k e n : ℕ)
    (budget : Within (callWeight k e) B n) (h : Counter u cap) (cache : UChallenge.Cache Unit Unit) :
    Within (NoiseTape.weight k e) (play P pub b B post h cache) (n + NoiseTape.remaining h * e) := by
  induction B using OracleComp.inductionOn generalizing n h cache with
  | pure | failure => trivial
  | query_bind i t f ih =>
    obtain ⟨hc,hf⟩ := budget
    rcases i with ((i | ⟨⟩) | ⟨⟩) | (⟨⟩ | ⟨⟩)
    · exact ⟨Nat.zero_le _,fun v => ih v n (hf _) h cache⟩
    · change Within _ (match cache () t with
        | some v => play P pub b (f v) post h cache
        | none => NoiseTape.draw ($ᵗ Unit) >>= fun v => play P pub b (f v) post h (cache.cacheQuery () t v)) _
      cases old : cache () t with
      | some v => exact ih v n (hf _) h cache
      | none =>
        simpa only [Nat.zero_add] using Within.bind (NoiseTape.draw_budget (p:=p) ($ᵗ Unit) k e)
          (fun v => ih v n (hf _) h (cache.cacheQuery () t v))
    · obtain ⟨j,m₀,m₁⟩ := t
      change Within _ (if room : (h.entries j).length < cap then _ else _) _
      split
      next room =>
        apply (Within.bind (NoiseTape.draw_budget (p:=p) ($ᵗ (NoiseTape.Seed p)) k e)
          (m:=n + NoiseTape.remaining h * e) (fun seed => ?_)).mono (by simp)
        apply (Within.bind (NoiseTape.encrypt_budget P (pub j) (if b then m₁ else m₀) seed k e)
          (fun c => ih c n (hf _) (h.record j () room) cache)).mono
        rw [NoiseTape.remaining_record h j () room,Nat.add_mul]
        omega
      next => trivial
    · change k ≤ n at hc
      exact ⟨hc.trans (Nat.le_add_right _ _),fun y => (ih y (n-k) (hf _) h cache).mono
        (by change n-k+NoiseTape.remaining h*e ≤ n+NoiseTape.remaining h*e-k; omega)⟩
    · change e ≤ n at hc
      exact ⟨hc.trans (Nat.le_add_right _ _),fun y => (ih y (n-e) (hf _) h cache).mono
        (by change n-e+NoiseTape.remaining h*e ≤ n+NoiseTape.remaining h*e-e; omega)⟩

theorem experiment_budget (P : NoiseTape.Model p Z PK SK C M) (cap : ℕ)
    (B : (Fin u → PK) → OracleComp (Calls p u M C) Bool) (k e n : ℕ)
    (budget : ∀ pub, Within (callWeight k e) (B pub) n) :
    Within (NoiseTape.weight k e) (experiment P cap B) (u*k + (n+u*cap*e)) := by
  apply (Within.bind (NoiseTape.draw_budget (p:=p) (Games.uniform Bool) k e)
    (m:=u*k + (n+u*cap*e)) (fun b => ?_)).mono (by simp)
  apply (Within.bind (NoiseTape.keys_budget P u k e) (fun ks =>
    play_budget P _ b _ (fun z => z == b) k e n (budget _) (Hist.empty : Counter u cap) ∅)).mono
  simp [NoiseTape.remaining,Hist.empty]

end
end Frodo.Security.NoiseINDGame
