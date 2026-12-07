import SecurityProofs.Shared.NoiseTapeGame
import SecurityProofs.AppendixC.USimulation
import SecurityProofs.AppendixC.UEmbedBudget

/-! Oracle costs for the adaptive Figure 6 program. A challenge consumes an
encryption buffer only when it fits the per-user cap. A plaintext check
requests at most one encryption buffer, sharing any existing seed entry. -/
namespace Frodo.Security.NoiseTape
open Games OracleComp OracleSpec USimulation AdaptiveNoise
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {p : Profile} {Z PK SK C M S α : Type}

def weight (k e : ℕ) : Domain ⊕ ℕ → ℕ
  | .inl .key => k
  | .inl .enc => e
  | .inr _ => 0

def publicKeyCost : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) ⊕ Domain → ℕ
  | .inr .key => 1
  | _ => 0

def publicEncCost : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) ⊕ Domain → ℕ
  | .inr .enc => 1
  | _ => 0

def checkCost : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) ⊕ Domain → ℕ
  | .inl (.inr (.inr ())) => 1
  | _ => 0

def callWeight (k e : ℕ) : ((ℕ ⊕ Unit) ⊕ (Unit ⊕ Unit)) ⊕ Domain → ℕ
  | .inr .key => k
  | .inr .enc | .inl (.inr (.inr ())) => e
  | _ => 0

theorem draw_budget (q : ProbComp α) (k e : ℕ) : Within (weight k e) (draw (p:=p) q) 0 := by
  induction q using OracleComp.inductionOn with
  | pure | failure => trivial
  | query_bind i t f ih => exact ⟨le_rfl,ih⟩

theorem keygen_budget (P : Model p Z PK SK C M) (k e : ℕ) :
    Within (weight k e) (keygen P) k := by
  apply (Within.bind (draw_budget P.keyCoins k e) (m:=k) (fun zs => ?_)).mono (by simp)
  exact ⟨le_rfl,fun _ => trivial⟩

theorem encrypt_budget (P : Model p Z PK SK C M) (pk : PK) (m : M) (s : Seed p) (k e : ℕ) :
    Within (weight k e) (encrypt P pk m s) e := ⟨le_rfl, fun _ => trivial⟩

theorem keys_budget (P : Model p Z PK SK C M) (u k e : ℕ) :
    Within (weight k e) (keys P u) (u*k) := by
  induction u with
  | zero => trivial
  | succ u ih =>
    exact (Within.bind (keygen_budget P k e) (fun _ => Within.bind ih
      (m:=0) (fun _ => by trivial))).mono (by simp [Nat.succ_mul,Nat.add_comm])

def remaining (h : Hist u cap M) : ℕ := ∑ i, (cap - (h.entries i).length)

theorem remaining_record (h : Hist u cap M) (i : Fin u) (m : M) (room) :
    remaining h = remaining (h.record i m room) + 1 := by
  unfold remaining
  rw [← Finset.sum_erase_add _ _ (Finset.mem_univ i),
      ← Finset.sum_erase_add _ (fun j => cap - ((h.record i m room).entries j).length) (Finset.mem_univ i)]
  have same : (∑ j ∈ Finset.univ.erase i, (cap - ((h.record i m room).entries j).length)) =
      ∑ j ∈ Finset.univ.erase i, (cap - (h.entries j).length) := by
    apply Finset.sum_congr rfl
    intro j hj
    rw [Hist.record_other _ _ _ _ _ (Finset.mem_erase.mp hj).1]
  rw [same,Hist.record_self,List.length_cons]
  omega

variable [DecidableEq C] [DecidableEq M] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]

theorem play_budget (P : Model p Z PK SK C M) (G : M × S → Seed p) (ks : Fin u → PK × SK)
    (A : OracleComp (Calls p u M S C) (Fin u × M)) (k e n : ℕ)
    (budget : Within (callWeight k e) A n) (h : Hist u cap M) :
    Within (weight k e) (play P G ks A h) (n + remaining h * e) := by
  induction A using OracleComp.inductionOn generalizing n h with
  | pure | failure => trivial
  | query_bind j t f ih =>
    obtain ⟨ht,hf⟩ := budget
    rcases j with ((a | ⟨⟩) | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
    · exact ⟨Nat.zero_le _,fun y => ih y n (hf y) h⟩
    · exact ih (G t) n (hf _) h
    · change Fin u at t
      change Within _ (if room : (h.entries t).length < cap then _ else _) _
      split
      next room =>
        apply (Within.bind (draw_budget (p:=p) (Games.uniform M) k e)
          (m:=n + remaining h*e) (fun m => ?_)).mono (by simp)
        apply (Within.bind (draw_budget (p:=p) (Games.uniform S) k e)
          (m:=n + remaining h*e) (fun s => ?_)).mono (by simp)
        apply (Within.bind (encrypt_budget P (ks t).1 m (G (m,s)) k e)
          (fun c => ih (c,s) n (hf _) (h.record t m room))).mono
        rw [remaining_record h t m room,Nat.add_mul,Nat.one_mul]
        omega
      next => trivial
    · obtain ⟨i,m,c,s⟩ := t
      change e ≤ n at ht
      exact (Within.bind (encrypt_budget P (ks i).1 m (G (m,s)) k e)
        (fun ct => ih _ (n-e) (hf _) h)).mono (by omega)
    · change k ≤ n at ht
      exact ⟨ht.trans (Nat.le_add_right _ _), fun y => (ih y (n-k) (hf y) h).mono
        (by change n-k+remaining h*e ≤ n+remaining h*e-k; omega)⟩
    · change e ≤ n at ht
      exact ⟨ht.trans (Nat.le_add_right _ _), fun y => (ih y (n-e) (hf y) h).mono
        (by change n-e+remaining h*e ≤ n+remaining h*e-e; omega)⟩

theorem experiment_budget (P : Model p Z PK SK C M) (G : M × S → Seed p) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (Calls p u M S C) (Fin u × M)) (k e n : ℕ)
    (budget : ∀ pk, Within (callWeight k e) (A pk) n) :
    Within (weight k e) (experiment P G u cap A) (u*k + (n+u*cap*e)) := by
  apply (Within.bind (keys_budget P u k e) (fun ks =>
    play_budget P G ks _ k e n (budget _) (Hist.empty : Hist u cap M))).mono
  simp [remaining,Hist.empty]

end
end Frodo.Security.NoiseTape
