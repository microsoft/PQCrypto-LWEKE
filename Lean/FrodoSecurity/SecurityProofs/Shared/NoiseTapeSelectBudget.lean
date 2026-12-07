import SecurityProofs.Shared.NoiseTapeSelect
import SecurityProofs.Shared.NoiseTapeBudget

/-! Noise-buffer costs of the full checking-based selector. The external
plaintext checker costs one encryption buffer. Other-user decapsulation
may also require a separate local re-encryption. -/
namespace Frodo.Security.NoiseTapeSelect
open Games OracleComp OracleSpec NoiseTape AdaptiveNoise USimulation UChallengeGame UKeySeparation UAfterChallengeST
open Frodo.KEM (Profile)
open UEmbedSolver (remainingSlots remainingSlots_empty remainingSlots_record)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {p : Profile} {Z PK SK C M S K α : Type}

def sourceWeight (u k e : ℕ) : ((ℕ ⊕ (Unit ⊕ Unit)) ⊕ (Unit ⊕ Unit)) ⊕ Domain → ℕ
  | .inl (.inl (.inr (.inr ()))) => e
  | .inl (.inr (.inr ())) => if u=1 then 0 else e+e
  | .inr .key => k
  | .inr .enc => e
  | _ => 0

theorem live_budget (q : OracleComp (profileOracle p) α) (k e n : ℕ)
    (hq : Within (NoiseTape.weight k e) q n) :
    Within (callWeight k e) (live (M:=M) (S:=S) (C:=C) q) n := by
  induction q using OracleComp.inductionOn generalizing n with
  | pure | failure => trivial
  | query_bind i t f ih =>
    obtain ⟨hi,hf⟩ := hq
    rcases i with (⟨⟩|⟨⟩)|a <;> exact ⟨hi,fun y => ih y _ (hf y)⟩

theorem short_budget (q : OracleComp (Short M S C (Seed p)) α) (k e n : ℕ)
    (hq : Within (targetCost 0 e) q n) :
    Within (callWeight k e) (short q) n := by
  induction q using OracleComp.inductionOn generalizing n with
  | pure | failure => trivial
  | query_bind i t f ih =>
    obtain ⟨hi,hf⟩ := hq
    rcases i with (a|⟨⟩)|(⟨⟩|⟨⟩) <;> exact ⟨hi,fun y => ih y _ (hf y)⟩

private theorem coins_budget (q : ProbComp α) (k e : ℕ) :
    Within (callWeight k e) (short (M:=M) (S:=S) (C:=C) (p:=p) (privateDraw q)) 0 :=
  short_budget _ k e 0 (freeDraw _ 0 e)

variable [Fintype M] [Nonempty M] [DecidableEq C] [DecidableEq S] [DecidableEq M] [Fintype S] [Nonempty S]

theorem localKeys_budget (P : Model p Z PK SK C M) (u k e : ℕ) :
    Within (NoiseTape.weight k e) (localKeys P u) (u*k) := by
  have row : Within (NoiseTape.weight k e) (keyRow P) k := by
    exact (Within.bind (keygen_budget P k e) (fun _ => Within.bind (draw_budget (STU.draw M) k e)
      (m:=0) (fun _ => by trivial))).mono (by simp)
  induction u with
  | zero => trivial
  | succ u ih =>
    exact (Within.bind row (fun _ => Within.bind ih (m:=0) (fun _ => by trivial))).mono
      (by simp [Nat.succ_mul,Nat.add_comm])

private theorem local_budget (P : Model p Z PK SK C M) (row : PK × (SK × PK) × M)
    (ct : C × S) (k e : ℕ) : Within (callWeight k e) (localMessage P row ct) e := by
  unfold localMessage
  split
  · trivial
  · exact ⟨Nat.zero_le _,fun s => (Within.bind (live_budget _ k e e (encrypt_budget P _ _ s k e))
      (m:=0) (fun _ => by trivial)).mono (by simp [callWeight])⟩

private theorem gen_budget (P : Model p Z PK SK C M) (j i : Fin u) (ks : Keys u PK SK M)
    (k e : ℕ) : Within (callWeight k e) (genCt (S:=S) P j ks i) (if i=j then 0 else e) := by
  unfold genCt
  split
  · exact ⟨le_rfl, fun _ => trivial⟩
  · apply (Within.bind (coins_budget (M:=M) (S:=S) (C:=C) (p:=p) (STU.draw M) k e)
      (m:=e) (fun m => ?_)).mono (by omega)
    apply (Within.bind (coins_budget (M:=M) (S:=S) (C:=C) (p:=p) (STU.draw S) k e)
      (m:=e) (fun s => ?_)).mono (by omega)
    exact ⟨Nat.zero_le _,fun seed => (Within.bind (live_budget _ k e e (encrypt_budget P _ m seed k e))
      (m:=0) (fun _ => by trivial)).mono (by simp [callWeight])⟩

variable [SelectableType K]

private theorem record_budget (P : Model p Z PK SK C M) (j : Fin u) (ks : Keys u PK SK M)
    (T : UEmbedSolver.Rows M C S K) (A : OracleComp (Src p u M S C K) α) (k e q : ℕ)
    (budget : Within (sourceWeight u k e) A q) (h : Hist u cap (C × S)) (xs : List (Address M C S)) :
    Within (callWeight k e) (record P j ks T A h xs) (q + remainingSlots e j h) := by
  induction A using OracleComp.inductionOn generalizing q h xs with
  | pure | failure => trivial
  | query_bind t a f ih =>
    obtain ⟨hc,hf⟩ := budget
    rcases t with ((n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
    · exact ⟨Nat.zero_le _,fun y => ih y q (hf y) h xs⟩
    · exact ⟨Nat.zero_le _,fun y => ih y q (hf y) h xs⟩
    · change e ≤ q at hc
      exact ⟨hc.trans (Nat.le_add_right _ _),fun b => (ih _ (q-e) (hf _) h _).mono
        (by change q-e+remainingSlots e j h ≤ q+remainingSlots e j h-e; omega)⟩
    · change Fin u at a
      change Within _ (if room : (h.entries a).length < cap then _ else _) _
      split
      next room =>
        let n := if a=j then 0 else e
        have enough : n ≤ q + remainingSlots e j h := by
          have term : n ≤ (cap - (h.entries a).length) * n :=
            Nat.le_mul_of_pos_left n (by omega)
          have sum : (cap - (h.entries a).length) * n ≤ remainingSlots e j h :=
            Finset.single_le_sum (f:=fun i => (cap - (h.entries i).length) * (if i=j then 0 else e))
              (fun i _ => Nat.zero_le _) (Finset.mem_univ a)
          omega
        apply (Within.bind (gen_budget (S:=S) P j a ks k e) (m:=q + remainingSlots e j h - n) (fun ct => ?_)).mono
          (by change n + _ ≤ _; omega)
        apply (Within.bind (coins_budget (M:=M) (S:=S) (C:=C) (p:=p) ($ᵗ K) k e)
          (fun z => ih (ct,z) q (hf _) (h.record a ct room) xs)).mono
        have eq := remainingSlots_record e j a h ct room
        change 0 + _ ≤ q + remainingSlots e j h - (if a=j then 0 else e)
        by_cases same : a=j <;> simp only [same,if_true,if_false] at eq ⊢ <;> omega
      next => trivial
    · obtain ⟨i,ct⟩ := a
      let d := if u=1 then 0 else e+e
      change d ≤ q at hc
      change Within _ (if ct ∈ h.entries i then _ else if i=j then _ else _) _
      split
      · exact (ih none (q-d) (hf _) h xs).mono (by omega)
      · split
        · exact (ih _ (q-d) (hf _) h xs).mono (by omega)
        next ne =>
          have hu : u ≠ 1 := by rintro rfl; exact ne (Subsingleton.elim _ _)
          have ed : d = e+e := if_neg hu
          have known (m : M) : Within (callWeight k e)
              (short (p:=p) (UEmbedSolver.known T (m,ct))) e := by
            apply short_budget
            exact ⟨le_rfl,fun _ => trivial⟩
          apply (Within.bind (local_budget P (ks i) ct k e) (fun m =>
            Within.bind (known m) (fun z => ih (some z) (q-d) (hf _) h xs))).mono
          omega
    · change k ≤ q at hc
      exact ⟨hc.trans (Nat.le_add_right _ _),fun y => (ih y (q-k) (hf _) h xs).mono
        (by change q-k+remainingSlots e j h ≤ q+remainingSlots e j h-k; omega)⟩
    · change e ≤ q at hc
      exact ⟨hc.trans (Nat.le_add_right _ _),fun y => (ih y (q-e) (hf _) h xs).mono
        (by change q-e+remainingSlots e j h ≤ q+remainingSlots e j h-e; omega)⟩

variable [Fintype C] [Fintype K] [Nonempty K]

theorem solver_budget [NeZero u] (P : Model p Z PK SK C M) (cap : ℕ) (dummy : M)
    (A : (Fin u → PK) → OracleComp (Src p u M S C K) Bool) (pub : Fin 1 → PK) (k e q : ℕ)
    (ha : ∀ pk, Within (sourceWeight u k e) (A pk) q) :
    Within (callWeight k e) (solver P cap dummy A pub) (u*k+(q+(u-1)*cap*e)) := by
  let tail := q+(u-1)*cap*e
  apply (Within.bind (coins_budget (M:=M) (S:=S) (C:=C) (p:=p) (Games.uniform (Fin u)) k e)
    (m:=u*k+tail) (fun j => ?_)).mono (by simp [tail])
  apply Within.bind (live_budget _ k e _ (localKeys_budget P u k e))
  intro ks
  apply (Within.bind (coins_budget (M:=M) (S:=S) (C:=C) (p:=p) (Games.uniform (UEmbedSolver.Rows M C S K)) k e)
    (m:=tail) (fun T => ?_)).mono (by simp)
  exact (Within.bind (record_budget P j ks T _ k e q (ha _) (Hist.empty : Hist u cap (C × S)) [])
    (m:=0) (fun _ => by trivial)).mono (by simp [tail,remainingSlots_empty])

end
end Frodo.Security.NoiseTapeSelect
