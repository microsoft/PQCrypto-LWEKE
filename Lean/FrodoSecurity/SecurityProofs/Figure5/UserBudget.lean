import SecurityProofs.Figure5.UserHybridGame
import SecurityProofs.Figure5.SlotBudget

/-! Resources consumed by the non-target receivers in the Figure 4 user hybrid. -/
namespace Frodo.Security.Figure5UserBudget
open Games OracleComp OracleSpec USimulation Figure5UserHybrid Figure5UserSetup
open Figure5DecapGuess (gCost fCost)
open Figure5CrossReject (decapsCost)
open scoped Classical
noncomputable section
set_option maxHeartbeats 1000000
set_option linter.unusedSectionVars false
variable {PK SK C K X D R SS M S Z : Type} [DecidableEq C] [Fintype SS] [Nonempty SS]
private abbrev H (D R K SS : Type) := hashSpec D R K SS

/-- The unfilled challenge slots at all receivers except the external receiver. -/
def slots (j : Fin u) (h : Hist u cap C) := ∑ i ∈ Finset.univ.erase j, (cap - (h.entries i).length)

private theorem slots_target (j : Fin u) (h : Hist u cap C) (v : C) (room) :
    slots j (h.record j v room) = slots j h := by
  apply Finset.sum_congr rfl; intro i hi
  rw [Hist.record_other _ _ _ _ _ (Finset.mem_erase.mp hi).1]

private theorem slots_local (j i : Fin u) (ne : i ≠ j) (h : Hist u cap C) (v : C) (room) :
    slots j h = slots j (h.record i v room) + 1 := by
  have hi : i ∈ Finset.univ.erase j := Finset.mem_erase.mpr ⟨ne,Finset.mem_univ _⟩
  unfold slots
  rw [← Finset.sum_erase_add _ _ hi,← Finset.sum_erase_add _ (fun t => cap - ((h.record i v room).entries t).length) hi]
  have eq : (∑ t ∈ (Finset.univ.erase j).erase i, (cap - ((h.record i v room).entries t).length)) =
      ∑ t ∈ (Finset.univ.erase j).erase i, (cap - (h.entries t).length) := by
    apply Finset.sum_congr rfl; intro t ht
    rw [Hist.record_other _ _ _ _ _ (Finset.mem_erase.mp ht).1]
  rw [eq,Hist.record_self,List.length_cons]; omega

@[simp] theorem slots_empty (j : Fin u) :
    slots j (Hist.empty : Hist u cap C) = (u-1)*cap := by
  simp [slots,Hist.empty,Finset.card_erase_of_mem (Finset.mem_univ j)]

/-- Count external decapsulation queries independently of the public oracle signature. -/
def countDecaps {I : Type} : (ℕ⊕I) ⊕ (Unit⊕Unit) → ℕ
  | .inr (.inr ()) => 1
  | _ => 0

theorem inject_bound {I : Type} {O : OracleSpec I} (w : (ℕ⊕I)⊕(Unit⊕Unit) → ℕ) (p : PublicComp O X)
    (n : ℕ) (bd : Within (fun i => w (.inl i)) p n) : Within w (inject (C:=C) (K:=SS) p) n := by
  induction p using OracleComp.inductionOn generalizing n with
  | pure | failure => trivial
  | query_bind i x k ih => exact ⟨bd.1,fun y => ih y _ (bd.2 y)⟩

theorem emulate_bound {I : Type} {O : OracleSpec I} (P : KEM O PK SK C SS) (j : Fin u) (os : Others j (PK×SK))
    (w : (ℕ⊕I)⊕(Unit⊕Unit) → ℕ) (encFree : w (.inr (.inl ())) = 0)
    (e d : ℕ) (enc : ∀ i (hi : i ≠ j) b, Within (fun t => w (.inl t)) (row P (os i hi).1 b) e)
    (dec : ∀ i (hi : i ≠ j) ct, Within (fun t => w (.inl t)) (P.decaps (os i hi).2 ct) d)
    (A : OracleComp (Source u O C SS) X) (h : Hist u cap C)
    (q qD : ℕ) (bd : Within w A q) (dd : Within countDecaps A qD) :
    Within w (emulate P j os A h) (q + e * slots j h + d*qD) := by
  induction A using OracleComp.inductionOn generalizing h q qD with
  | pure | failure => trivial
  | query_bind idx t k ih =>
    obtain ⟨c,tail⟩ := bd; obtain ⟨cd,dtail⟩ := dd
    rcases idx with i | (ui|ui)
    · exact ⟨by omega,fun v => (ih v h _ _ (tail v) (dtail v)).mono (by
        change _ + _ + d * qD ≤ _; omega)⟩
    · cases ui
      change Fin u at t
      erw [emulate_enc]; by_cases room : (h.entries t).length < cap
      · rw [dif_pos room]; by_cases eq : t = j
        · subst t; rw [dif_pos rfl]
          refine ⟨by simp [encFree], fun v => ?_⟩
          have hih := ih v (h.record j v.1 room) _ _ (tail v) (dtail v)
          simp only [encFree, countDecaps, Nat.sub_zero, slots_target] at hih
          simp only [encFree, Nat.sub_zero, pure_bind]
          exact hih
        · rw [dif_neg eq]
          have left := inject_bound (C:=C) (SS:=SS) w _ _ (enc t eq (decide (t.val<j.val)))
          refine (Within.bind (n:=e) (m:=q+e*(slots j h - 1)+d*qD) left ?_).mono ?_
          · intro v
            have slotsEq := slots_local j t eq h v.1 room
            simpa only [encFree,countDecaps,Nat.sub_zero,slotsEq,Nat.add_sub_cancel] using
              ih v (h.record t v.1 room) _ _ (tail v) (dtail v)
          · have hh : cap - (h.entries t).length ≤ slots j h :=
              Finset.single_le_sum (f:=fun i => cap - (h.entries i).length)
                (fun _ _ => Nat.zero_le _) (Finset.mem_erase.mpr ⟨eq,Finset.mem_univ t⟩)
            have sl : 0 < slots j h := by omega
            have m : e*(slots j h-1)+e=e*slots j h := by
              rw [← Nat.mul_succ]; congr 1; omega
            omega
      · rw [dif_neg room]; trivial
    · cases ui
      change w (.inr (.inr ())) ≤ q at c
      change 1 ≤ qD at cd
      obtain ⟨i,ct⟩ := t
      change Within w ((if eq : i=j then targetDec ct else inject _) >>= _) _
      by_cases eq : i=j
      · subst i; rw [dif_pos rfl]
        refine ⟨c.trans (by omega),fun v => (ih v h (q-w (.inr (.inr ()))) (qD-1) (tail v) (dtail v)).mono ?_⟩
        have dm : d*(qD-1) ≤ d*qD := Nat.mul_le_mul_left _ (Nat.sub_le ..)
        omega
      · rw [dif_neg eq]
        by_cases ban : ct ∈ h.entries i
        · simp only [if_pos ban,inject,simulateQ_pure,pure_bind]
          apply (ih none h (q-w (.inr (.inr ()))) (qD-1) (tail none) (dtail none)).mono
          have dm : d*(qD-1) ≤ d*qD := Nat.mul_le_mul_left _ (Nat.sub_le ..)
          omega
        · simp only [if_neg ban]
          have left : Within w (inject (C:=C) (K:=SS) (some <$> P.decaps (os i eq).2 ct)) d := by
            apply inject_bound
            simp only [map_eq_bind_pure_comp]
            exact Within.bind (m:=0) (dec i eq ct) (fun _ => by trivial)
          apply (Within.bind left (fun v => ih v h _ _ (tail v) (dtail v))).mono
          change 1 ≤ qD at cd
          change d + (_ + _ + d*(qD-1)) ≤ _
          have m : d*(qD-1)+d=d*qD := by rw [← Nat.mul_succ]; congr 1; omega
          omega

private theorem keys_free (g : PublicComp (H D R K SS) (PK×SK))
    (raw : ℕ⊕HashIndex → ℕ) (free : Within raw g 0) (n : ℕ) : Within raw (drawKeys g n) 0 := by
  induction n with
  | zero => trivial
  | succ n ih =>
    exact Within.bind (m:=0) free (fun _ => Within.bind (m:=0) ih (fun _ => by trivial))

private theorem others_free (g : PublicComp (H D R K SS) (PK×SK))
    (raw : ℕ⊕HashIndex → ℕ) (free : Within raw g 0) (j : Fin u) : Within raw (drawOthers g j) 0 := by
  induction u with
  | zero => exact j.elim0
  | succ n ih =>
    refine Fin.cases ?_ (fun i => ?_) j
    · exact Within.bind (m:=0) (keys_free g raw free n) (fun _ => by trivial)
    · exact Within.bind (m:=0) free (fun _ => Within.bind (m:=0) (ih i) (fun _ => by trivial))

open private Figure5SlotBudget.coins_free Figure5SlotBudget.issue_budget from SecurityProofs.Figure5.SlotBudget

variable [Fintype K] [Nonempty K] [DecidableEq S] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
    [Fintype Z] [Nonempty Z]

private theorem key_free (P : ExplicitPKE PK SK C M R) (wire : Wire PK C M S D K Z)
    (raw : ℕ⊕HashIndex → ℕ) (coins : ∀ n, raw (.inl n) = 0) (g₁ : raw (.inr .G₁) = 0) :
    Within raw (saltedFO (SS:=SS) P wire).keygen 0 := by
  apply Within.bind (n:=0) (m:=0) (Figure5SlotBudget.coins_free _ coins P.keygen)
  intro v; apply Within.bind (n:=0) (m:=0) (Figure5SlotBudget.coins_free _ coins (uniform Z))
  intro z; exact ⟨by simp [g₁],fun _ => trivial⟩

private theorem dec_cost (P : ExplicitPKE PK SK C M R) (wire : Wire PK C M S D K Z)
    (raw : ℕ⊕HashIndex → ℕ) (sk : SK×PK×Z×D) (ct : C×S) :
    Within raw ((saltedFO (SS:=SS) P wire).decaps sk ct)
      (raw (.inr .G₂) + raw (.inr .F) + raw (.inr .F)) := by
  refine ⟨by omega,fun _ => ⟨by omega,fun _ => ⟨by omega,fun _ => trivial⟩⟩⟩

/-- An honest local challenge makes one G₂ and one F call. A permitted local
decapsulation makes one G₂ and two F calls. Local key setup uses only G₁. -/
theorem reduction_bound (P : ExplicitPKE PK SK C M R) (wire : Wire PK C M S D K Z)
    (j : Fin u) (cap : ℕ) (A : Attack u (H D R K SS) PK (C×S) SS)
    (w : (ℕ⊕HashIndex)⊕(Unit⊕Unit) → ℕ) (coins : ∀ n, w (.inl (.inl n))=0)
    (g₁ : w (.inl (.inr .G₁))=0) (challenge_free : w (.inr (.inl ()))=0)
    (q qD : ℕ) (bd : ∀ pub, Within w (A pub) q) (dd : ∀ pub, Within decapsCost (A pub) qD)
    (pub : Fin 1 → PK) :
    Within w (reduction (saltedFO P wire) cap j A pub)
      (q + (w (.inl (.inr .G₂)) + w (.inl (.inr .F))) * ((u-1)*cap) +
        (w (.inl (.inr .G₂)) + w (.inl (.inr .F)) + w (.inl (.inr .F))) * qD) := by
  let raw := fun t => w (.inl t)
  have f := others_free _ raw (key_free (SS:=SS) P wire raw coins g₁) j
  change Within w (inject _ >>= _) _
  rw [← Nat.zero_add (q+_+_)]
  apply Within.bind (inject_bound _ _ _ f)
  intro os
  let view := insert j (pub 0) (fun i hi => (os i hi).1)
  have re := emulate_bound (saltedFO P wire) j os w challenge_free
    (raw (.inr .G₂)+raw (.inr .F)) (raw (.inr .G₂)+raw (.inr .F)+raw (.inr .F))
    (fun i hi b => by
      have hib := Figure5SlotBudget.issue_budget (SS:=SS) P wire raw coins (os i hi).1 b
      have hg1 : raw (.inr .G₁) = 0 := g₁
      rw [hg1, Nat.zero_add] at hib
      exact hib)
    (fun i hi ct => dec_cost (SS:=SS) P wire raw (os i hi).2 ct)
    (A view) (Hist.empty : Hist u cap (C×S)) q qD (bd view) (by
      have eq : countDecaps = decapsCost := by funext i; rcases i with a | (⟨⟩ | ⟨⟩) <;> rfl
      rw [eq]; exact dd view)
  simpa only [slots_empty] using re

variable (P : ExplicitPKE PK SK C M R) (wire : Wire PK C M S D K Z)
    (cap : ℕ) (j : Fin u) (A : Attack u (H D R K SS) PK (C×S) SS)

theorem g_bound (qG qD : ℕ) (hg : ∀ pub, Within gCost (A pub) qG)
    (hd : ∀ pub, Within decapsCost (A pub) qD) (pub : Fin 1 → PK) :
    Within gCost (reduction (saltedFO P wire) cap j A pub) (qG + (u-1)*cap + qD) := by
  simpa [gCost] using reduction_bound P wire j cap A gCost (fun _ => rfl) rfl rfl qG qD hg hd pub

theorem f_bound (qF qD : ℕ) (hf : ∀ pub, Within fCost (A pub) qF)
    (hd : ∀ pub, Within decapsCost (A pub) qD) (pub : Fin 1 → PK) :
    Within fCost (reduction (saltedFO P wire) cap j A pub) (qF + (u-1)*cap + 2*qD) := by
  simpa [fCost] using reduction_bound P wire j cap A fCost (fun _ => rfl) rfl rfl qF qD hf hd pub

theorem d_bound (qD : ℕ) (hd : ∀ pub, Within decapsCost (A pub) qD) (pub : Fin 1 → PK) :
    Within decapsCost (reduction (saltedFO P wire) cap j A pub) qD := by
  simpa [decapsCost] using reduction_bound P wire j cap A decapsCost (fun _ => rfl) rfl rfl qD qD hd hd pub

end
end Frodo.Security.Figure5UserBudget
