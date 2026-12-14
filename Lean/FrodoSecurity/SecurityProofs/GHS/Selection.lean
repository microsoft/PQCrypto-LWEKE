import SecurityProofs.GHS.Extract
import SecurityProofs.AppendixC.UCandidateSelectRisk

/-! Extraction across all users. Select an accepted public query from
the visible ciphertext lists. Its key tag gives the unique row and the
plaintext check gives the message unless an honest decryption failed. -/
namespace Frodo.Security.GHS.Extract
open Games UChallengeGame UCandidateLog OracleComp
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

variable {PK SK M S C R : Type} {u cap : ℕ} [NeZero u]
  [DecidableEq PK] [DecidableEq C] [DecidableEq M] [DecidableEq S]

private theorem tag_eq (P : STU.Base PK SK C M R) (g : M × S → PK → R)
    (pk : PK) (sk : SK) (a : Address M (PK × C) S)
    (ok : STU.checked (tagged P) (fun m s => g (m,s)) pk sk a.2 = some a.1) :
    a.2.1.1 = pk := by
  have h := (AdaptivePCO.checked_iff (tagged P) (fun m s => g (m,s)) pk sk a.1 a.2.2 a.2.1).mp ok
  exact congrArg Prod.fst h.1

theorem extract_or_error (P : STU.Base PK SK C M R) (g : M × S → PK → R)
    (ks : Fin u → PK × SK) (fb : Fin u → M) (dummy : M) (inj : Function.Injective (pub ks))
    (z : Output u cap M (PK × C) S) (found : anyFound z) :
    won (pub ks) dummy (decoder P g ks) z ∨
      ∃ j, UCandidateSelect.bad (UCandidateSelect.decoder (tagged P) g (extend ks fb) j) j z.2 := by
  by_cases h : ∃ j, UCandidateSelect.bad (UCandidateSelect.decoder (tagged P) g (extend ks fb) j) j z.2
  · exact Or.inr h
  left
  have correct (j : Fin u) (a : Address M (PK × C) S) (mem : a ∈ z.2.entries j) :
      STU.checked (tagged P) (fun m s => g (m,s)) (ks j).1 (ks j).2 a.2 = some a.1 :=
    by_contra fun e => h ⟨j,a,mem,e⟩
  obtain ⟨i,a,read,mem⟩ := found
  have index : owner (pub ks) a.2 = i := by
    have eq : a.2.1.1 = pub ks i := tag_eq P g _ _ _ (correct i a mem)
    have pair : a.2 = ((pub ks i,a.2.1.2),a.2.2) := by rw [← eq]
    rw [pair, owner_eq _ inj]
  let d := decoder P g ks
  let xs := z.1.filter (accepted d)
  let test (x : Address M (PK × C) S) := decide (x.2 ∈ (visible z.2).entries (owner (pub ks) x.2))
  have hit : (xs.find? test).isSome := by
    apply List.find?_isSome.mpr
    refine ⟨a,List.mem_filter.mpr ⟨read,?_⟩,?_⟩
    · exact decide_eq_true (by unfold d decoder; rw [index]; exact correct i a mem)
    · unfold test
      rw [index]
      exact decide_eq_true (List.mem_map_of_mem (f:=Prod.snd) mem)
  cases picked : xs.find? test with
  | none => simp [picked] at hit
  | some x =>
    let j := owner (pub ks) x.2
    have pass := List.find?_some picked
    have inRow : x.2 ∈ (visible z.2).entries j := of_decide_eq_true pass
    have ok : d x.2 = some x.1 :=
      of_decide_eq_true (List.mem_filter.mp (List.mem_of_find?_eq_some picked : x ∈ xs)).2
    obtain ⟨b,hb,same⟩ := List.mem_map.mp inRow
    have recovered : b.1 = x.1 := Option.some.inj
      ((correct j b hb).symm.trans (by rw [same]; exact ok))
    have out : pick (pub ks) dummy (visible z.2).entries xs = (j,x.1) := by
      unfold pick
      rw [show xs.find? _ = some x from picked]
    unfold won
    rw [out]
    exact List.mem_map.mpr ⟨b,hb,recovered⟩

/-- Charge the event of any incorrect challenge once across all users. -/
theorem split_hit {X : Type} (p : ProbComp X) (hit success bad : X → Prop)
    (le : ∀ z, hit z → success z ∨ bad z) :
    (probEvent p hit).toReal ≤ (probEvent p success).toReal + (probEvent p bad).toReal := by
  rw [← ENNReal.toReal_add probEvent_ne_top probEvent_ne_top]
  apply ENNReal.toReal_mono (ENNReal.add_ne_top.mpr ⟨probEvent_ne_top, probEvent_ne_top⟩)
  simp only [probEvent_eq_tsum_ite, ← tsum_add]
  apply tsum_le_tsum
  intro z
  by_cases h : hit z
  · rcases le z h with s | b
    · simp [h,s]
    · simp [h,b]
  · simp [h]

end
end Frodo.Security.GHS.Extract
