import SecurityProofs.Figure5.CrossReject
import SecurityProofs.Shared.NoiseTapeBudget
import Batteries.Tactic.OpenPrivate

/-! Count the G₂ reads of the exact marked multisession program. Every public
G₂ and permitted decapsulation costs one read, every accepted challenge
costs one read and consumes one per-user challenge slot. -/
namespace Frodo.Security.Figure5CrossReject
open Games OracleComp OracleSpec Figure5Game USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M Salt D R K S SS α : Type}
  [DecidableEq C] [DecidableEq Salt] [Fintype M] [Nonempty M] [Fintype Salt] [Nonempty Salt]
  [Fintype S] [Nonempty S] [Fintype SS] [Nonempty SS]



def publicG₂ : (ℕ ⊕ HashIndex) ⊕ (Unit ⊕ Unit) → ℕ
  | .inl (.inr .G₂) => 1
  | _ => 0

def decapsCost : (ℕ ⊕ HashIndex) ⊕ (Unit ⊕ Unit) → ℕ
  | .inr (.inr ()) => 1
  | _ => 0

private theorem original_budget (a : PublicComp (hashSpec D R K SS) α) (q : ℕ)
    (h : Within (fun i => cost (.inl i)) a q) : Within cost (liftOriginal a) q := by
  induction a using OracleComp.inductionOn generalizing q with
  | pure | failure => trivial
  | query_bind i x k ih => exact ⟨h.1,fun y => ih y _ (h.2 y)⟩

private theorem draw_free (d : ProbComp α) :
    Within (fun i => cost (.inl i)) (liftM d : PublicComp (hashSpec D R K SS) α) 0 := by
  induction d using OracleComp.inductionOn with
  | pure | failure => trivial
  | query_bind i x k ih => exact ⟨le_rfl,ih⟩

private theorem enc_budget (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S) (pk : PK) :
    Within cost (markedEnc (SS:=SS) P w pk) 1 := by
  unfold markedEnc
  apply Within.bind (n:=1) (m:=0)
  · apply original_budget
    unfold prepareEnc
    apply Within.bind (n:=0) (m:=1) (draw_free (uniform M))
    intro m
    apply Within.bind (n:=0) (m:=1) (draw_free (uniform Salt))
    exact fun s => ⟨by decide,fun _ => ⟨le_rfl,fun _ => trivial⟩⟩
  · rintro ⟨ct,a⟩; exact ⟨le_rfl,fun _ => trivial⟩

private theorem dec_budget (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S)
    (ks : Keys u PK SK S D) (h : Hist u cap (C×Salt)) (j : Fin u) (ct : C×Salt) :
    Within cost (liftOriginal (allowedDecaps
      (withDecap (SS:=SS) P w (Figure5GameSelected.selectedDec P w)) (fun i => (ks i).2) h j ct)) 1 := by
  apply original_budget
  unfold allowedDecaps
  split
  · trivial
  · apply Within.map
    rcases ct with ⟨c,s⟩
    generalize (ks j).2 = sec
    rcases sec with ⟨sk,pk,fb,d⟩
    exact ⟨le_rfl,fun _ => ⟨le_rfl,fun _ => trivial⟩⟩

theorem play_budget (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S)
    (ks : Keys u PK SK S D) (A : OracleComp (Source u D R K SS C Salt) α)
    (h : Hist u cap (C×Salt)) (qG qD : ℕ) (hg : Within publicG₂ A qG) (hd : Within decapsCost A qD) :
    Within cost (markedPlayWith P w (Figure5GameSelected.selectedDec P w) ks A h)
      (qG+qD+NoiseTape.remaining h) := by
  induction A using OracleComp.inductionOn generalizing h qG qD with
  | pure => simp only [markedPlayWith,simulateQ_pure,StateT.run_pure]; trivial
  | failure => simp only [markedPlayWith,simulateQ_failure,StateT.run_failure']; trivial
  | query_bind i x k ih =>
    rw [markedPlayWith,simulateQ_query_bind,StateT.run_bind]
    rcases i with i | (⟨⟩|⟨⟩)
    · change Within cost ((OracleComp.lift (query (spec:=Marked D R K SS) (.inl i) x) >>= fun v => pure (v,h)) >>= _) _
      rw [bind_assoc]
      have idx : cost (.inl i) = publicG₂ (.inl i) := by rcases i with n|(⟨⟩|⟨⟩|⟨⟩) <;> rfl
      refine ⟨by rw [idx]; exact hg.1.trans (by omega),fun v => ?_⟩
      apply (ih v h _ _ (hg.2 v) (hd.2 v)).mono
      change qG - publicG₂ (.inl i) + (qD-0) + NoiseTape.remaining h ≤ qG+qD+NoiseTape.remaining h - cost (.inl i)
      have bound := hg.1
      rw [idx]; omega
    · change Fin u at x
      change Within cost ((if room : (h.entries x).length < cap then
          markedEnc (SS:=SS) P w (ks x).1 >>= fun (ct,z) => pure ((ct,z),h.record x ct room) else failure) >>= _) _
      split
      next room =>
        rw [bind_assoc]
        have atStep : ∀ ct : C×Salt, NoiseTape.remaining h = NoiseTape.remaining (h.record x ct room)+1 :=
          fun ct => NoiseTape.remaining_record h x ct room
        have enough : 1 ≤ NoiseTape.remaining h := by
          by_contra! neg
          have positive : 0 < cap - (h.entries x).length := Nat.sub_pos_of_lt room
          have lower := Finset.single_le_sum (f:=fun i => cap-(h.entries i).length)
            (fun i _ => Nat.zero_le _) (Finset.mem_univ x)
          change cap - (h.entries x).length ≤ NoiseTape.remaining h at lower
          omega
        apply (Within.bind (enc_budget P w (ks x).1) (m:=qG+qD+(NoiseTape.remaining h-1)) _).mono (by omega)
        rintro ⟨ct,z⟩
        exact (ih (ct,z) (h.record x ct room) qG qD (hg.2 _) (hd.2 _)).mono (by have eq := atStep ct; omega)
      next => rw [failure_bind]; trivial
    · rcases x with ⟨j,ct⟩
      change Within cost ((liftOriginal (allowedDecaps _ _ h j ct) >>= fun v => pure (v,h)) >>= _) _
      rw [bind_assoc]
      have bound : 1 ≤ qD := hd.1
      apply (Within.bind (dec_budget P w ks h j ct) (m:=qG+(qD-1)+NoiseTape.remaining h) _).mono (by omega)
      exact fun y => ih y h qG (qD-1) (hg.2 _) (hd.2 _)

end
end Frodo.Security.Figure5CrossReject
