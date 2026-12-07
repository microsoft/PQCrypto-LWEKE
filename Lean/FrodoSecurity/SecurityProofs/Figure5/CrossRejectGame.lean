import SecurityProofs.Figure5.CrossRejectReplay

/-! Fallback-address replay by arbitrarily scheduled Figure 5 participants.
Uniformity is used only on a fresh G₂ reply; the original participant,
including all auxiliary oracle transcripts, may depend on the fallback keys. -/
namespace Frodo.Security.Figure5CrossReject
open Games OracleSpec OracleComp Figure5Game Figure5DecapExclusion USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {D R K SS PK SK C M Salt S α β σ : Type}

private theorem guarded_bind [DecidableEq K] (bad : Finset K) (suspect : Bits → Prop)
    (p : Program D R K SS α) (k : α → Program D R K SS β)
    (hp : guarded bad suspect p) (hk : ∀ x, guarded bad suspect (k x)) : guarded bad suspect (p >>= k) := by
  induction p using OracleComp.inductionOn with
  | pure => simpa using hk _
  | failure => rw [failure_bind]; trivial
  | query_bind i x f ih =>
    rw [bind_assoc]
    rcases i with (n| (⟨⟩|⟨⟩|⟨⟩)) | ⟨⟩
    · exact fun v => ih v (hp v)
    · exact fun v => ih v (hp v)
    · exact fun v ok => ih v (hp v ok)
    · exact fun v => ih v (hp v)
    · exact ⟨hp.1,fun v => ih v (hp.2 v)⟩

private theorem guarded_orig [DecidableEq K] (bad : Finset K) (suspect : Bits → Prop)
    (p : PublicComp (hashSpec D R K SS) α) : guarded bad suspect (liftOriginal p) := by
  induction p using OracleComp.inductionOn with
  | pure | failure => trivial
  | query_bind i x k ih =>
    rcases i with n | (⟨⟩|⟨⟩|⟨⟩)
    · exact ih
    · exact ih
    · exact fun y _ => ih y
    · exact ih

variable [DecidableEq K] [DecidableEq C] [DecidableEq Salt] [Fintype M] [Nonempty M]
  [Fintype Salt] [Nonempty Salt] [Fintype S] [Nonempty S] [Fintype SS] [Nonempty SS]

private theorem guarded_enc (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S)
    (pk : PK) (bad : Finset K) (suspect : Bits → Prop)
    (wire : ∀ ct k, k ∉ bad → ¬ suspect (finish w ct (.inl k))) :
    guarded bad suspect (markedEnc (SS:=SS) P w pk) := by
  unfold markedEnc prepareEnc liftOriginal
  simp only [simulateQ_bind,Function.comp_def,bind_assoc]
  apply guarded_bind _ _ _ _ (guarded_orig ..)
  intro m
  apply guarded_bind _ _ _ _ (guarded_orig ..)
  intro s
  change ∀ d : D, ∀ v : R×K, v.2 ∉ bad → _
  intro d v ok
  exact ⟨wire (P.encrypt pk m v.1,s) v.2 ok,fun _ => trivial⟩

theorem guarded_play (P : ExplicitPKE PK SK C M R) (w : Wire PK C M Salt D K S)
    (ks : Keys u PK SK S D) (A : OracleComp (Source u D R K SS C Salt) α) (h : Hist u cap (C×Salt))
    (bad : Finset K) (suspect : Bits → Prop) (wire : ∀ ct k, k ∉ bad → ¬ suspect (finish w ct (.inl k))) :
    guarded bad suspect (markedPlayWith P w (Figure5GameSelected.selectedDec P w) ks A h) := by
  induction A using OracleComp.inductionOn generalizing h with
  | pure => simp only [markedPlayWith,simulateQ_pure,StateT.run_pure]; trivial
  | failure => simp only [markedPlayWith,simulateQ_failure,StateT.run_failure']; trivial
  | query_bind i x k ih =>
    rw [markedPlayWith,simulateQ_query_bind,StateT.run_bind]
    rcases i with i | (⟨⟩|⟨⟩)
    · change guarded bad suspect ((liftOriginal (OracleComp.lift (query (spec:=PublicOracles (hashSpec D R K SS)) i x)) >>= fun v => pure (v,h)) >>= _)
      rw [bind_assoc]
      exact guarded_bind _ _ _ _ (guarded_orig ..) (fun v => ih v h)
    · change guarded bad suspect ((if room : (h.entries x).length < cap then
        markedEnc (SS:=SS) P w (ks x).1 >>= fun (ct,z) => pure ((ct,z),h.record x ct room) else failure) >>= _)
      split
      next room =>
        rw [bind_assoc]
        exact guarded_bind _ _ _ _ (guarded_enc P w (ks x).1 bad suspect wire)
          (fun ⟨ct,z⟩ => ih (ct,z) (h.record x ct room))
      next => rw [failure_bind]; trivial
    · rcases x with ⟨j,ct⟩
      change guarded bad suspect ((liftOriginal (allowedDecaps _ _ h j ct) >>= fun v => pure (v,h)) >>= _)
      rw [bind_assoc]
      exact guarded_bind _ _ _ _ (guarded_orig ..) (fun v => ih v h)

open Frodo.KEM (Profile)
open Figure5Profile (Pub Body Field)

/-- A raw address is eligible for an implicit-rejection replay precisely if
some legal-length ciphertext and one of the setup fallbacks gives it. -/
def eligible (p : Profile) (fb : Fin u → Field p) (a : Bits) : Prop :=
  ∃ (ct : Body p × Figure5Profile.Salt p) (j : Fin u),
    finish (Figure5Profile.wire p) ct (.inr (fb j)) = a

private theorem profile_wire (p : Profile) (fb : Fin u → Field p)
    (ct : Body p × Figure5Profile.Salt p) (key : Field p) (fresh : key ∉ Finset.univ.image fb) :
    ¬ eligible p fb (finish (Figure5Profile.wire p) ct (.inl key)) := by
  rintro ⟨dec,i,eq⟩
  exact fresh (Finset.mem_image.mpr ⟨i,Finset.mem_univ _,((reject_eq p dec ct (fb i) key).mp eq).2⟩)

abbrev ProfileKeys (p : Profile) (u : ℕ) :=
  Keys u (Pub p) (Frodo.Algebraic.Mat p.d p.n 8) (Field p) (Field p)

local instance bytesSampler (n : ℕ) : SelectableType (Frodo.Ietf.Bytes n) := STChallenge.finiteSampler _
local instance pairSampler (p : Profile) : SelectableType (Figure5Profile.Seed p × Field p) := inferInstance

def fallbacks (ks : ProfileKeys p u) (j : Fin u) : Field p := (ks j).2.2.2.1

/-- This event also counts a public F or accepted-decapsulation replay if its
address has the fallback suffix. It therefore covers all cross-user implicit
rejection replays. Only G₂ samples contribute to the probability bound. -/
def replayPlay (p : Profile) (pr : Frodo.Ietf.Primitives) (u cap : ℕ)
    (ks : ProfileKeys p u) (A : Figure5Profile.Attacker p u)
    (other : Replies (Field p) (Figure5Profile.Seed p) (Field p) (Field p) σ) (st : σ) :=
  let P := Figure5Profile.pke p pr
  let w := Figure5Profile.wire p
  replay (eligible p (fallbacks ks)) other (markedPlayWith P w (Figure5GameSelected.selectedDec P w)
    ks (A fun i => (ks i).1) (Hist.empty : Hist u cap _)) (fun _ => none) ∅ st

theorem replayPlay_bound (p : Profile) (pr : Frodo.Ietf.Primitives) (u cap qG qD : ℕ)
    (ks : ProfileKeys p u) (A : Figure5Profile.Attacker p u)
    (other : Replies (Field p) (Figure5Profile.Seed p) (Field p) (Field p) σ) (st : σ)
    (hg : ∀ pub, Within publicG₂ (A pub) qG) (hd : ∀ pub, Within decapsCost (A pub) qD) :
    (probOutput (replayPlay p pr u cap ks A other st) true).toReal ≤
      ((qG+qD+u*cap:ℕ):ℝ) * (u / (Fintype.card (Field p):ℝ)) := by
  let bad := Finset.univ.image (fallbacks ks)
  let pred := eligible p (fallbacks ks)
  let P := Figure5Profile.pke p pr
  let w := Figure5Profile.wire p
  let prog := markedPlayWith P w (Figure5GameSelected.selectedDec P w) ks (A fun i => (ks i).1)
        (Hist.empty : Hist u cap _)
  have g : guarded bad pred prog := guarded_play P w ks _ _ bad pred (profile_wire p (fallbacks ks))
  have mo := replay_le bad pred other prog (fun _ => none) ∅ st g (by simp) (by simp)
  have path : Within cost prog (qG+qD+u*cap) := by
    have pb := play_budget P w ks (A fun i => (ks i).1) (Hist.empty : Hist u cap _) qG qD (hg _) (hd _)
    simp only [NoiseTape.remaining, Hist.empty, List.length_nil, Nat.sub_zero, Finset.sum_const,
      Finset.card_univ, Fintype.card_fin, smul_eq_mul] at pb
    exact pb
  apply (ENNReal.toReal_mono probOutput_ne_top mo).trans
  apply (monitor_bound bad other prog (fun _ => none) st _ path).trans
  have card : bad.card ≤ u := by simpa only [Finset.card_univ,Fintype.card_fin] using Finset.card_image_le (s:=Finset.univ) (f:=fallbacks ks)
  exact mul_le_mul_of_nonneg_left (div_le_div_of_nonneg_right (Nat.cast_le.mpr card) (by positivity)) (by positivity)

end
end Frodo.Security.Figure5CrossReject
