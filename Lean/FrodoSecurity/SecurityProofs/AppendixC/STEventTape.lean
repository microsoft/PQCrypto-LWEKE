import SecurityProofs.AppendixC.STEventProgram

/-! Replacing the monitor's fresh hidden addresses with iid tapes. At a
challenge only the next unused slot in the requesting user's row is read.
Ordinary queries may depend on the entire observable history. -/
namespace Frodo.Security.STEventTape
open Games OracleSpec OracleComp STChallenge STCoinReplace STEventIND DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

variable {M S R C PK SK α : Type} [DecidableEq M] [DecidableEq S] [DecidableEq C]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType R]
abbrev Slot (u c : ℕ) := Fin u × Fin c

def frozen (P : STU.Base PK SK C M R) (pk : Fin u → PK) (dummy : M)
    (A : Body u M S R C α) (t : Tape u c (M × S)) :=
  monitor idOracle (fun j i => pure (t j i))
    (fun j _ => (basePKE (S:=S) P).enc (pk j) dummy) A

private abbrev run (cache : (H M S R).QueryCache) (p : PublicComp (H M S R) Bool) :=
  UChallenge.close cache p

private theorem step (cache : (H M S R).QueryCache) (p : PublicComp (H M S R) X)
    (f : X → PublicComp (H M S R) Bool) :
    run cache (p >>= f) = (closeAt p cache >>= fun z => run z.2 (f z.1)) := by
  simp [run,UChallenge.close,closeAt,StateT.run'_eq,Function.comp_def]

private theorem congrOut (p : ProbComp X) {f g : X → ProbComp Bool}
    (eq : ∀ x, probOutput (f x) true = probOutput (g x) true) :
    probOutput (p >>= f) true = probOutput (p >>= g) true := by
  simp only [probOutput_bind_eq_tsum, eq]

private theorem discard {T : Type} [Fintype T] [Nonempty T] (p : ProbComp Bool) :
    probOutput (Games.uniform T >>= fun _ => p) true = probOutput p true := by
  rw [probOutput_bind_of_const _ _ true (probOutput p true) (fun _ => rfl)]
  simp [Games.uniform]

private theorem drawPair (cache : (H M S R).QueryCache) (k : M × S → PublicComp (H M S R) Bool) :
    probOutput (run cache (pairDraw >>= k)) true =
    probOutput (Games.uniform (M × S) >>= fun a => run cache (k a)) true := by
  simp only [pairDraw, bind_assoc, pure_bind, run,UChallenge.close_draw]
  letI := finiteSampler M
  letI := finiteSampler S
  letI := finiteSampler (M × S)
  apply (ENNReal.toReal_eq_toReal_iff' probOutput_ne_top probOutput_ne_top).mp
  change (probOutput (($ᵗ M) >>= fun m => ($ᵗ S) >>= fun s => _) true).toReal =
    (probOutput (($ᵗ (M × S)) >>= _) true).toReal
  rw [uniform_then, uniform_then, mean_prod]
  simp_rw [uniform_then]

private theorem next_slot (P : STU.Base PK SK C M R) (pk : Fin u → PK) (d : M)
    (A : Body u M S R C α) (h : Counter u c) (past : Tape u c (M × S))
    (seen hid : Finset (M × S)) (cache : (H M S R).QueryCache) :
    probOutput (Games.uniform (Tape u c (M × S)) >>= fun t =>
      run cache (frozen P pk d A (STOnline.merge h past t) h seen hid)) true =
    probOutput (run cache (online P pk d false A h seen hid)) true := by
  induction A using OracleComp.inductionOn generalizing h past seen hid cache with
  | pure a => exact discard _
  | failure => exact discard _
  | query_bind i x k ih =>
    rcases i with i|⟨⟩
    · rcases i with n|⟨⟩
      · change probOutput (Games.uniform _ >>= fun t => run cache (idOracle.impl _ >>= fun y =>
          frozen P pk d (k y) (STOnline.merge h past t) h seen hid)) true =
          probOutput (run cache (idOracle.impl _ >>= fun y => online P pk d false (k y) h seen hid)) true
        simp_rw [step]
        rw [STChance.output_comm]
        exact congrOut _ fun z => ih z.1 _ _ _ _ _
      · by_cases already : x ∈ hid
        · simp [frozen,online,monitor,OracleComp.construct',already,discard]
        · change probOutput (Games.uniform _ >>= fun t => run cache (if x ∈ hid then pure true else
             idOracle.impl _ >>= fun y => frozen P pk d (k y) (STOnline.merge h past t) h (insert x seen) hid)) true =
             probOutput (run cache (if x ∈ hid then pure true else idOracle.impl _ >>= fun y =>
               online P pk d false (k y) h (insert x seen) hid)) true
          simp only [if_neg already]
          simp_rw [step]
          rw [STChance.output_comm]
          exact congrOut _ fun z => ih z.1 _ _ _ _ _
    · by_cases room : (h.entries x).length < c
      · let i : Fin c := ⟨_,room⟩
        let h' := h.record x () room
        let act := fun (a : M × S) (t : Tape u c (M × S)) =>
          if a ∈ seen ∨ a ∈ hid then (pure true : PublicComp (H M S R) Bool) else do
            let ct ← (basePKE (S:=S) P).enc (pk x) d
            frozen P pk d (k (ct,a.2)) (STOnline.merge h past t) h' seen (insert a hid)
        let follow := fun a : M × S =>
          if a ∈ seen ∨ a ∈ hid then (pure true : PublicComp (H M S R) Bool) else do
            let ct ← (basePKE (S:=S) P).enc (pk x) d
            online P pk d false (k (ct,a.2)) h' seen (insert a hid)
        have slot (t : Tape u c (M × S)) : STOnline.merge h past t x i = t x i := by simp [STOnline.merge,i]
        have expand (t : Tape u c (M × S)) : frozen P pk d (liftM (query (spec:=PublicOracles (H M S R) ++ₒ OWSpec u (C × S)) (.inr ()) x) >>= k) (STOnline.merge h past t) h seen hid = act (t x i) t := by
          change (if hh : (h.entries x).length < c then _ else _) = _
          rw [dif_pos room,pure_bind]
          simp only [act,← slot t]; rfl
        simp_rw [expand]
        rw [STOnline.refresh x i (fun a t => run cache (act a t))]
        change _ = probOutput (run cache (if hh : (h.entries x).length < c then _ else _)) true
        rw [dif_pos room]
        change _ = probOutput (run cache (pairDraw >>= follow)) true
        rw [drawPair]
        apply congrOut
        intro a
        by_cases hit : a ∈ seen ∨ a ∈ hid
        · simp only [act,follow,if_pos hit,discard]
        · simp only [act,follow,if_neg hit,step]
          rw [STChance.output_comm]
          apply congrOut
          intro z
          simpa only [i,h',STOnline.merge_step] using
            ih (z.1,a.2) (h.record x () room) (STOnline.put past x i a) seen (insert a hid) z.2
      · simp [frozen,online,monitor,OracleComp.construct',room,discard]

private def splitTape : Tape u c (M × S) ≃ ((Slot u c → S) × (Slot u c → M)) where
  toFun t := (fun i => (t i.1 i.2).2, fun i => (t i.1 i.2).1)
  invFun z j i := (z.2 (j,i),z.1 (j,i))
  left_inv _ := rfl
  right_inv _ := rfl

/-- The probability in the dummy branch conditional on the public keys is
exactly the iterated uniform mean over independent salt and message tapes. -/
theorem online_as_tapes (P : STU.Base PK SK C M R) (pk : Fin u → PK) (dummy : M)
    (A : Body u M S R C α) (cap : ℕ) :
    searchAdvantage (runROM (online P pk dummy false A (Hist.empty : Counter u cap) ∅ ∅)) =
    mean (fun s : Slot u cap → S => mean (fun m : Slot u cap → M =>
      searchAdvantage (runROM (frozen P pk dummy A (fun j i => (m (j,i),s (j,i)))
        Hist.empty ∅ ∅)))) := by
  let past : Tape u cap (M × S) := fun _ _ => (dummy,Classical.choice ‹Nonempty S›)
  have empty (t : Tape u cap (M × S)) : STOnline.merge Hist.empty past t = t := by
    funext j i
    simp [STOnline.merge,Hist.empty]
  have replay := next_slot P pk dummy A Hist.empty past ∅ ∅ ∅
  simp only [empty] at replay
  letI := finiteSampler (Tape u cap (M × S))
  change (probOutput (run ∅ _) true).toReal = _
  rw [← replay]
  change (probOutput (($ᵗ (Tape u cap (M × S))) >>= _) true).toReal = _
  rw [uniform_then]
  let e := splitTape (M:=M) (S:=S) (u:=u) (c:=cap)
  let f := fun z : (Slot u cap → S) × (Slot u cap → M) =>
    searchAdvantage (runROM (frozen P pk dummy A (e.symm z) Hist.empty ∅ ∅))
  change mean (fun t => f (e t)) = mean (fun s => mean (fun m => f (s,m)))
  rw [← mean_prod f]
  simp only [mean,e.sum_comp,Fintype.card_congr e]

end
end Frodo.Security.STEventTape
