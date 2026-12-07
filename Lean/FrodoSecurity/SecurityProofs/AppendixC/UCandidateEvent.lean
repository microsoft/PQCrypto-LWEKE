import SecurityProofs.AppendixC.UMultiTouchBound

/-! Compare the stopped first-overlap observer to the complete transcript of
the same adaptive program on an independent, fixed final-hash table. -/
namespace Frodo.Security.UCandidateEvent
open OracleComp OracleSpec Games UMultiTouch DeferredSampling
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

abbrev Log (J D : Type) := List D × (J → List D)
variable {J D K α : Type}
def empty : Log J D := ([],fun _ => [])
def matched (z : Log J D) : Prop := ∃ j a, a ∈ z.1 ∧ a ∈ z.2 j

abbrev Tree (J D K α : Type) := FreeMonad (OracleQuery (PublicOracles (Request J D →ₒ K))) α
variable [DecidableEq J] [SelectableType K]
def runFixedTree (F : D → K) : Tree J D K α → Log J D → ProbComp (Log J D)
  | .pure _, z => pure z
  | .roll (.query (.inl n) x) k, z =>
    OracleComp.lift (query (spec:=unifSpec) n x) >>= fun y => runFixedTree F (k y) z
  | .roll (.query (.inr ()) t) k, z =>
    match (t : Request J D) with
    | .publicF a _ => runFixedTree F (k (F a)) (a::z.1,z.2)
    | .decaps _ a => runFixedTree F (k (F a)) z
    | .challenge j a => ($ᵗ K) >>= fun y => runFixedTree F (k y) (z.1,Function.update z.2 j (a::z.2 j))

variable [DecidableEq D]
abbrev Cache (D K : Type) := D → Option K

private def readCache (b : Cache D K) (a : D) (k : K → Cache D K → ProbComp X) : ProbComp X :=
  match b a with
  | some y => k y b
  | none => ($ᵗ K) >>= fun y => k y (Function.update b a (some y))

private def runTree : Tree J D K α → Cache D K → Log J D → ProbComp (Log J D)
  | .pure _, _, z => pure z
  | .roll (.query (.inl n) x) k, b, z =>
    OracleComp.lift (query (spec:=unifSpec) n x) >>= fun y => runTree (k y) b z
  | .roll (.query (.inr ()) t) k, b, z =>
    match (t : Request J D) with
    | .publicF a _ => readCache b a (fun y b' => runTree (k y) b' (a::z.1,z.2))
    | .decaps _ a => readCache b a (fun y b' => runTree (k y) b' z)
    | .challenge j a => ($ᵗ K) >>= fun y => runTree (k y) b (z.1,Function.update z.2 j (a::z.2 j))

private abbrev mass (p : ProbComp X) (E : X → Prop) := (probEvent p E).toReal

private theorem coin_avg {V : Type} [Fintype V] [Nonempty V] [SelectableType V]
    (f : V → ProbComp X) (E : X → Prop) :
    mass (($ᵗ V) >>= f) E = mean (fun y => mass (f y) E) := by
  rw [mass,probEvent_bind_eq_tsum,tsum_fintype,ENNReal.toReal_sum (fun _ _ =>
    ENNReal.mul_ne_top probOutput_ne_top probEvent_ne_top)]
  unfold mean
  rw [Finset.sum_div]
  apply Finset.sum_congr rfl
  intro y _
  simp [ENNReal.toReal_mul,div_eq_mul_inv,mul_comm,mass]

private def fill (b : Cache D K) (F : D → K) (a : D) := (b a).getD (F a)

variable [Fintype D] [Fintype K] [Nonempty K]

private theorem read_mean (b : Cache D K) (a : D) (f : K → Cache D K → ProbComp X)
    (q : (D → K) → K → ℝ) (E : X → Prop)
    (ih : ∀ y b', mass (f y b') E = mean (fun F => q (fill b' F) y)) :
    mass (readCache b a f) E = mean (fun F => q (fill b F) (fill b F a)) := by
  cases hv : b a with
  | some v => simp only [readCache,hv,ih,fill,Option.getD_some]
  | none =>
    simp only [readCache,hv,coin_avg,ih]
    have fresh (F : D → K) : fill b F a = F a := by simp [fill,hv]
    simp_rw [fresh]
    rw [MixedROM.swap_mean a (fun F v => q (fill b F) v)]
    apply congrArg mean; funext y
    apply congrArg mean; funext F
    congr 1; funext d
    by_cases hd : d = a
    · subst d; simp [fill,hv]
    · simp [fill,Function.update_of_ne hd]

private theorem fixed_law (p : Prog J D K α) (b : Cache D K) (z : Log J D) (E : Log J D → Prop) :
    mass (runTree p.run b z) E = mean (fun F => mass (runFixedTree (fill b F) p.run z) E) := by
  induction p using OracleComp.inductionOn generalizing b z with
  | pure | failure => exact (mean_const _).symm
  | query_bind i x k ih =>
    rcases i with n|⟨⟩
    · cases x
      change mass (($ᵗ Fin (n+1)) >>= fun y => runTree (k y).run b z) E =
        mean (fun F => mass (($ᵗ Fin (n+1)) >>= fun y => runFixedTree (fill b F) (k y).run z) E)
      simp_rw [coin_avg,ih]
      exact mean_comm _
    · cases x with
      | publicF a f =>
        exact read_mean b a _ (fun F v => mass (runFixedTree F (k v).run (a::z.1,z.2)) E) E
          (fun v b' => ih v b' _)
      | decaps j a =>
        exact read_mean b a _ (fun F v => mass (runFixedTree F (k v).run z) E) E (fun v b' => ih v b' _)
      | challenge j a =>
        let z' : Log J D := (z.1,Function.update z.2 j (a::z.2 j))
        change mass (($ᵗ K) >>= fun y => runTree (k y).run b z') E =
          mean (fun F => mass (($ᵗ K) >>= fun y => runFixedTree (fill b F) (k y).run z') E)
        simp_rw [coin_avg,ih]
        exact mean_comm _

private def updateLog (z : Log J D) (a : D) : SourceOfRead J → Log J D
  | .pub _ => (a::z.1,z.2)
  | .dec _ => z

private def record (z : Log J D) (j : J) (a : D) : Log J D :=
  (z.1,Function.update z.2 j (a::z.2 j))

private theorem record_mem (z : Log J D) (j i : J) (a x : D) (h : x ∈ z.2 i) :
    x ∈ (record z j a).2 i := by
  by_cases eq : i = j
  · subst i; simp [record,h]
  · simpa [record,Function.update_of_ne eq] using h

private theorem update_mem (z : Log J D) (a x : D) (src : SourceOfRead J) (h : x ∈ z.1) :
    x ∈ (updateLog z a src).1 := by cases src <;> simp [updateLog,h]

private theorem sure (p : Prog J D K α) (b : Cache D K) (z : Log J D) (hm : matched z) :
    mass (runTree p.run b z) matched = 1 := by
  induction p using OracleComp.inductionOn generalizing b z with
  | pure | failure => change mass (pure z : ProbComp _) matched = 1; simp [mass,hm]
  | query_bind i x k ih =>
    rcases i with n|⟨⟩
    · cases x
      change mass (($ᵗ Fin (n+1)) >>= fun y => runTree (k y).run b z) matched = 1
      simp [coin_avg,fun y => ih y b z hm]
    · obtain ⟨i,x',hp,hh⟩ := hm
      cases x with
      | publicF a f =>
        have hm' : matched (a::z.1,z.2) := ⟨i,x',by simp [hp],hh⟩
        change mass (readCache b a (fun y b => runTree (k y).run b (a::z.1,z.2))) matched = 1
        cases h : b a <;> simp [readCache,h,coin_avg,fun v b' => ih v b' _ hm']
      | decaps j a =>
        change mass (readCache b a (fun y b => runTree (k y).run b z)) matched = 1
        cases h : b a <;> simp [readCache,h,coin_avg,fun v b' => ih v b' _ ⟨i,x',hp,hh⟩]
      | challenge j a =>
        have hm' : matched (record z j a) := ⟨i,x',hp,record_mem z j i a x' hh⟩
        change mass (($ᵗ K) >>= fun y => runTree (k y).run b (record z j a)) matched = 1
        simp [coin_avg,fun y => ih y b _ hm']

private def values (c : Seen J D K) : Cache D K := fun a => (c a).map Prod.fst

private theorem values_update (c : Seen J D K) (a : D) (v : K) (src : SourceOfRead J) :
    values (Function.update c a (some (v,src))) = Function.update (values c) a (some v) := by
  funext d
  by_cases e : d = a
  · subst d; simp [values]
  · simp [values,Function.update_of_ne e]

private theorem values_hit (c : Seen J D K) (a : D) (v : K) (src old : SourceOfRead J)
    (h : c a = some (v,old)) :
    values (Function.update c a (some (v,src))) = values c := by
  rw [values_update]
  exact Function.update_eq_self_iff.mpr (by simp [values,h])

private def covered (c : Seen J D K) (z : Log J D) :=
  ∀ a y f, c a = some (y,.pub f) → a ∈ z.1
private def owned (own : D → Option J) (z : Log J D) :=
  ∀ a j, own a = some j → a ∈ z.2 j

private theorem cover_read (c : Seen J D K) (z : Log J D) (h : covered c z) (a : D) (v : K)
    (src : SourceOfRead J) (out : SourceOfRead J)
    (new : ∀ f, out = .pub f → a ∈ (updateLog z a src).1) :
    covered (Function.update c a (some (v,out))) (updateLog z a src) := by
  intro d y f e
  by_cases eq : d = a
  · subst d
    have same : out = .pub f := (Prod.mk.inj (Option.some.inj (by simpa using e))).2
    exact new f same
  · exact update_mem _ _ _ _ (h d y f (by simpa [Function.update_of_ne eq] using e))

private theorem owned_read (own : D → Option J) (z : Log J D) (h : owned own z)
    (a : D) (src : SourceOfRead J) : owned own (updateLog z a src) := by
  cases src <;> exact h

private theorem owned_add (own : D → Option J) (z : Log J D) (h : owned own z) (a : D) (j : J) :
    owned (Function.update own a (some j)) (record z j a) := by
  intro d i e
  by_cases eq : d = a
  · subst d; have ji : j = i := by simpa using e
    subst i; simp [record]
  · exact record_mem _ _ _ _ _ (h _ _ (by simpa [Function.update_of_ne eq] using e))

private theorem pure_le_one (p : ProbComp X) (E : X → Prop) : mass p E ≤ 1 := by
  exact (ENNReal.toReal_mono (by simp) (probEvent_le_one)).trans_eq (by simp)

private def publicHit : Cert D → Prop
  | some (.candidate,_) | some (.incorrect,_) => True
  | _ => False

private abbrev publicMass (p : ProbComp (Cert D)) := mass p publicHit

private theorem ordinary_bound (k : K → Prog J D K α) (c : Seen J D K) (own : D → Option J)
    (z : Log J D) (a : D) (src : SourceOfRead J) (hc : covered c z) (hh : owned own z)
    (ih : ∀ y c' z', covered c' z' → owned own z' →
      publicMass (diagnoseTree (k y).run c' own) ≤ mass (runTree (k y).run (values c') z') matched) :
    publicMass (ordinary c own a src (fun y c' => diagnoseTree (k y).run c' own)) ≤
      mass (readCache (values c) a (fun y b' => runTree (k y).run b' (updateLog z a src))) matched := by
  unfold ordinary
  have sure_read (h : matched (updateLog z a src)) :
      mass (readCache (values c) a (fun y b' => runTree (k y).run b' (updateLog z a src))) matched = 1 := by
    cases e : values c a <;> simp [readCache,e,coin_avg,fun y b => sure (k y) b _ h]
  have logged := owned_read own z hh a src
  cases ho : own a with
  | some j =>
    cases src with
    | pub f =>
      rw [sure_read ⟨j,a,by simp [updateLog],hh a j ho⟩]
      exact pure_le_one ..
    | dec i =>
      by_cases e : i = j <;> simp [publicMass,mass,classify,e,publicHit,ENNReal.toReal_nonneg]
  | none =>
    cases e : c a with
    | some s =>
      obtain ⟨v,old⟩ := s
      have b : values c a = some v := by simp [values,e]
      simp only [readCache,b]
      rw [← values_hit c a v (latest src old) old e]
      apply ih _ _ _ _ logged
      apply cover_read c z hc
      intro f h
      cases src with
      | pub g => simp [updateLog]
      | dec i =>
        cases old with
        | pub g => exact hc a v g e
        | dec j => cases h
    | none =>
      have b : values c a = none := by simp [values,e]
      simp only [readCache,b,publicMass,coin_avg]
      apply mean_le; intro y
      rw [← values_update c a y src]
      apply ih _ _ _ _ logged
      apply cover_read c z hc
      intro f h
      cases h; simp [updateLog]

private theorem coupled (p : Prog J D K α) (c : Seen J D K) (own : D → Option J) (z : Log J D)
    (hc : covered c z) (hh : owned own z) :
    publicMass (diagnoseTree p.run c own) ≤ mass (runTree p.run (values c) z) matched := by
  induction p using OracleComp.inductionOn generalizing c own z with
  | pure | failure =>
    change mass (pure (none : Cert D) : ProbComp _) publicHit ≤ _
    simp [mass,publicHit]
  | query_bind i x k ih =>
    rcases i with n|⟨⟩
    · cases x
      change mass (($ᵗ Fin (n+1)) >>= fun y => diagnoseTree (k y).run c own) publicHit ≤
        mass (($ᵗ Fin (n+1)) >>= fun y => runTree (k y).run (values c) z) matched
      simp only [coin_avg]
      exact mean_le _ _ (fun y => ih y c own z hc hh)
    · cases x with
      | publicF a f =>
        exact ordinary_bound (K:=K) k c own z a (.pub f) hc hh (fun y c' z' => ih y c' own z')
      | decaps j a =>
        exact ordinary_bound (K:=K) k c own z a (.dec j) hc hh (fun y c' z' => ih y c' own z')
      | challenge j a =>
        change publicMass (diagnoseTree (.roll (.query (spec:=PublicOracles (Request J D →ₒ K))
          (.inr ()) (.challenge j a)) (fun y => (k y).run)) c own) ≤
          mass (($ᵗ K) >>= fun y => runTree (k y).run (values c) (record z j a)) matched
        rw [diagnoseTree,coin_avg]
        have nonneg : 0 ≤ mean (fun y : K => mass (runTree (k y).run (values c) (record z j a)) matched) :=
          (mean_const (X:=K) (0:ℝ)).symm.trans_le (mean_le _ _ (fun y => ENNReal.toReal_nonneg))
        cases ho : own a with
        | some _ => simpa [publicMass,mass,publicHit] using nonneg
        | none =>
          cases ce : c a with
          | some old =>
            obtain ⟨v,src⟩ := old
            cases src with
            | pub f =>
              have hm : matched (record z j a) := ⟨j,a,hc a v f ce,by simp [record]⟩
              simp only [fun y => sure (k y) (values c) _ hm,mean_const]
              exact pure_le_one ..
            | dec i =>
              by_cases e : i = j <;> simpa [publicMass,mass,classify,e,publicHit] using nonneg
          | none =>
            simp only [publicMass,coin_avg]
            exact mean_le _ _ (fun y => ih y c _ (record z j a) hc (owned_add own z hh a j))

private theorem disjoint_public (p : ProbComp (Cert D)) :
    mass p (hasReason .candidate) + mass p (hasReason .incorrect) = publicMass p := by
  rw [mass,mass,← ENNReal.toReal_add probEvent_ne_top probEvent_ne_top,publicMass,mass]
  apply congrArg ENNReal.toReal
  simp only [probEvent_eq_tsum_ite,← ENNReal.tsum_add]
  apply tsum_congr
  rintro (_|⟨r,a⟩)
  · simp [hasReason,publicHit]
  · cases r <;> simp [hasReason,publicHit]

/-- Either kind of first public overlap produces an exact address in both logs.
A single probability bounds their disjoint union. An eventual abort retains
both lists. The full hash table is averaged after completing all computations. -/
theorem public_le_full_log (p : Prog J D K α) :
    (probEvent (diagnose p) (hasReason .candidate)).toReal + (probEvent (diagnose p) (hasReason .incorrect)).toReal ≤
      mean (fun F : D → K => (probEvent (runFixedTree F p.run empty) matched).toReal) := by
  rw [disjoint_public]
  let c : Seen J D K := fun _ => none
  let o : D → Option J := fun _ => none
  have h := coupled p c o empty (fun _ _ _ e => by cases e) (fun _ _ e => by cases e)
  exact h.trans_eq (fixed_law p (values c) empty matched)

variable {PK SK M S C R : Type} [Fintype M] [Fintype C] [Fintype S] [Nonempty M] [Nonempty S]
  [DecidableEq C] [DecidableEq M] [DecidableEq S]

/-- The actual multi-user CCA game, including adaptively interleaved
decapsulations under each user's own blacklist. -/
theorem public_le_fixed_log (P : STU.Base PK SK C M R) (G : M × S → R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (UChallengeGame.Source u M S C R K) Bool) :
    event P (fun m s => G (m,s)) u cap A .candidate + event P (fun m s => G (m,s)) u cap A .incorrect ≤
      mean (fun F : UChallengeGame.Address M C S → K =>
        (probEvent (runFixedTree F (marked P (fun m s => G (m,s)) u cap A).run empty) matched).toReal) :=
  public_le_full_log _

/-- Average over the shared G table of the multi-user experiment. Key
generation and every adaptive choice are part of the marked program. -/
theorem public_le_averaged_log [Fintype R] (P : STU.Base PK SK C M R) (u cap : ℕ)
    (A : (Fin u → PK) → OracleComp (UChallengeGame.Source u M S C R K) Bool) :
    mean (fun G : M × S → R =>
        event P (fun m s => G (m,s)) u cap A .candidate + event P (fun m s => G (m,s)) u cap A .incorrect) ≤
      mean (fun G : M × S → R => mean (fun F : UChallengeGame.Address M C S → K =>
        (probEvent (runFixedTree F (marked P (fun m s => G (m,s)) u cap A).run empty) matched).toReal)) :=
  mean_le _ _ fun G => public_le_fixed_log P G u cap A

end
end Frodo.Security.UCandidateEvent
