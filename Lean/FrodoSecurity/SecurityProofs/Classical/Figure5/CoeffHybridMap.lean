import SecurityProofs.Figure5.UserHybridGame
import SecurityProofs.Figure5.SlotReduction

/-! Specializing an auxiliary public oracle commutes with both Figure 5
hybrids, including the generation of non-target keys and local decryption. -/
namespace Frodo.Security.Figure5CoeffHybridMap
open Games OracleSpec OracleComp Figure5UserHybrid Figure5UserSetup
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 800000
variable {I J PK SK C K X Y : Type} {H : OracleSpec I} {N : OracleSpec J}
variable (t : ∀ d, N.domain d → N.range d)
variable [DecidableEq C] [Fintype K] [Nonempty K]

def pub (A : PublicComp (H ++ₒ N) X) : PublicComp H X :=
  simulateQ (⟨fun
    | query i x => by
      rcases i with n | (i|d)
      · exact ask (O:=PublicOracles H) (.inl n) x
      · exact ask (O:=PublicOracles H) (.inr i) x
      · exact pure (t d x)⟩ : QueryImpl (PublicOracles (H ++ₒ N)) _) A

def source (A : OracleComp (Source u (H ++ₒ N) C K) X) : OracleComp (Source u H C K) X :=
  simulateQ (⟨fun
    | query i x => by
      rcases i with (n | (i|d)) | i
      · exact ask (O:=Source u H C K) (.inl (.inl n)) x
      · exact ask (O:=Source u H C K) (.inl (.inr i)) x
      · exact pure (t d x)
      · exact ask (O:=Source u H C K) (.inr i) x⟩ : QueryImpl (Source u (H ++ₒ N) C K) _) A

theorem pub_bind (A : PublicComp (H ++ₒ N) X) (k : X → PublicComp (H ++ₒ N) Y) :
    pub t (A >>= k) = (pub t A >>= fun v => pub t (k v)) := simulateQ_bind ..
theorem source_bind (A : OracleComp (Source u (H ++ₒ N) C K) X)
    (k : X → OracleComp (Source u (H ++ₒ N) C K) Y) :
    source t (A >>= k) = (source t A >>= fun v => source t (k v)) := simulateQ_bind ..

def project (P : KEM (H ++ₒ N) PK SK C K) : KEM H PK SK C K where
  keygen := pub t P.keygen
  encaps pk := pub t (P.encaps pk)
  decaps sk ct := pub t (P.decaps sk ct)

private def coinsIn {L : OracleSpec I} (A : ProbComp X) : PublicComp L X := liftM A

theorem pub_coins (A : ProbComp X) : pub (H:=H) t (coinsIn A) = coinsIn A := by
  induction A using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind n x k ih => exact congrArg (fun f => ask (O:=PublicOracles H) (.inl n) x >>= f) (funext ih)

theorem pub_row (P : KEM (H ++ₒ N) PK SK C K) (pk : PK) (b : Bool) :
    pub t (row P pk b) = row (project t P) pk b := by
  simp only [row,pub_bind,pub_coins,project]
  have eq := pub_coins (H:=H) t (uniform K)
  congr 1
  funext v
  exact congrArg (fun a => a >>= fun z => pure (v.1,if b then z else v.2)) eq

theorem inject_law (A : PublicComp (H ++ₒ N) X) :
    source t (inject (C:=C) (K:=K) A) = inject (pub t A) := by
  induction A using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind i x k ih =>
    rcases i with n | (i|d)
    · exact congrArg (fun f => ask (O:=Source 1 H C K) (.inl (.inl n)) x >>= f) (funext ih)
    · exact congrArg (fun f => ask (O:=Source 1 H C K) (.inl (.inr i)) x >>= f) (funext ih)
    · exact ih (t d x)

theorem drawKeys_law (G : PublicComp (H ++ₒ N) (PK × SK)) (n : ℕ) :
    pub t (drawKeys G n) = drawKeys (pub t G) n := by
  induction n with
  | zero => rfl
  | succ n ih => simp only [drawKeys,pub_bind,ih]; rfl

theorem drawOthers_law (G : PublicComp (H ++ₒ N) (PK × SK)) (j : Fin u) :
    pub t (drawOthers G j) = drawOthers (pub t G) j := by
  induction u with
  | zero => exact j.elim0
  | succ n ih =>
    refine Fin.cases ?_ (fun j => ?_) j
    · simp only [drawOthers,Fin.cases_zero,pub_bind,drawKeys_law]; rfl
    · simp only [drawOthers,Fin.cases_succ,pub_bind,ih]; rfl

theorem emulate_law (P : KEM (H ++ₒ N) PK SK C K) (j : Fin u) (os : Others j (PK×SK))
    (A : OracleComp (Source u (H ++ₒ N) C K) X) (h : Hist u cap C) :
    source t (emulate P j os A h) = emulate (project t P) j os (source t A) h := by
  induction A using OracleComp.inductionOn generalizing h with
  | pure | failure => rfl
  | query_bind idx x k ih =>
    rcases idx with (n | (i | d)) | (a | a)
    · exact congrArg (fun f => ask (O:=Source 1 H C K) (.inl (.inl n)) x >>= f) (funext fun v => ih v h)
    · exact congrArg (fun f => ask (O:=Source 1 H C K) (.inl (.inr i)) x >>= f) (funext fun v => ih v h)
    · exact ih (t d x) h
    · cases a
      change Fin u at x
      erw [emulate_enc]
      change _ = emulate _ j os (ask (O:=Source u H C K) (.inr (.inl ())) x >>= _) h
      erw [emulate_enc]
      by_cases free : (h.entries x).length < cap
      · rw [dif_pos free,dif_pos free,source_bind]
        by_cases same : x = j
        · rw [dif_pos same,dif_pos same]
          exact congrArg (fun f => targetEnc >>= f) (funext fun v => ih v _)
        · rw [dif_neg same,dif_neg same,inject_law,pub_row]
          exact congrArg _ (funext fun v => ih v _)
      · rw [dif_neg free,dif_neg free]; rfl
    · cases a
      obtain ⟨i,ct⟩ := x
      change source t ((if eq : i = j then targetDec ct else inject _) >>= _) =
        ((if eq : i = j then targetDec ct else inject _) >>= _)
      rw [source_bind]
      by_cases same : i = j
      · rw [dif_pos same,dif_pos same]
        exact congrArg (fun f => targetDec ct >>= f) (funext fun v => ih v h)
      · rw [dif_neg same,dif_neg same,inject_law]
        by_cases banned : ct ∈ h.entries i
        · simp only [if_pos banned]
          exact ih none h
        · simp only [if_neg banned]
          simp only [map_eq_bind_pure_comp,pub_bind]
          exact congrArg (fun f => inject (some <$> (project t P).decaps (os i same).2 ct) >>= f)
            (funext fun v => ih v h)

theorem user_law (P : KEM (H ++ₒ N) PK SK C K) (cap : ℕ) (j : Fin u)
    (A : Attack u (H ++ₒ N) PK C K) (pk : Fin 1 → PK) :
    source t (reduction P cap j A pk) =
      reduction (project t P) cap j (fun v => source t (A v)) pk := by
  simp only [reduction,source_bind,inject_law,drawOthers_law,emulate_law,project]

private theorem slot_enc {L : OracleSpec I} (P : KEM L PK SK C K) (pk : Fin 1 → PK) (s : ℕ)
    (x : Fin 1) (k : C×K → OracleComp (Source 1 L C K) X) (h : Hist 1 cap C) :
    Figure5SlotHybrid.embed P pk s (ask (O:=Source 1 L C K) (.inr (.inl ())) x >>= k) h =
      if free : (h.entries x).length < cap then
        ((if (h.entries x).length = s then ask (O:=Source 1 L C K) (.inr (.inl ())) x
          else Figure5Public.forward (ccaSpec 1 C K) (Figure5SlotHybrid.issue P (pk x) (decide ((h.entries x).length < s)))) >>=
          fun v => Figure5SlotHybrid.embed P pk s (k v) (h.record x v.1 free))
      else failure := by
  by_cases room : (h.entries x).length < cap
  · change (if room : _ then _ else failure) = _
    rw [dif_pos room,dif_pos room]
    by_cases ext : (h.entries x).length = s
    · simp only [if_pos ext]; rfl
    · simp only [if_neg ext]; rfl
  · change (if room : _ then _ else failure) = _
    rw [dif_neg room,dif_neg room]

theorem slot_law (P : KEM (H ++ₒ N) PK SK C K) (pk : Fin 1 → PK) (s : ℕ)
    (A : OracleComp (Source 1 (H ++ₒ N) C K) X) (h : Hist 1 cap C) :
    source t (Figure5SlotHybrid.embed P pk s A h) =
      Figure5SlotHybrid.embed (project t P) pk s (source t A) h := by
  induction A using OracleComp.inductionOn generalizing h with
  | pure | failure => rfl
  | query_bind idx x k ih =>
    rcases idx with (n | (i | d)) | (a | a)
    · exact congrArg (fun f => ask (O:=Source 1 H C K) (.inl (.inl n)) x >>= f) (funext fun v => ih v h)
    · exact congrArg (fun f => ask (O:=Source 1 H C K) (.inl (.inr i)) x >>= f) (funext fun v => ih v h)
    · exact ih (t d x) h
    · cases a
      change Fin 1 at x
      erw [slot_enc]
      change _ = Figure5SlotHybrid.embed _ pk s (ask (O:=Source 1 H C K) (.inr (.inl ())) x >>= _) h
      erw [slot_enc]
      by_cases free : (h.entries x).length < cap
      · rw [dif_pos free,dif_pos free,source_bind]
        by_cases ext : (h.entries x).length = s
        · simp only [if_pos ext]
          exact congrArg (fun f => ask (O:=Source 1 H C K) (.inr (.inl ())) x >>= f) (funext fun v => ih v _)
        · simp only [if_neg ext]
          change (source t (inject (row P (pk x) _)) >>= _) = (inject (row (project t P) (pk x) _) >>= _)
          rw [inject_law,pub_row]
          exact congrArg _ (funext fun v => ih v _)
      · rw [dif_neg free,dif_neg free]; rfl
    · cases a
      obtain ⟨j,c⟩ := x
      change source t (if c ∈ h.entries j then _ else _) = (if c ∈ h.entries j then _ else _)
      by_cases ban : c ∈ h.entries j
      · rw [if_pos ban,if_pos ban]; exact ih none h
      · rw [if_neg ban,if_neg ban]
        exact congrArg (fun f => ask (O:=Source 1 H C K) (.inr (.inr ())) (j,c) >>= f) (funext fun v => ih v h)

end
end Frodo.Security.Figure5CoeffHybridMap
