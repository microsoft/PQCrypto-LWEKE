import SecurityProofs.GHS.Extract
import SecurityProofs.AppendixC.UCandidateRows
import SecurityProofs.GHSCompat.UCandidateRows
import SecurityProofs.AppendixC.UQueryExtraction

/-! One transcript machine for all GHS users. Only explicit H queries
reveal a plaintext to the simulator. Legal decapsulations ask for a
hidden row indexed by the public key and the complete ciphertext. -/
namespace Frodo.Security.GHS.Extract
open Games OracleSpec OracleComp UChallengeGame UKeySeparation UCandidateRows USimulation
noncomputable section
variable {PK SK M S C R K α : Type} {u cap : ℕ}

private theorem free_bind (d : ProbComp X) (k : X → OracleComp (Spec M C K) α) (q : ℕ)
    (h : ∀ x, Within knownCost (k x) q) : Within knownCost (draw d >>= k) q := by
  have free : Within knownCost (draw d : OracleComp (Spec M C K) X) 0 := by
    induction d using OracleComp.inductionOn with
    | pure | failure => trivial
    | query_bind i x k ih => exact ⟨Nat.zero_le _,ih⟩
  exact Nat.zero_add q ▸ Within.bind free h

variable [DecidableEq PK] [DecidableEq C] [DecidableEq S]
  [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [SelectableType K]

def machine (P : STU.Base PK SK C M R) (g : M × S → PK → R) (ks : Fin u → PK × SK)
    (a : OracleComp (Theorem8.Source u PK M S C R K) α) :
    Hist u cap (Address M (PK × C) S) → List (Address M (PK × C) S) →
      OracleComp (Spec M ((PK × C) × S) K) (UCandidateLog.Output u cap M (PK × C) S) :=
  a.construct' (fun _ h xs => pure (xs,h)) (fun i t _ next h xs => match i,t,next with
    | .inl (.inl n),t,k => draw (OracleComp.lift (query (spec:=unifSpec) n t)) >>= fun y => k y h xs
    | .inl (.inr (.inl ())),((pk,m),s),k => k (g (m,s) pk) h xs
    | .inl (.inr (.inr ())),((pk,m),c,s),k =>
        let addr := (m,(pk,c),s)
        known addr >>= fun v => k v.1 h (addr::xs)
    | .inr (.inl ()),j,k => if room : (h.entries j).length < cap then do
        let m ← draw (STU.draw M)
        let s ← draw (STU.draw S)
        let z ← draw ($ᵗ K)
        let pk := pub ks j
        let c := P.enc pk m (g (m,s) pk)
        k ((c,s),z) (h.record j (m,(pk,c),s) room) xs
      else pure (xs,h)
    | .inr (.inr ()),(j,c,s),k =>
        if ((pub ks j,c),s) ∈ (h.entries j).map Prod.snd then k none h xs
        else hidden ((pub ks j,c),s) >>= fun v => k (some v) h xs)
    (fun h xs => pure (xs,h))

/-- Explicit H queries are the only calls charged to the plaintext-check
budget, even when several users request decapsulations adaptively. -/
theorem machine_budget (P : STU.Base PK SK C M R) (g : M × S → PK → R) (ks : Fin u → PK × SK)
    (a : OracleComp (Theorem8.Source u PK M S C R K) α)
    (h : Hist u cap (Address M (PK × C) S)) (xs : List (Address M (PK × C) S))
    (qH : ℕ) (hf : Within UQueryExtraction.fCost a qH) :
    Within knownCost (machine P g ks a h xs) qH := by
  induction a using OracleComp.inductionOn generalizing h xs qH with
  | pure | failure => trivial
  | query_bind i t k ih =>
    obtain ⟨cost,rest⟩ := hf
    rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
    · apply free_bind
      intro y
      exact ih y h xs qH (rest y)
    · rcases t with ⟨⟨pk,m⟩,s⟩
      exact ih (g (m,s) pk) h xs qH (rest _)
    · rcases t with ⟨⟨pk,m⟩,c,s⟩
      exact ⟨cost,fun v => ih v.1 h ((m,(pk,c),s)::xs) _ (rest _)⟩
    · change Within knownCost (if r : (h.entries t).length < cap then _ else _) _
      split
      · apply free_bind; intro m
        apply free_bind; intro s
        apply free_bind; intro z
        exact ih _ _ _ qH (rest _)
      · trivial
    · rcases t with ⟨j,c,s⟩
      change Within knownCost (if ((pub ks j,c),s) ∈ (h.entries j).map Prod.snd then _ else _) _
      split
      · exact ih none h xs qH (rest _)
      · exact ⟨Nat.zero_le _,fun v => ih (some v) h xs qH (rest _)⟩

/-- With distinct keys, every legal decapsulation uses its own user's
decoder and fallback. The machine with the actual H table reproduces the
whole tagged experiment, including logs from incomplete executions. -/
theorem raw_machine [DecidableEq M] [NeZero u] (P : STU.Base PK SK C M R)
    (g : M × S → PK → R) (F : Address M (PK × C) S → K)
    (ks : Fin u → PK × SK) (fb : Fin u → M)
    (a : OracleComp (Theorem8.Source u PK M S C R K) α)
    (h : Hist u cap (Address M (PK × C) S)) (xs : List (Address M (PK × C) S))
    (inj : Function.Injective (pub ks)) :
    rawMany (decoder P g ks) (owner (pub ks)) fb F (machine P g ks a h xs) =
      UCandidateLog.trace (tagged P) g F (extend ks fb) (Theorem8.compile (pub ks) a) h xs := by
  induction a using OracleComp.inductionOn generalizing h xs with
  | pure | failure => exact rawMany_pure ..
  | query_bind i t k ih =>
    rcases i with (n | (⟨⟩ | ⟨⟩)) | (⟨⟩ | ⟨⟩)
    · change rawMany _ _ _ _ (draw _ >>= _) = _
      rw [rawMany_bind,rawMany_draw]
      exact congrArg (fun v => OracleComp.lift (query (spec:=unifSpec) n t) >>= v)
        (funext fun y => ih y h xs)
    · rcases t with ⟨⟨pk,m⟩,s⟩
      exact ih (g (m,s) pk) h xs
    · rcases t with ⟨⟨pk,m⟩,c,s⟩
      change rawMany _ _ _ _ (known _ >>= _) = _
      rw [rawMany_bind,rawMany_known,pure_bind]
      exact ih (F (m,(pk,c),s)) h ((m,(pk,c),s)::xs)
    · change rawMany _ _ _ _ (if r : (h.entries t).length < cap then _ else _) =
        (if r : (h.entries t).length < cap then _ else _)
      split
      · simp only [rawMany_bind,rawMany_draw]
        apply congrArg (STU.draw M).bind; funext m
        apply congrArg (STU.draw S).bind; funext s
        apply congrArg (fun v => ($ᵗ K) >>= v); funext z
        exact ih _ _ _
      · exact rawMany_pure ..
    · rcases t with ⟨j,c,s⟩
      -- The two games decide membership via different product instances.
      let blocked := ((pub ks j,c),s) ∈ (h.entries j).map Prod.snd
      let branch {T : Type 1} (d : Decidable blocked) (x y : T) := @ite T blocked d x y
      change rawMany (decoder P g ks) (owner (pub ks)) fb F (branch _ _ _) = branch _ _ _
      unfold branch
      by_cases e : blocked
      · simp only [ite_eq_left e]
        exact ih none h xs
      · simp only [ite_eq_right e,rawMany_bind,rawMany_hidden,pure_bind,decoder,owner_eq _ inj]
        exact ih _ h xs

end
end Frodo.Security.GHS.Extract
