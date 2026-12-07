import SecurityProofs.Figure5.DecapGuessCore

/-! Figure 5 after one challenge, with public G₁, G₂ and F and any number
of same-user decapsulations. Condition on all off-target cells, the keypair,
fallback secret and encryption coins. -/
namespace Frodo.Security.Figure5DecapGuess
open Games OracleComp OracleSpec Figure5Game Figure5DecapPatch Figure5DecapExclusion
open DeferredSampling USimulation
open Figure5Public (addr)
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1000000
variable {PK SK C M S D R K Z SS X : Type}

abbrev Full (D R K SS C S : Type) := Source 1 D R K SS C S
def patchG (H : Tables D R K SS) (a : List Bool) (k : K) : Tables D R K SS :=
  { H with G₂ := Function.update H.G₂ a ((H.G₂ a).1,k) }
def patchF (H : Tables D R K SS) (f : List Bool) (z : SS) : Tables D R K SS :=
  { H with F := Function.update H.F f z }

def gmark (a : List Bool) : Mark (Full D R K SS C S)
  | .inl (.inr .G₂),x => decide (x=a)
  | _,_ => false

def fmark (a : List Bool) : Mark (Full D R K SS C S)
  | .inl (.inr .F),x => decide (x=a)
  | _,_ => false

def fCost : ((ℕ ⊕ HashIndex) ⊕ (Unit ⊕ Unit)) → ℕ
  | .inl (.inr .F) => 1
  | _ => 0

def gCost : ((ℕ ⊕ HashIndex) ⊕ (Unit ⊕ Unit)) → ℕ
  | .inl (.inr .G₂) => 1
  | _ => 0

variable [DecidableEq C] [DecidableEq S] [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
  [Fintype Z] [Nonempty Z]

def reply (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (H : Tables D R K SS) (pk : PK) (sk : SK) (d : D) (fb : Z) (h : Hist 1 cap (C×S)) :
    Answer (Full D R K SS C S) where
  impl | query i x => match i,x with
    | .inl (.inl n),t => OracleComp.lift (query (spec:=unifSpec) n t)
    | .inl (.inr .G₁),a => pure (H.G₁ a)
    | .inl (.inr .G₂),a => pure (H.G₂ a)
    | .inl (.inr .F),a => pure (H.F a)
    | .inr (.inl ()),_ => failure
    | .inr (.inr ()),(j,ct) =>
      fixedTable H (allowedDecaps (saltedFO P w) (fun _ : Fin 1 => (sk,pk,fb,d)) h j ct)

def eval (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (H : Tables D R K SS) (pk : PK) (sk : SK) (d : D) (fb : Z) (h : Hist 1 cap (C×S))
    (A : OracleComp (Full D R K SS C S) X) := simulateQ (reply P w H pk sk d fb h) A

def reveal (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (H : Tables D R K SS) (pk : PK) (sk : SK) (d : D) (fb : Z) (h : Hist 1 cap (C×S))
    (a : List Bool) (A : OracleComp (Full D R K SS C S) X) := hits (reply P w H pk sk d fb h) (gmark a) A

private theorem reply_eq (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (bd : bindsDerivation w) (bf : bindsCiphertext w) (H J : Tables D R K SS)
    (pk : PK) (sk : SK) (d : D) (fb : Z) (m : M) (s : S) (h : Hist 1 cap (C×S))
    (logged : challengeCT P w H pk d m s ∈ h.entries 0)
    (agree : AgreesAt H J (addr w m s d) (target P w H pk d m s))
    (i) (x : (Full D R K SS C S).domain i)
    (safe : (gmark (addr w m s d) i x || fmark (target P w H pk d m s) i x) = false) :
    (reply P w H pk sk d fb h).impl (query i x) = (reply P w J pk sk d fb h).impl (query i x) := by
  rcases i with (n|(⟨⟩|⟨⟩|⟨⟩))|(⟨⟩|⟨⟩)
  · rfl
  · exact congrArg pure (agree.digest _)
  · exact congrArg pure (agree.derive _ (by simpa [gmark,fmark] using safe))
  · exact congrArg pure (agree.final _ (by simpa [gmark,fmark] using safe))
  · rfl
  · obtain ⟨j,ct⟩ := x
    have hj : j = 0 := Subsingleton.elim _ _; subst j
    exact same_user P w bd bf H J pk sk d fb m s h ct logged agree

private theorem point (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (bd : bindsDerivation w) (bf : bindsCiphertext w) (H : Tables D R K SS)
    (pk : PK) (sk : SK) (d : D) (fb : Z) (m : M) (s : S) (h : Hist 1 cap (C×S))
    (logged : challengeCT P w H pk d m s ∈ h.entries 0) (k : K) (z : SS)
    (A : OracleComp (Full D R K SS C S) Bool) :
    let a := addr w m s d
    let f := finish w (challengeCT P w H pk d m s) (.inl k)
    let J := patchG H a k
    let L := patchF J f z
    |Pr (eval P w L pk sk d fb h A) - Pr (eval P w J pk sk d fb h A)| ≤
      Pr (reveal P w H pk sk d fb h a A) + Pr (hits (reply P w H pk sk d fb h) (fmark f) A) := by
  intro a f J L
  have g (x : List Bool) (ne : x ≠ a) : J.G₂ x = H.G₂ x := Function.update_of_ne ne _ _
  have ends : L.F = Function.update H.F f z := rfl
  have lTarget : target P w L pk d m s = f := by simp [L,J,a,f,target,challengeCT,patchF,patchG]
  have jTarget : target P w J pk d m s = f := by simp [J,a,f,target,challengeCT,patchG]
  have lLog : challengeCT P w L pk d m s ∈ h.entries 0 := by simpa [challengeCT,L,J,patchG,patchF,a] using logged
  have jLog : challengeCT P w J pk d m s ∈ h.entries 0 := by simpa [challengeCT,J,patchG,a] using logged
  have agL : AgreesAt L H a (target P w L pk d m s) :=
    ⟨fun _ => rfl, by simp [L,J,patchF,patchG],g,fun x ne => by
      rw [lTarget] at ne; rw [ends,Function.update_of_ne ne]⟩
  have agJ : AgreesAt J H a (target P w J pk d m s) :=
    ⟨fun _ => rfl,by simp [J,patchG],g,fun _ _ => rfl⟩
  apply le_trans _ (split_hits (reply P w H pk sk d fb h) (gmark a) (fmark f) A)
  apply upto
  intro i x safe
  exact ⟨reply_eq P w bd bf L H pk sk d fb m s h lLog agL i x (lTarget.symm ▸ safe),
    reply_eq P w bd bf J H pk sk d fb m s h jLog agJ i x (jTarget.symm ▸ safe)⟩

private theorem f_atom [Fintype K] [Nonempty K] (enc : K ↪ List Bool) (i) (x : (Full D R K SS C S).domain i) :
    mean (fun k => if fmark (enc k) i x then (1:ℝ) else 0) ≤ (fCost i:ℝ)/Fintype.card K := by
  rcases i with (n|(⟨⟩|⟨⟩|⟨⟩))|(⟨⟩|⟨⟩) <;> try simp [fmark,fCost]
  by_cases valid : ∃ k, enc k = x
  · obtain ⟨k₀,rfl⟩ := valid
    simp [mean,enc.injective.eq_iff]
  · have none (k : K) : x ≠ enc k := fun e => valid ⟨k,e.symm⟩
    simp [none]

private theorem average {T V : Type} [Fintype T] [Nonempty T] [Fintype V] [Nonempty V]
    (l r extra : T → V → ℝ) (seen : V → ℝ) (eps : ℝ)
    (pt : ∀ t z, |l t z-r t z| ≤ seen z + extra t z) (avg : ∀ z, mean (fun t => extra t z) ≤ eps) :
    |mean (fun t => mean (l t))-mean (fun t => mean (r t))| ≤ mean seen + eps := by
  rw [mean_comm l,mean_comm r,mean_sub]
  apply (abs_mean_le _).trans
  calc
    _ ≤ mean (fun z => seen z+eps) := by
      apply mean_le; intro z
      rw [mean_sub]
      apply (abs_mean_le _).trans
      apply (mean_le _ _ (fun t => pt t z)).trans
      have add : mean (fun t => seen z+extra t z) = seen z + mean (fun t => extra t z) := by
        unfold mean; rw [Finset.sum_add_distrib,add_div]
        congr 1; exact mean_const _
      rw [add]; exact add_le_add_right (avg z) _
    _ = _ := by unfold mean; rw [Finset.sum_add_distrib,add_div]; congr 1; exact mean_const _

/-- An off-table experiment may fix the receiver's secret and all unaffected
hash cells. Only explicit G₂ reads at the challenge address and explicit F
guesses are charged, regardless of the number of decapsulations. -/
theorem fixed_gap [Fintype K] [Nonempty K] [Fintype SS] [Nonempty SS]
    (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (bd : bindsDerivation w) (bf : bindsCiphertext w) (inj : Function.Injective w.key) (H : Tables D R K SS)
    (pk : PK) (sk : SK) (d : D) (fb : Z) (m : M) (s : S) (h : Hist 1 cap (C×S))
    (logged : challengeCT P w H pk d m s ∈ h.entries 0) (A : SS → OracleComp (Full D R K SS C S) Bool)
    (qF : ℕ) (budget : ∀ z, Within fCost (A z) qF) :
    let a := addr w m s d
    let f := fun k => finish w (challengeCT P w H pk d m s) (.inl k)
    let J := fun k => patchG H a k
    |mean (fun k => mean (fun z => Pr (eval P w (patchF (J k) (f k) z) pk sk d fb h (A z)))) -
     mean (fun k => mean (fun z => Pr (eval P w (J k) pk sk d fb h (A z))))| ≤
       mean (fun z => Pr (reveal P w H pk sk d fb h a (A z))) + (qF:ℝ)/Fintype.card K := by
  intro a f J
  apply average (extra:=fun k z => Pr (hits (reply P w H pk sk d fb h) (fmark (f k)) (A z)))
  · intro k z; exact point P w bd bf H pk sk d fb m s h logged k z (A z)
  · intro z
    let enc : K ↪ List Bool := ⟨f,fun _ _ eq => inj (List.append_cancel_left eq)⟩
    exact guess (reply P w H pk sk d fb h) (fun k => fmark (enc k)) fCost (f_atom enc) (A z) qF (budget z)

end
end Frodo.Security.Figure5DecapGuess
