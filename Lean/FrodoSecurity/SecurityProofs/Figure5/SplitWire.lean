import SecurityProofs.Figure5.Split

/-! The split-output hop on Figure 5's literal wire encodings. Condition on
a public key, message, salt, G₁, and the entries of G₂ away from this new
challenge; draw the encryption coin and prekey independently. -/
namespace Frodo.Security.Figure5Split
open OracleComp OracleSpec Games DeferredSampling USimulation
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
variable {D R K SS PK SK C M S Z α : Type}

def partialTables (G₁ : List Bool → D) (G₂ : List Bool → R × K) :
    QueryImpl (PublicOracles (hashSpec D R K SS)) (PublicComp (List Bool →ₒ SS)) where
  impl | query i x => match i,x with
    | .inl n,t => OracleComp.lift (query (spec:=PublicOracles (List Bool →ₒ SS)) (Sum.inl n) t)
    | .inr .G₁,t => pure (G₁ t)
    | .inr .G₂,t => pure (G₂ t)
    | .inr .F,t => OracleComp.lift (query (spec:=PublicOracles (List Bool →ₒ SS)) (Sum.inr ()) t)

def input (w : Wire PK C M S D K Z) (H : List Bool → D) (pk : PK) (m : M) (s : S) :=
  w.digest (H (w.pk pk)) ++ w.msg m ++ w.salt s

/-- Only the F query of the literal Figure 5 encapsulation remains after
fixing G₁ and G₂. The private randomness oracle stays available. -/
theorem enc_after_split (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (H : List Bool → D) (G : List Bool → R × K) (pk : PK) (m : M) (s : S) :
    simulateQ (partialTables H G) (sfoEncAt (SS:=SS) P w pk m s) =
      (let (r,k) := G (input w H pk m s)
       let c := P.encrypt pk m r
       do let z ← OracleComp.lift (query (spec:=PublicOracles (List Bool →ₒ SS)) (.inr ()) (w.ct c ++ w.salt s ++ w.key k))
          pure ((c,s),z)) := by rfl

abbrev Observe (C S R K SS : Type) := C × S → SS → OracleComp (Spec (List Bool) (List Bool) R K SS) Bool

variable [Fintype R] [Nonempty R] [SelectableType R] [Fintype K] [Nonempty K] [SelectableType K]
  [Fintype SS] [Nonempty SS] [SelectableType SS] [DecidableEq SS]

/-- Use the real shared secret. The challenger runs the literal sfoEncAt
and gives its actual ciphertext, salt and key to the subsequent observer. -/
def realWire (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (H : List Bool → D) (G : List Bool → R × K) (pk : PK) (m : M) (s : S) (A : Observe C S R K SS) : ProbComp Bool := do
  let r ← $ᵗ R
  let k ← $ᵗ K
  let G' := Function.update G (input w H pk m s) (r,k)
  Games.runROM (do let (ct,z) ← simulateQ (partialTables H G') (sfoEncAt P w pk m s)
                   (liftM (run G' (A ct z)) : PublicComp (List Bool →ₒ SS) Bool))

def idealWire (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (H : List Bool → D) (G : List Bool → R × K) (pk : PK) (m : M) (s : S) (A : Observe C S R K SS) : ProbComp Bool := do
  let r ← $ᵗ R
  ideal (input w H pk m s) G r (A (P.encrypt pk m r,s))

def revealedWire (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (H : List Bool → D) (G : List Bool → R × K) (pk : PK) (m : M) (s : S) (A : Observe C S R K SS) : ProbComp Bool := do
  let r ← $ᵗ R
  revealed (input w H pk m s) G (A (P.encrypt pk m r,s))

private def addr (w : Wire PK C M S D K Z) (inj : Function.Injective w.key) (c : C) (s : S) :=
  finalAddress (w.ct c ++ w.salt s) (⟨w.key,inj⟩ : K ↪ List Bool)

private theorem real_wire_eq (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (inj : Function.Injective w.key) (H : List Bool → D) (G : List Bool → R × K) (pk : PK) (m : M) (s : S)
    (A : Observe C S R K SS) :
    realWire P w H G pk m s A =
      (($ᵗ R) >>= fun r => real (input w H pk m s) G r (addr w inj (P.encrypt pk m r) s) (A (P.encrypt pk m r,s))) := by
  unfold realWire real
  apply congrArg (fun f => ($ᵗ R) >>= f); funext r
  apply congrArg (fun f => ($ᵗ K) >>= f); funext k
  dsimp only
  rw [enc_after_split]
  simp only [Function.update_self,bind_assoc,pure_bind]
  rw [← runROM_hash]
  rfl

/-- Conditional challenge-first bound for Figure 5. There is no charge per
G₂ query here: the term is exactly the probability of querying the explicit
digest/message/salt string in the experiment with an independent challenge
word. All F inputs are bitstrings; only the prekey encoding must be injective. -/
theorem wire_gap (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (inj : Function.Injective w.key) (H : List Bool → D) (G : List Bool → R × K) (pk : PK) (m : M) (s : S)
    (A : Observe C S R K SS) (qF : ℕ) (budget : ∀ ct z, Within cost (A ct z) qF) :
    |(probOutput (realWire P w H G pk m s A) true).toReal -
      (probOutput (idealWire P w H G pk m s A) true).toReal| ≤
      (probOutput (revealedWire P w H G pk m s A) true).toReal + qF / (Fintype.card K : ℝ) := by
  rw [real_wire_eq P w inj]; unfold idealWire revealedWire
  simp only [uniform_then]
  rw [mean_sub]
  apply (abs_mean_le _).trans
  let b := (qF:ℝ)/(Fintype.card K : ℝ)
  let e := fun r => (probOutput (revealed (input w H pk m s) G (A (P.encrypt pk m r,s))) true).toReal
  calc
    _ ≤ mean (fun r => e r + b) := mean_le _ _ fun r =>
      gap (input w H pk m s) G r (addr w inj (P.encrypt pk m r) s) _ qF (budget _)
    _ = _ := by
      change mean (fun r => e r + b) = mean e + b
      conv_rhs => arg 2; rw [← mean_const (X:=R) b]
      simp [mean,Finset.sum_add_distrib,add_div]

end
end Frodo.Security.Figure5Split
