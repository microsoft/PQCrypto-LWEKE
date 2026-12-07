import SecurityProofs.Figure5.G2Collision

/-! Conditional cost of hitting a set of old raw F inputs in a fresh
encapsulation. The encryption coins can determine the ciphertext. On a
G₂ miss the second half of the reply is independent of those coins. -/
namespace Frodo.Security.Figure5PriorInputs
open Games OracleComp OracleSpec Figure5Game DeferredSampling UCCAAverage
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false
abbrev Bits := List Bool
variable {PK SK C M S D R K Z SS X Y : Type}

abbrev finish (w : Wire PK C M S D K Z) (c : C) (s : S) (k : K) := w.ct c ++ w.salt s ++ w.key k

def Binds (w : Wire PK C M S D K Z) := ∀ c, Function.Injective (fun z : S × K => finish w c z.1 z.2)

theorem profile_binds (p : Frodo.KEM.Profile) : Binds (Figure5Profile.wire p) := by
  intro c x y h
  exact congrArg Prod.snd (Figure5Wire.finish_address_inj p (a₁:=(c,x)) (a₂:=(c,y)) h)

variable [Fintype M] [Nonempty M] [Fintype S] [Nonempty S]
  [Fintype R] [Nonempty R] [Fintype K] [Nonempty K] [SelectableType (R×K)]

abbrev test (w : Wire PK C M S D K Z) (old : Finset Bits) (c : C) (s : S) (k : K) : ℝ :=
  if finish w c s k ∈ old then 1 else 0

theorem fresh (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (binds : Binds w)
    (pk : PK) (m : M) (old : Finset Bits) :
    mean (fun s => mean (fun v : R × K => test w old (P.encrypt pk m v.1) s v.2)) ≤
      (old.card:ℝ)/((Fintype.card S:ℝ)*Fintype.card K) := by
  simp_rw [mean_prod]
  rw [mean_comm]
  apply (mean_le _ (fun _ : R => (old.card:ℝ)/((Fintype.card S:ℝ)*Fintype.card K)) _).trans_eq (mean_const _)
  intro r
  let f := fun z : S×K => finish w (P.encrypt pk m r) z.1 z.2
  let pre := Finset.univ.filter (fun z => f z ∈ old)
  have subset : pre.image f ⊆ old := by
    intro x hx
    obtain ⟨z,hz,rfl⟩ := Finset.mem_image.mp hx
    exact (Finset.mem_filter.mp hz).2
  have cnt := Finset.card_le_card subset
  rw [Finset.card_image_of_injective _ (binds _)] at cnt
  rw [← mean_prod (fun z : S×K => if f z ∈ old then (1:ℝ) else 0)]
  simpa [mean,pre,← Finset.sum_filter,Fintype.card_prod] using
    div_le_div_of_nonneg_right (show (pre.card:ℝ) ≤ old.card by exact_mod_cast cnt)
      (by positivity : 0 ≤ ((Fintype.card S:ℝ)*Fintype.card K))

def answer [SelectableType X] (v : Option X) : ProbComp X :=
  match v with | some x => pure x | none => $ᵗ X

def readG₂ (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK)
    (cache : Bits → Option (R×K)) (p : Finset Bits) (d : D) (m : M) (s : S) : ProbComp Bool := do
  let v ← answer (cache (Figure5Public.addr w m s d))
  return decide (finish w (P.encrypt pk m v.1) s v.2 ∈ p)

private abbrev win (p : ProbComp Bool) := (probOutput p true).toReal

private theorem cell (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK)
    (cache : Bits → Option (R×K)) (oldG oldF : Finset Bits) (covers : ∀ a, (cache a).isSome → a ∈ oldG)
    (d : D) (m : M) (s : S) :
    win (readG₂ P w pk cache oldF d m s) ≤
      (if Figure5Public.addr w m s d ∈ oldG then 1 else 0) +
      mean (fun v : R×K => test w oldF (P.encrypt pk m v.1) s v.2) := by
  by_cases h : Figure5Public.addr w m s d ∈ oldG
  · rw [if_pos h]
    apply (ENNReal.toReal_mono (by norm_num : (1:ℝ≥0∞) ≠ ⊤) probOutput_le_one).trans
    simp only [ENNReal.toReal_one,le_add_iff_nonneg_right]
    unfold mean
    exact div_nonneg (Finset.sum_nonneg fun _ _ => by unfold test; split <;> norm_num) (by positivity)
  · have miss : cache (Figure5Public.addr w m s d) = none := by
      cases e : cache _ with
      | some x => exact False.elim (h (covers _ (by simp [e])))
      | none => rfl
    simp only [if_neg h,zero_add,readG₂,miss,answer,win,uniform_then]
    apply mean_le; intro v
    simp [test,probOutput_pure,apply_ite ENNReal.toReal]

/-- The lists here may include every earlier internal and adversarial read
and arbitrary noncanonical public F inputs. Only the new message and salt
are independent of the conditional history. -/
theorem conditional (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (pk : PK)
    (separate : Figure5G2Collision.Separated w) (binds : Binds w)
    (cache : Bits → Option (R×K)) (oldG oldF : Finset Bits) (covers : ∀ a, (cache a).isSome → a ∈ oldG)
    (d : D) :
    mean (fun m => mean (fun s => win (readG₂ P w pk cache oldF d m s))) ≤
      (oldG.card:ℝ)/((Fintype.card M:ℝ)*Fintype.card S) +
      (oldF.card:ℝ)/((Fintype.card S:ℝ)*Fintype.card K) := by
  calc
    _ ≤ mean (fun m => mean (fun s =>
          (if Figure5Public.addr w m s d ∈ oldG then (1:ℝ) else 0) +
          mean (fun v : R×K => test w oldF (P.encrypt pk m v.1) s v.2))) :=
      mean_le _ _ fun m => mean_le _ _ fun s => cell P w pk cache oldG oldF covers d m s
    _ ≤ _ := by
      simp_rw [mean_add]
      apply add_le_add (Figure5G2Collision.risk w separate d oldG)
      exact (mean_le _ (fun _ : M => _) (fun m => fresh P w binds pk m oldF)).trans_eq (mean_const _)

end
end Frodo.Security.Figure5PriorInputs
