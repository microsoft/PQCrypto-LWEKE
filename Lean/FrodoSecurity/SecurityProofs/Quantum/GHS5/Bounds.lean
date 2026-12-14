import SecurityProofs.Quantum.GHS5.Erase
import SecurityProofs.Quantum.GHS5.Compare
import SecurityProofs.Quantum.GHS5.Screen
import SecurityProofs.Quantum.RewindIND

/-! Charge challenge reads only when they can affect the pending
extraction. Average the resulting salt multiplicity over all slot tapes. -/
namespace Frodo.Security.GHS5
open QuantumDecapInstrument QuantumPuncture QuantumDecapInstrument.Sequence
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 300000
set_option maxRecDepth 5000

variable {PK SK M R C S K Z : Type} {u c : ℕ}
  [Fintype R] [Nonempty R] [Fintype M] [Nonempty M] [Fintype PK]
  [Fintype S] [Fintype Z] [LinearOrder (PK × M × S)]

open Figure5MixtureSecurity SHAKEMatrix Rewind

theorem Plan.budget (P : STU.Base PK SK C M R) (pk : Fin u → PK) (sk : Fin u → SK)
    (z : R) (salt : Slot u c → S) (w : Tape u c PK M C S K) (b : Bool)
    (a : Plan u c PK M R C S K Z) (l : History u C S)
    (slots : Finset (Slot u c)) (g h d : ℕ) (cap : a.Bounded slots g h d)
    {ε : ℝ} (spread : ∀ i, Spread P (pk i) ε) :
    Tree.Budget (fun i => i.2.2) salt ε (a.compile P pk sk z salt w b true l) slots g d := by
  induction a generalizing l slots g h d with
  | done => trivial
  | gate U t ih => exact ih l slots g h d cap
  | readG p t ih => exact ⟨cap.1, ih l slots (g-1) h d cap.2⟩
  | readH p t ih => exact ih l slots g (h-1) d cap.2
  | observe p t ih => exact fun o => ih o l slots g h d (cap o)
  | challenge j t ih =>
    rw [compile]
    exact ⟨j,cap.1,rfl,fun r => ih _ _ (slots.erase j) g h d (cap.2 _)⟩
  | decap i ct s t ih =>
    rw [compile]
    split
    · trivial
    · exact ⟨cap.1,request_small _ _ _ _ _ _ (spread i),request_away P (pk i) (sk i) ct s z,
        fun o => ih _ l slots g h (d-1) (cap.2 _)⟩

/-- The maximum multiplicity of a salt over all users, including unused slots. -/
def peak (salt : Slot u c → S) := occupancy (fun _ => ()) salt

theorem peak_cap (salt : Slot u c → S) (s : S) :
    (Finset.univ.filter fun j => salt j = s).card ≤ peak salt := by
  simpa only [fiber,Prod.mk.injEq,true_and,peak] using
    fiber_le_occupancy (fun _ => ()) salt ((),s)

def price (ε : ℝ) (g d : ℕ) (T : ℝ) :=
  d * (2*QuantumExtract.sharpScale ε) * ((g:ℝ)+T+d+1)

/-- Public queries cross all pending records at once. The two other
charges account for same-salt challenge reads and the secret checks. -/
def jointPrice (ε : ℝ) (g d : ℕ) (T : ℝ) :=
  (g:ℝ) * (8 * Real.sqrt (d*ε)) +
    d * (8 * Real.sqrt ε * T + 4 * QuantumExtract.sharpScale ε)

theorem jointPrice_eq (ε : ℝ) (g d : ℕ) (T : ℝ) :
    jointPrice ε g d T =
      8 * (g * Real.sqrt d + d * (T + 2 * Real.sqrt 2)) * Real.sqrt ε := by
  unfold jointPrice QuantumExtract.sharpScale
  rw [Real.sqrt_mul (Nat.cast_nonneg d)]
  ring

theorem jointPrice_le (ε : ℝ) (g d : ℕ) (T : ℝ) (hT : 0 ≤ T) :
    jointPrice ε g d T ≤ price ε g d T := by
  have cost := Tree.erase_cost_le ε g d T hT
  unfold jointPrice price
  linarith only [cost]

/-- One fixed salt tape. Compare the two experiments through the recorded tree. -/
theorem joint_fixed {X : Type} [LinearOrder X] [Fintype X] (bucket : X → S)
    (ε : ℝ) (lo : 0 ≤ ε) (hi : ε ≤ 1) (salt : Slot u c → S) (t : Tree X R Z) (g d : ℕ)
    (cap : Tree.Budget bucket salt ε t Finset.univ g d) (ψ : State Z) (unit : ‖ψ‖ = 1) :
    let v : Ket X R Z := uniformTable ψ
    |t.plain ψ - t.sim v| ≤ t.ffp v + jointPrice ε g d (peak salt) := by
  intro v
  rw [Tree.plain_eq]
  have erase := Tree.joint_erase bucket salt ε t Finset.univ g d (peak salt) cap (peak_cap salt) v
  have cmp := Tree.comparison ε lo hi t (g + (Finset.univ : Finset (Slot u c)).card) d cap.within v
  have unit' : ‖v‖ = 1 := (uniform_norm (X:=X) (Y:=R) ψ).trans unit
  rw [unit'] at erase cmp
  apply (abs_sub_le _ (t.recorded v) _).trans
  apply (add_le_add erase cmp).trans_eq
  unfold jointPrice
  ring

theorem fixed {X : Type} [LinearOrder X] [Fintype X] (bucket : X → S) (ε : ℝ) (e₀ : 0 ≤ ε) (e₁ : ε ≤ 1)
    (salt : Slot u c → S) (t : Tree X R Z) (g d : ℕ)
    (cap : Tree.Budget bucket salt ε t Finset.univ g d)
    (ψ : State Z) (unit : ‖ψ‖ = 1) :
    let v : Ket X R Z := uniformTable ψ
    |t.plain ψ - t.sim v| ≤
      t.ffp v + price ε g d (peak salt) := by
  exact (joint_fixed bucket ε e₀ e₁ salt t g d cap ψ unit).trans
    (add_le_add le_rfl (jointPrice_le ε g d _ (Nat.cast_nonneg _)))

def tau (u c : ℕ) (S : Type) [Fintype S] : ℝ :=
  1 + ((u*c).choose 2 : ℝ) / Fintype.card S

theorem tau_le_two [Nonempty S] (salts : (u*c).choose 2 ≤ Fintype.card S) :
    tau u c S ≤ 2 := by
  have n : (0:ℝ) < Fintype.card S := by exact_mod_cast Fintype.card_pos
  have r : ((u*c).choose 2 : ℝ) / Fintype.card S ≤ 1 :=
    (div_le_one n).mpr (by exact_mod_cast salts)
  unfold tau
  linarith

/-- Uniform slots, including unused ones, control all three loss estimates. -/
theorem mean_peak [Nonempty S] :
    mean (flat (Slot u c → S)) (fun s => (peak s : ℝ)) ≤ tau u c S := by
  rw [Rewind.Public.uniform_mean]
  have occ := Rewind.occupancy_mean (fun _ : Slot u c => ()) S
  have eq : (fun a b : Slot u c => Classical.propDecidable (a=b)) =
      (inferInstance : DecidableEq (Slot u c)) := Subsingleton.elim _ _
  rw [eq] at occ
  simpa only [peak,tau,Slot,Fintype.card_prod,Fintype.card_fin] using occ

theorem average_price [Nonempty S] (ε : ℝ) (g d : ℕ) :
    mean (flat (Slot u c → S)) (fun s => price ε g d (peak s)) ≤ price ε g d (tau u c S) := by
  have bound := mean_peak (u := u) (c := c) (S := S)
  unfold price
  rw [mean_scale,mean_add,mean_add,mean_add,const_mean,const_mean,const_mean]
  apply mul_le_mul_of_nonneg_left _ (by unfold QuantumExtract.sharpScale; positivity)
  gcongr

theorem average_jointPrice [Nonempty S] (ε : ℝ) (g d : ℕ) :
    mean (flat (Slot u c → S)) (fun s => jointPrice ε g d (peak s)) ≤
      jointPrice ε g d (tau u c S) := by
  have bound := mean_peak (u := u) (c := c) (S := S)
  unfold jointPrice
  rw [mean_add,const_mean,mean_scale,mean_add,mean_scale,const_mean]
  gcongr

/-- Minimal change in the stated coefficient when the salt space is
large enough for the expected maximum to be at most two. -/
theorem price_le (ε : ℝ) (g d : ℕ) (T : ℝ) (cap : T ≤ 2) :
    price ε g d T ≤ 12*d*((g:ℝ)+4*d)*Real.sqrt ε := by
  unfold price QuantumExtract.sharpScale
  by_cases zero : d = 0
  · simp [zero]
  have pos : (1:ℝ) ≤ d := by exact_mod_cast (show 1 ≤ d by omega)
  have coef : 8 * Real.sqrt 2 ≤ 12 := by
    nlinarith only [Real.sq_sqrt (by norm_num : (0:ℝ) ≤ 2)]
  calc
    _ = 8*Real.sqrt 2*d*((g:ℝ)+T+d+1)*Real.sqrt ε := by ring
    _ ≤ 8*Real.sqrt 2*d*((g:ℝ)+4*d)*Real.sqrt ε := by
      gcongr _ * ?_ * _
      linarith
    _ ≤ _ := by gcongr

end
end Frodo.Security.GHS5
