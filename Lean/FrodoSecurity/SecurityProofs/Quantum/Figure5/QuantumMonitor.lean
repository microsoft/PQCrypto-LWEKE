import SecurityProofs.Quantum.Figure5.QuantumXOF

/-! One punctured experiment monitors the challenge plaintext in G₂ and the
independent challenge prekey in F. Its reference oracle has neither entry
programmed. Both real and random key games agree with it on a miss. -/
namespace Frodo.Security.Figure5QuantumMonitor
open Frodo Figure5Profile Figure5QuantumCPA QROM QuantumPuncture Figure5MixtureSecurity SHAKEMatrix
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option maxRecDepth 5000
set_option maxHeartbeats 800000
variable {p : Profile} {W : Type} [Fintype W] {q : ℕ}
abbrev Secrets (p : Profile) := Field p × Field p

def marksAddress (a : Addr p) (t : Secrets p) : Prop :=
  match a with
  | .inl _ => False
  | .inr (.inl x) => x.2.1 = t.1
  | .inr (.inr x) => x.2.2 = t.2

def marked (p : Profile) (t : Secrets p) : Finset (Addr p) := Finset.univ.filter (marksAddress · t)

theorem count (a : Addr p) :
    (Finset.univ.filter (fun t : Secrets p => marksAddress a t)).card ≤ Fintype.card (Field p) := by
  rcases a with a | (x|y)
  · simp only [marksAddress]
    erw [Finset.filter_false, Finset.card_empty]
    exact Nat.zero_le _
  · calc
      _ = (({x.2.1} : Finset (Field p)).product (Finset.univ : Finset (Field p))).card := by
        apply congrArg Finset.card
        ext ⟨a,b⟩; simp [marksAddress,eq_comm]
      _ ≤ _ := by simp
  · calc
      _ = ((Finset.univ : Finset (Field p)).product {y.2.2}).card := by
        apply congrArg Finset.card
        ext ⟨a,b⟩; simp [marksAddress,eq_comm]
      _ ≤ _ := by simp

theorem flat_pair_mean (f : Secrets p → ℝ) :
    mean (flat (Field p)) (fun m => mean (flat (Field p)) (fun k => f (m,k))) =
      (∑ t : Secrets p, f t)/(Fintype.card (Secrets p):ℝ) := by
  simp only [mean,flat,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,ENNReal.toReal_natCast,
    Fintype.sum_prod_type,Fintype.card_prod,Nat.cast_mul,←Finset.mul_sum,div_eq_mul_inv,mul_inv_rev]
  ring

def locus (t : Secrets p) : Finset (Basis (Addr p) W (width p)) := Finset.univ.filter fun b => marksAddress b.1 t

private theorem same_query (t : Secrets p) (H H' : Addr p → Word (width p))
    (same : ∀ x, ¬marksAddress x t → H x = H' x) (v : Space p W) :
    QROM.query H (keep (locus t) v) = QROM.query H' (keep (locus t) v) := by
  ext ⟨x,y,z⟩
  change keep (locus t) v (x,wordXor y (H x),z) = keep (locus t) v (x,wordXor y (H' x),z)
  by_cases h : marksAddress x t
  · simp [keep, locus, h]
  · rw [same x h]

private def step (t : Secrets p) (H H' : Addr p → Word (width p))
    (same : ∀ x, ¬marksAddress x t → H x = H' x) (U : Gate p W) : Layer (Basis (Addr p) W (width p)) :=
  ⟨U,QROM.query H,QROM.query H',locus t,same_query t H H' same⟩

private def reference (t : Secrets p) (H : Addr p → Word (width p)) :=
  step (W:=W) t H H (fun _ _ => rfl)

def hit (C : Circuit p W q) (H : Addr p → Word (width p)) (m k : Field p) :=
  find (C.gates.map (reference (m,k) H)) C.input

theorem hit_nonneg (C : Circuit p W q) (H : Addr p → Word (width p)) (m k : Field p) :
    0 ≤ hit C H m k := find_nonneg ..

theorem hit_le_one (C : Circuit p W q) (H : Addr p → Word (width p)) (m k : Field p) :
    hit C H m k ≤ 1 := by
  have e := mass_conservation (C.gates.map (reference (m,k) H)) C.input
  rw [C.unit, one_pow] at e
  exact (le_add_of_nonneg_right (sq_nonneg _)).trans e.le

private theorem first_layer (v : Space p W) (unit : ‖v‖=1) :
    (∑ t : Secrets p, acceptMass (locus t) v) ≤ Fintype.card (Field p) := by
  have expand (t : Secrets p) : acceptMass (locus t) v = ∑ b, if marksAddress b.1 t then ‖v b‖^2 else 0 := by
    simp [acceptMass,locus,Finset.sum_filter]
  simp_rw [expand]
  rw [Finset.sum_comm]
  calc
    _ ≤ ∑ b, (Fintype.card (Field p):ℝ)*‖v b‖^2 := by
      apply Finset.sum_le_sum; intro b _
      rw [←Finset.sum_filter,Finset.sum_const,nsmul_eq_mul]
      exact mul_le_mul_of_nonneg_right (Nat.cast_le.mpr (count b.1)) (sq_nonneg _)
    _ = _ := by rw [←Finset.mul_sum,←PiLp.norm_sq_eq_of_L2 (fun _ : Basis (Addr p) W (width p) => ℂ) v,unit,one_pow,mul_one]

private theorem exposure (gates : List (Gate p W)) (H : Addr p → Word (width p)) (v : Space p W) (unit : ‖v‖=1) :
    (∑ t : Secrets p, ∑ j, referenceMass (gates.map (reference t H)) v j) ≤
      (gates.length:ℝ)*Fintype.card (Field p) := by
  induction gates generalizing v with
  | nil => simp
  | cons U us ih =>
    have split (t : Secrets p) : (∑ j, referenceMass ((U::us).map (reference t H)) v j) =
        acceptMass (locus t) (U v) + ∑ j, referenceMass (us.map (reference t H)) (QROM.query H (U v)) j := by
      change (∑ j : Fin ((us.map (reference t H)).length+1), referenceMass ((U::us).map (reference t H)) v j) = _
      rw [Fin.sum_univ_succ]; rfl
    simp_rw [split]
    rw [Finset.sum_add_distrib]
    have first := first_layer (U v) (by simpa using unit)
    have rest := ih (QROM.query H (U v)) (by simpa using unit)
    simp only [List.length_cons,Nat.cast_add,Nat.cast_one,add_mul,one_mul]
    linarith [first,rest]

theorem blind (C : Circuit p W q) (H : Addr p → Word (width p)) :
    mean (flat (Field p)) (fun m => mean (flat (Field p)) (fun k => hit C H m k)) ≤
      4*(q:ℝ)/(Fintype.card (Field p):ℝ) := by
  rw [flat_pair_mean (fun t => hit C H t.1 t.2)]
  have h := Finset.sum_le_sum (s:=Finset.univ) fun (t : Secrets p) _ => union_bound (C.gates.map (reference t H)) C.input
  rw [←Finset.mul_sum] at h
  have e := exposure C.gates H C.input C.unit
  rw [C.count] at e
  have bound := h.trans (mul_le_mul_of_nonneg_left e (by norm_num))
  change (∑ t : Secrets p, find (C.gates.map (reference t H)) C.input)/(Fintype.card (Secrets p):ℝ) ≤ _
  rw [Fintype.card_prod,Nat.cast_mul,←div_div]
  gcongr
  apply (div_le_iff₀ (by exact_mod_cast Fintype.card_pos (α:=Field p))).mpr
  simpa [mul_assoc] using bound

theorem games_equal_off (g : G₁ p) (h : G₂ p) (f : F p) (pk : Pub p) (c : Body p)
    (s : Salt p) (m : Field p) (r : Seed p) (k z : Field p) (b : Bool) (x : Addr p) (miss : ¬marksAddress x (m,k)) :
    oracle p g (Function.update h (g pk,m,s) (r,k)) (if b then Function.update f (c,s,k) z else f) x =
      oracle p g h f x := by
  rcases x with a | (v|y)
  · rfl
  · have ne : v ≠ (g pk,m,s) := fun e => miss (by subst v; rfl)
    cases b <;> simp [Figure5QuantumCPA.oracle,Function.update_of_ne ne]
  · have ne : y ≠ (c,s,k) := fun e => miss (by subst y; rfl)
    cases b <;> simp [Figure5QuantumCPA.oracle,Function.update_of_ne ne]

private theorem run_steps (t : Secrets p) (H H' : Addr p → Word (width p))
    (same : ∀ x, ¬marksAddress x t → H x = H' x) (b : Bool) (us : List (Gate p W)) (v : Space p W) :
    QuantumPuncture.run b (us.map (step t H H' same)) v = QROM.run (if b then H' else H) us v := by
  induction us generalizing v with
  | nil => rfl
  | cons U us ih => cases b <;> exact ih _

private theorem same_hit (t : Secrets p) (H H₁ H₂ : Addr p → Word (width p))
    (h₁ : ∀ x, ¬marksAddress x t → H₁ x = H x) (h₂ : ∀ x, ¬marksAddress x t → H₂ x = H x)
    (us : List (Gate p W)) (v : Space p W) :
    find (us.map (step t H₁ H₂ (fun x hx => (h₁ x hx).trans (h₂ x hx).symm))) v =
    find (us.map (reference t H)) v := by
  induction us generalizing v with
  | nil => rfl
  | cons U us ih =>
    simp only [List.map_cons,find_cons]
    change _ + find _ (QROM.query H₁ (keep (locus t) (U v))) =
      _ + find _ (QROM.query H (keep (locus t) (U v)))
    rw [same_query t H₁ H h₁]
    exact congrArg (_ + ·) (ih _)

/-- Both programmed games have the same no-hit trajectory as the unprogrammed
oracle. Their distance is therefore paid for by one first-hit experiment. -/
theorem point (C : Circuit p W q) (g : G₁ p) (h : G₂ p) (f : F p) (pk : Pub p) (c : Body p)
    (s : Salt p) (m : Field p) (r : Seed p) (k z : Field p) :
    let H := fun b : Bool => oracle p g (Function.update h (g pk,m,s) (r,k))
      (if b then Function.update f (c,s,k) z else f)
    |score C (H true) - score C (H false)| ≤ 2*Real.sqrt ((q:ℝ)*hit C (oracle p g h f) m k) := by
  intro H
  let t : Secrets p := (m,k)
  let base := oracle p g h f
  have agree (b : Bool) : ∀ x, ¬marksAddress x t → H b x = base x := games_equal_off g h f pk c s m r k z b
  let pair := fun x hx => (agree true x hx).trans (agree false x hx).symm
  have cmp := acceptance (C.gates.map (step t (H true) (H false) pair)) C.input C.unit C.finalGate C.accept
  rw [same_hit t base _ _ (agree true) (agree false),run_steps,run_steps] at cmp
  simpa only [List.length_map,C.count,Bool.false_eq_true,if_false,if_true,score,hit,t] using cmp

end
end Frodo.Security.Figure5QuantumMonitor
