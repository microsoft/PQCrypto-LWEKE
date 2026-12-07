import SecurityProofs.AppendixC.STChance
import SecurityProofs.AppendixC.SaltMultiplicity
import SecurityProofs.AppendixC.MultiUserReject

/-! Guessing the independent hidden challenge messages in selected salt fibers.
The transcript may depend arbitrarily on salts, public context and its own private
coins. Its stopping time, output queries, and visited challenge slots are unrestricted
apart from the displayed cardinality budget. -/
namespace Frodo.Security.SaltGuess
open OracleComp OracleSpec DeferredSampling Finset SaltCollision
open scoped Classical ENNReal
noncomputable section
set_option linter.unusedSectionVars false

/-- Expand a query (address, candidate message) into the slots that share its address. -/
def candidates (fiber : A → Finset I) (qs : Finset (A × M)) : Finset (I × M) :=
  qs.biUnion fun a => (fiber a.1).image (fun i => (i,a.2))

theorem candidates_card (fiber : A → Finset I) (qs : Finset (A × M)) (bound : Nat)
    (hf : ∀ a ∈ qs, (fiber a.1).card ≤ bound) :
    (candidates fiber qs).card ≤ qs.card * bound := by
  calc
    _ ≤ ∑ a ∈ qs, ((fiber a.1).image (fun i => (i,a.2))).card := card_biUnion_le
    _ ≤ ∑ _a ∈ qs, bound := sum_le_sum (fun a ha => card_image_le.trans (hf a ha))
    _ = _ := by simp

def hit (hidden : I → M) (guesses : Finset (I × M)) (visited : Finset I) : Bool :=
  decide (∃ p ∈ guesses, p.1 ∈ visited ∧ hidden p.1 = p.2)

private theorem hit_iff (hidden : I → M) (guesses : Finset (I × M)) (visited : Finset I) :
    hit hidden guesses visited = true ↔ ∃ p ∈ guesses, p.1 ∈ visited ∧ hidden p.1 = p.2 :=
  by simp [hit]

private theorem hidden_count {I M : Type} [Fintype I] [DecidableEq I] [Fintype M]
    (guesses : Finset (I × M)) (visited : (I → M) → Finset I) :
    (univ.filter (fun h => hit h guesses (visited h) = true)).card * Fintype.card M ≤
      guesses.card * Fintype.card (I → M) := by
  let agreeAt := fun p : I × M => univ.filter (fun h : I → M => h p.1 = p.2)
  have inc : univ.filter (fun h => hit h guesses (visited h) = true) ⊆ guesses.biUnion agreeAt := by
    intro h hh
    obtain ⟨p,hp,_,eqn⟩ := (hit_iff _ _ _).mp (mem_filter.mp hh).2
    exact mem_biUnion.mpr ⟨p,hp,mem_filter.mpr ⟨mem_univ _,eqn⟩⟩
  calc
    _ ≤ (∑ p ∈ guesses, (agreeAt p).card) * Fintype.card M :=
      Nat.mul_le_mul_right _ ((card_le_card inc).trans card_biUnion_le)
    _ = ∑ _p ∈ guesses, Fintype.card (I → M) := by
      rw [sum_mul]
      exact sum_congr rfl (fun p _ => MultiUserReject.fixed_count I M p.1 p.2)
    _ = _ := by simp

variable {I M A X : Type} [Fintype I] [DecidableEq I] [Fintype M] [Nonempty M]
  [SelectableType (I → M)]

/-- Sample the private independent message tape before running the transcript.
The latter has no input channel for the hidden tape. The visited set may even
be selected afterwards, since masking out slots only removes matches. -/
def fixed (transcript : ProbComp X) (fiber : A → Finset I)
    (queries : X → Finset (A × M)) (visited : X → (I → M) → Finset I) : ProbComp Bool := do
  let messages ← $ᵗ (I → M)
  let x ← transcript
  return hit messages (candidates fiber (queries x)) (visited x messages)

theorem fixed_bound (transcript : ProbComp X) (fiber : A → Finset I)
    (queries : X → Finset (A × M)) (visited : X → (I → M) → Finset I)
    (q t : Nat) (budget : ∀ x, (queries x).card ≤ q)
    (hf : ∀ x a, a ∈ queries x → (fiber a.1).card ≤ t) :
    (probOutput (fixed transcript fiber queries visited) true).toReal ≤
      (q:ℝ) * t / Fintype.card M := by
  unfold fixed
  rw [STChance.output_comm]
  apply STChance.bounded_continuation _ _ _ (by positivity)
  intro x
  rw [uniform_then]
  let guesses := candidates fiber (queries x)
  let wins := univ.filter (fun h : I → M => hit h guesses (visited x h) = true)
  have count := hidden_count guesses (visited x)
  have total : wins.card * Fintype.card M ≤ (q*t)*Fintype.card (I → M) :=
    count.trans (Nat.mul_le_mul_right _ ((candidates_card fiber (queries x) t (hf x)).trans
      (Nat.mul_le_mul_right t (budget x))))
  have law : mean (fun h : I → M => (probOutput (pure (hit h guesses (visited x h)) : ProbComp Bool) true).toReal) =
      (wins.card:ℝ)/Fintype.card (I → M) := by
    unfold mean
    congr 1
    have summand (h : I → M) :
        (probOutput (pure (hit h guesses (visited x h)) : ProbComp Bool) true).toReal =
        if hit h guesses (visited x h) = true then (1:ℝ) else 0 := by
      cases e : hit h guesses (visited x h) <;> simp [probOutput_pure]
    simp only [summand,← sum_filter,sum_const,nsmul_eq_mul,mul_one,wins]
  rw [law]
  have hI : (0:ℝ) < Fintype.card (I → M) := by exact_mod_cast Fintype.card_pos
  have hM : (0:ℝ) < Fintype.card M := by exact_mod_cast Fintype.card_pos
  exact (div_le_div_iff₀ hI hM).mpr (by exact_mod_cast total)

def tagged (salts : Tape users calls S) (a : Fin users × S) : Finset (Slot users calls) :=
  (univ.filter (fun j : Fin calls => salts (a.1,j) = a.2)).map
    ⟨fun i => (a.1,i),fun _ _ e => congrArg Prod.snd e⟩

def untagged (salts : Tape users calls S) (s : S) : Finset (Slot users calls) :=
  univ.biUnion fun u => tagged salts (u,s)

theorem tagged_le (salts : Tape users calls S) (t : Nat) (ok : ¬SaltMultiplicity.occurs t salts)
    (a : Fin users × S) : (tagged salts a).card ≤ t := by
  rw [tagged,card_map]
  by_contra! h
  exact ok ⟨a.1,a.2,h⟩

theorem untagged_le (salts : Tape users calls S) (t : Nat) (ok : ¬SaltMultiplicity.occurs t salts)
    (s : S) : (untagged salts s).card ≤ users*t := by
  calc
    _ ≤ ∑ j : Fin users, (tagged salts (j,s)).card := card_biUnion_le
    _ ≤ ∑ _j : Fin users, t := sum_le_sum (fun j _ => tagged_le salts t ok (j,s))
    _ = _ := by simp

variable {S : Type} [Fintype S] [Nonempty S] [SelectableType (Tape u c S)] [SelectableType (Tape u c M)]

/-- A salt-dependent transcript can represent the keys, the opposite-branch
ciphertexts, its queries and the random decisions made before stopping. -/
def game (transcript : Tape u c S → ProbComp X) (fiber : Tape u c S → A → Finset (Slot u c))
    (queries : Tape u c S → X → Finset (A × M))
    (visited : Tape u c S → X → Tape u c M → Finset (Slot u c)) : ProbComp Bool := do
  let salts ← $ᵗ (Tape u c S)
  fixed (transcript salts) (fiber salts) (queries salts) (visited salts)

private theorem overload_mean (t : Nat) :
    mean (fun s : Tape u c S => if SaltMultiplicity.occurs t s then (1:ℝ) else 0) ≤
      (u:ℝ)*c.choose (t+1)/(Fintype.card S:ℝ)^t := by
  unfold mean
  simp only [← sum_filter,sum_const,nsmul_eq_mul,mul_one]
  have hT : (0:ℝ) < Fintype.card (Tape u c S) := by exact_mod_cast Fintype.card_pos
  have hs : (0:ℝ) < Fintype.card S := by exact_mod_cast Fintype.card_pos
  apply (div_le_div_iff₀ hT (pow_pos hs _)).mpr
  exact_mod_cast SaltMultiplicity.overloaded_count u c t S

/-- Bound a transcript chosen after seeing the entire salt table. Above the
occupancy threshold its success probability is charged in full. -/
theorem with_overload (transcript : Tape u c S → ProbComp X) (fiber : Tape u c S → A → Finset (Slot u c))
    (queries : Tape u c S → X → Finset (A × M)) (visited : Tape u c S → X → Tape u c M → Finset (Slot u c))
    (q t width : Nat) (budget : ∀ s x, (queries s x).card ≤ q)
    (hf : ∀ s, ¬SaltMultiplicity.occurs t s → ∀ x a, a ∈ queries s x → (fiber s a.1).card ≤ width) :
    (probOutput (game transcript fiber queries visited) true).toReal ≤
      (q:ℝ)*width/Fintype.card M + (u:ℝ)*c.choose (t+1)/(Fintype.card S:ℝ)^t := by
  unfold game
  rw [uniform_then]
  let guess := (q:ℝ)*width/Fintype.card M
  let bad := fun s : Tape u c S => if SaltMultiplicity.occurs t s then (1:ℝ) else 0
  calc
    _ ≤ mean (fun s => guess + bad s) := by
      apply mean_le
      intro s
      by_cases h : SaltMultiplicity.occurs t s
      · have one : (probOutput (fixed (transcript s) (fiber s) (queries s) (visited s)) true).toReal ≤ 1 :=
          (ENNReal.toReal_mono (by simp) probOutput_le_one).trans_eq ENNReal.toReal_one
        simpa [bad,h] using one.trans (le_add_of_nonneg_left (by dsimp [guess]; positivity))
      · simpa [bad,h,guess] using fixed_bound (transcript s) (fiber s) (queries s) (visited s) q width
          (budget s) (hf s h)
    _ = guess + mean bad := by
      rw [← mean_const (X := Tape u c S) guess]
      unfold mean
      rw [← add_div, sum_add_distrib]
      simp
    _ ≤ _ := add_le_add le_rfl (overload_mean (u:=u) (c:=c) (S:=S) t)

theorem tagged_bound (transcript : Tape u c S → ProbComp X)
    (queries : Tape u c S → X → Finset ((Fin u × S) × M))
    (visited : Tape u c S → X → Tape u c M → Finset (Slot u c))
    (q t : Nat) (budget : ∀ s x, (queries s x).card ≤ q) :
    (probOutput (game transcript tagged queries visited) true).toReal ≤
      (q:ℝ)*t/Fintype.card M + (u:ℝ)*c.choose (t+1)/(Fintype.card S:ℝ)^t :=
  with_overload _ _ _ _ _ _ _ budget (fun s ok _ a _ => tagged_le s t ok a.1)

theorem untagged_bound (transcript : Tape u c S → ProbComp X)
    (queries : Tape u c S → X → Finset (S × M))
    (visited : Tape u c S → X → Tape u c M → Finset (Slot u c))
    (q t : Nat) (budget : ∀ s x, (queries s x).card ≤ q) :
    (probOutput (game transcript untagged queries visited) true).toReal ≤
      (q:ℝ)*(u*t : Nat)/Fintype.card M + (u:ℝ)*c.choose (t+1)/(Fintype.card S:ℝ)^t :=
  with_overload _ _ _ _ _ _ _ budget (fun s ok _ a _ => untagged_le s t ok a.1)

/-- For untagged Figure 7 queries, the relevant fiber contains *all* users'
slots carrying the queried salt. Any bound on that actual global size suffices. -/
theorem fixed_global (salts : Tape u c S) (transcript : ProbComp X)
    (queries : X → Finset (S × M)) (visited : X → Tape u c M → Finset (Slot u c))
    (q g : Nat) (budget : ∀ x, (queries x).card ≤ q)
    (global : ∀ salt, (untagged salts salt).card ≤ g) :
    (probOutput (fixed transcript (untagged salts) queries visited) true).toReal ≤
      (q:ℝ)*g/Fintype.card M :=
  fixed_bound _ _ _ _ _ _ budget (fun _ a _ => global a.1)

/-- A per-user salt cap suffices when a public address names its user. -/
theorem fixed_tagged (salts : Tape u c S) (transcript : ProbComp X)
    (queries : X → Finset ((Fin u × S) × M)) (visited : X → Tape u c M → Finset (Slot u c))
    (q t : Nat) (budget : ∀ x, (queries x).card ≤ q) (cap : ¬SaltMultiplicity.occurs t salts) :
    (probOutput (fixed transcript (tagged salts) queries visited) true).toReal ≤
      (q:ℝ)*t/Fintype.card M :=
  fixed_bound _ _ _ _ _ _ budget (fun _ a _ => tagged_le _ _ cap a.1)

/-- An arbitrary salt sampler, possibly partial or nonuniform, incurs its actual
probability of a specified overload event. The independent message tape is fresh
conditional on each sampled salt table. -/
theorem arbitrary_salts (saltLaw : ProbComp (Tape u c S)) (bad : Tape u c S → Bool)
    (transcript : Tape u c S → ProbComp X) (fiber : Tape u c S → A → Finset (Slot u c))
    (queries : Tape u c S → X → Finset (A × M)) (visited : Tape u c S → X → Tape u c M → Finset (Slot u c))
    (q width : Nat) (budget : ∀ s x, (queries s x).card ≤ q)
    (hf : ∀ s, bad s = false → ∀ x a, a ∈ queries s x → (fiber s a.1).card ≤ width) :
    (probOutput (saltLaw >>= fun s => fixed (transcript s) (fiber s) (queries s) (visited s)) true).toReal ≤
      (q:ℝ)*width/Fintype.card M + (probOutput (bad <$> saltLaw) true).toReal := by
  let f := fun s => fixed (transcript s) (fiber s) (queries s) (visited s)
  let b := (q:ℝ)*width/Fintype.card M
  have hn : 0 ≤ b := by dsimp [b]; positivity
  let w := fun s => (probOutput saltLaw s).toReal
  have total : ∑ s, w s ≤ 1 := by
    dsimp [w]
    rw [← ENNReal.toReal_sum (fun _ _ => probOutput_ne_top)]
    have hle : (∑ s, probOutput saltLaw s) ≤ 1 := by
      rw [← tsum_fintype (L := SummationFilter.unconditional _)]
      exact tsum_probOutput_le_one
    exact (ENNReal.toReal_mono ENNReal.one_ne_top hle).trans_eq ENNReal.toReal_one
  have single (s) : (probOutput (f s) true).toReal ≤ b + (if bad s then 1 else 0) := by
    cases hb : bad s with
    | false => simpa [b] using fixed_bound (transcript s) (fiber s) (queries s) (visited s) q width (budget s) (hf s hb)
    | true =>
      have one := (ENNReal.toReal_mono (by simp) (probOutput_le_one (oa := f s) (x := true))).trans_eq ENNReal.toReal_one
      simpa using one.trans (le_add_of_nonneg_left hn)
  have badProb : (∑ s, w s * (if bad s then 1 else 0)) = (probOutput (bad <$> saltLaw) true).toReal := by
    rw [probOutput_map_eq_sum_fintype_ite, ENNReal.toReal_sum]
    · apply sum_congr rfl
      intro s _
      cases eq : bad s <;> simp [eq,w]
    · intro s _
      split_ifs <;> simp [probOutput_ne_top]
  rw [probOutput_bind_eq_sum_fintype,ENNReal.toReal_sum (fun _ _ => ENNReal.mul_ne_top probOutput_ne_top probOutput_ne_top)]
  simp only [ENNReal.toReal_mul]
  calc
    _ ≤ ∑ s, w s * (b + (if bad s then 1 else 0)) :=
      sum_le_sum fun s _ => mul_le_mul_of_nonneg_left (single s) ENNReal.toReal_nonneg
    _ = (∑ s, w s)*b + (probOutput (bad <$> saltLaw) true).toReal := by
      simp only [mul_add,sum_add_distrib,sum_mul,badProb]
    _ ≤ _ := add_le_add ((mul_le_mul_of_nonneg_right total hn).trans_eq (one_mul b)) le_rfl

end
end Frodo.Security.SaltGuess
