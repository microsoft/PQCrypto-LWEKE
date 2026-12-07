import SecurityProofs.Quantum.Figure5.SingleUserDecouple
import SecurityProofs.AppendixC.SaltCollision

/-! Joint row/table resampling for independent ideal expansion. Exact on
collision-free schedules; the unconditioned comparison charges the bad mass. -/
namespace Frodo.Security.Figure5SharedRows
open Frodo Figure5Profile Figure5QuantumCPA Figure5Expansion Figure5MixtureSecurity SHAKEMatrix
open AdaptiveNoise (Domain)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxHeartbeats 1000000
set_option maxRecDepth 6500
open private Figure5Expansion.Address Figure5Expansion.FlatTable Figure5Expansion.flatLaw
  Figure5Expansion.byteLaw Figure5Expansion.swap_row from SecurityProofs.Figure5.ExpansionLaw
open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private SaltCollision.lower SaltCollision.index_count from SecurityProofs.AppendixC.SaltCollision

variable {p : Profile} {X : Type}

def overwrite (T : Table p) (d : Domain) (s : Seed p) (r : Row p d) : Table p :=
  fun e t => Function.update (fun a : Figure5Expansion.Address p => T a.1 a.2) (d,s) r (e,t)

@[simp] theorem overwrite_self (T : Table p) (d : Domain) (s : Seed p) (r : Row p d) :
    overwrite T d s r d s = r := by simp [overwrite]

theorem overwrite_off (T : Table p) (d e : Domain) (s t : Seed p) (r : Row p d)
    (h : (e,t) ≠ (d,s)) : overwrite T d s r e t = T e t := by simp [overwrite,h,Function.update_of_ne]

def rowLaw (p : Profile) (d : Domain) : PMF (Row p d) :=
  SeededEncryption.coins (2 * Fintype.card (AdaptiveNoise.slots p.n d))

def patch (T : Table p) (d : Domain) : (n : ℕ) → (Fin n → Seed p) → (Fin n → Row p d) → Table p
  | 0, _, _ => T
  | n+1, s, r => overwrite (patch T d n (Fin.tail s) (Fin.tail r)) d (s 0) (r 0)

private theorem swap (d : Domain) (s : Seed p) (k : Table p → Row p d → PMF X) :
    (tableLaw p).bind (fun T => k T (T d s)) =
      (rowLaw p d).bind fun r => (tableLaw p).bind fun T => k (overwrite T d s r) r := by
  simp only [tableLaw,PMF.bind_map,Function.comp_def]
  exact Figure5Expansion.swap_row p (d,s) (fun t r => k (fun e a => t (e,a)) r)

/-- Independent selected rows plus a residual table, with those very row
values patched into the table supplied to the continuation. -/
theorem resample (d : Domain) (n : ℕ) (s : Fin n → Seed p) (inj : Function.Injective s)
    (k : Table p → (Fin n → Row p d) → PMF X) :
    (tableLaw p).bind (fun T => k T (fun j => T d (s j))) =
      (Hybrid.inds n (fun _ => rowLaw p d)).bind fun r =>
        (tableLaw p).bind fun T => k (patch T d n s r) r := by
  induction n with
  | zero =>
    simp only [Hybrid.inds,PMF.pure_bind,patch]
    congr 1; funext T
    congr 1; funext j; exact j.elim0
  | succ n ih =>
    have tl : Function.Injective (Fin.tail s) := fun i j e => Fin.succ_inj.mp (inj e)
    have eq (T : Table p) : (fun j => T d (s j)) = Fin.cons (T d (s 0)) (fun j : Fin n => T d (s j.succ)) :=
      (Fin.cons_self_tail _).symm
    simp_rw [eq]
    rw [swap d (s 0) (fun T r => k T (Fin.cons r (fun j : Fin n => T d (s j.succ))))]
    simp only [Hybrid.inds, PMF.bind_bind,PMF.bind_map,Function.comp_def]
    apply congrArg (rowLaw p d).bind; funext r
    have keep (T : Table p) (j : Fin n) : overwrite T d (s 0) r d (s j.succ) = T d (s j.succ) :=
      overwrite_off T d d (s 0) (s j.succ) r (fun h => Fin.succ_ne_zero j (inj (congrArg Prod.snd h)))
    simp_rw [keep]
    exact ih (Fin.tail s) tl (fun T t => k (overwrite T d (s 0) r) (Fin.cons r t))

private theorem patch_other (T : Table p) (d e : Domain) (ne : e ≠ d) :
    ∀ (n : ℕ) (s : Fin n → Seed p) (r : Fin n → Row p d) (x : Seed p),
      patch T d n s r e x = T e x
  | 0, _, _, _ => rfl
  | n+1, s, r, x => by
    simp only [patch]
    rw [overwrite_off _ _ _ _ _ _ (fun eq => ne (congrArg Prod.fst eq))]
    exact patch_other T d e ne n (Fin.tail s) (Fin.tail r) x

/-- Full simultaneous key and encryption resampling. Equal seed bytes across
`.key` and `.enc` are permitted (disjoint tagged domains). The raw rows that
form the public keys/body are exactly those inserted in the scanner table. -/
theorem resample_both (u c : ℕ) (s : Fin u → Seed p) (t : Fin c → Seed p)
    (hs : Function.Injective s) (ht : Function.Injective t)
    (k : Table p → (Fin u → Row p .key) → (Fin c → Row p .enc) → PMF X) :
    (tableLaw p).bind (fun T => k T (fun j => T .key (s j)) (fun j => T .enc (t j))) =
      (Hybrid.inds u (fun _ => rowLaw p .key)).bind fun rk =>
      (Hybrid.inds c (fun _ => rowLaw p .enc)).bind fun re =>
        (tableLaw p).bind fun T => k (patch (patch T .enc c t re) .key u s rk) rk re := by
  rw [resample .key u s hs (fun T rk => k T rk fun j => T .enc (t j))]
  apply congrArg (Hybrid.inds u (fun _ => rowLaw p .key)).bind; funext rk
  simp_rw [patch_other _ .key .enc (by simp)]
  exact resample .enc c t ht (fun T re => k (patch T .key u s rk) rk re)

/-- Full-tape birthday bound, globally within this one tagged domain, hence it
also bounds collisions in any adaptively selected subset. -/
theorem collisionMean (p : Profile) (n : ℕ) :
    mean (flat (Fin n → Seed p)) (fun s => if ¬ Function.Injective s then (1:ℝ) else 0) ≤
      (n.choose 2 : ℝ) * seedMass p := by
  let C := (Finset.univ : Finset (Fin n → Seed p)).filter (fun s => ¬Function.Injective s)
  let A := fun ij : SaltCollision.PairIndex n => (Finset.univ : Finset (Fin n → Seed p)).filter
    (fun s => s (SaltCollision.lower ij) = s ij.1)
  have sub : C ⊆ (Finset.univ : Finset (SaltCollision.PairIndex n)).biUnion A := by
    intro s h
    have notinj := (Finset.mem_filter.mp h).2
    have exist : ∃ i j : Fin n, i ≠ j ∧ s i = s j := by
      by_contra hn; apply notinj
      intro i j e; by_contra hne; exact hn ⟨i,j,hne,e⟩
    obtain ⟨i,j,ne,eq⟩ := exist
    suffices aux : ∀ i j : Fin n, i < j → s i = s j → s ∈ (Finset.univ : Finset (SaltCollision.PairIndex n)).biUnion A by
      rcases lt_or_gt_of_ne ne with hij | hji
      · exact aux i j hij eq
      · exact aux j i hji eq.symm
    intro i j hlt e
    exact Finset.mem_biUnion.mpr ⟨⟨j,⟨i.val,hlt⟩⟩,Finset.mem_univ _,Finset.mem_filter.mpr ⟨Finset.mem_univ _,e⟩⟩
  have count (ij : SaltCollision.PairIndex n) : (A ij).card * Fintype.card (Seed p) = Fintype.card (Fin n → Seed p) := by
    have h := SaltCollision.equal_entries_count (Fin n) (Seed p) (SaltCollision.lower ij) ij.1
      (fun e => (Nat.ne_of_lt ij.2.isLt) (congrArg Fin.val e))
    have heq : @Finset.filter (Fin n → Seed p) (fun s => s (SaltCollision.lower ij) = s ij.1)
        (fun s => Classical.propDecidable (s (SaltCollision.lower ij) = s ij.1)) Finset.univ = A ij := by
      ext s; simp [A]
    rw [←heq]
    exact h
  have ub : C.card * Fintype.card (Seed p) ≤ n.choose 2 * Fintype.card (Fin n → Seed p) := by
    calc
      _ ≤ (∑ ij, (A ij).card) * Fintype.card (Seed p) :=
        Nat.mul_le_mul_right _ ((Finset.card_le_card sub).trans Finset.card_biUnion_le)
      _ = _ := by rw [Finset.sum_mul]; simp only [count, Finset.sum_const, Finset.card_univ, SaltCollision.index_count, nsmul_eq_mul, Nat.cast_id]
  have hcount : (C.card:ℝ) * Fintype.card (Seed p) ≤ (n.choose 2 : ℝ) * Fintype.card (Fin n → Seed p) := by exact_mod_cast ub
  have prob : mean (flat (Fin n → Seed p)) (fun s => if ¬ Function.Injective s then (1:ℝ) else 0) =
      (C.card:ℝ) / Fintype.card (Fin n → Seed p) := by
    simp only [mean,flat,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,ENNReal.toReal_natCast,←Finset.mul_sum]
    rw [←Finset.sum_filter,Finset.sum_const,nsmul_eq_mul,mul_one,mul_comm,←div_eq_mul_inv]
  have hcard : seedMass p = (Fintype.card (Seed p) : ℝ)⁻¹ := by
    unfold seedMass; rw [Figure5ExpansionAtom.byte_card p.seedSEBytes,Nat.cast_pow,Nat.cast_ofNat,one_div]
  rw [prob,hcard,←div_eq_mul_inv]
  exact (div_le_div_iff₀ (by exact_mod_cast Fintype.card_pos) (by exact_mod_cast Fintype.card_pos)).mpr hcount

end
end Frodo.Security.Figure5SharedRows
