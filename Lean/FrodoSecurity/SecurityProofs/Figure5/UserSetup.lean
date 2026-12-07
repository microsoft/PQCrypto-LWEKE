import SecurityProofs.Shared.ProbCompLaws
import SecurityProofs.Shared.ROMExt
import SecurityProofs.AppendixC.STChance

/-! Isolating one user's independently generated key pair in a shared public ROM. -/
namespace Frodo.Security.Figure5UserSetup
open Games JointROM OracleComp OracleSpec
noncomputable section
variable {ι α PK SK Z : Type} {H : OracleSpec ι}

/-- The coordinates the reduction can generate locally, with the target omitted. -/
abbrev Others (j : Fin u) (α : Type) := ∀ i : Fin u, i ≠ j → α

def insert (j : Fin u) (target : α) (others : Others j α) : Fin u → α :=
  fun i => if h : i = j then target else others i h

@[simp] theorem insert_self (j : Fin u) (target : α) (others : Others j α) :
    insert j target others j = target := by simp [insert]

@[simp] theorem insert_other (j : Fin u) (target : α) (others : Others j α)
    (i : Fin u) (h : i ≠ j) : insert j target others i = others i h := by simp [insert,h]

private def tailOthers (ks : Fin n → α) : Others (0 : Fin (n+1)) α :=
  Fin.cases (motive:=fun i : Fin (n+1) => i ≠ 0 → α)
    (fun h => (h rfl).elim) (fun i _ => ks i)

private def consOthers (j : Fin n) (b : α) (ks : Others j α) : Others j.succ α :=
  Fin.cases (motive:=fun i : Fin (n+1) => i ≠ j.succ → α)
    (fun _ => b) (fun i h => ks i (fun e => h (congrArg Fin.succ e)))

private theorem insert_zero (a : α) (ks : Fin n → α) :
    insert 0 a (tailOthers ks) = Fin.cases (motive:=fun _ => α) a ks := by
  funext i; refine Fin.cases (by simp) (fun t => ?_) i
  simp [insert,tailOthers,Fin.succ_ne_zero]

private theorem insert_succ (j : Fin n) (a b : α) (ks : Others j α) :
    insert j.succ a (consOthers j b ks) = Fin.cases (motive:=fun _ => α) b (insert j a ks) := by
  funext i; refine Fin.cases ?_ (fun t => ?_) i
  · simp [insert,consOthers, (Fin.succ_ne_zero j).symm]
  · by_cases h : t = j
    · subst t; simp
    · simp [insert,consOthers,h,Fin.succ_inj]

/-- Draw a key for each non-target coordinate in increasing order. -/
def drawOthers (G : PublicComp H (PK × SK)) : {u : ℕ} → (j : Fin u) → PublicComp H (Others j (PK × SK))
  | 0, j => j.elim0
  | n+1, j => Fin.cases (motive:=fun j => PublicComp H (Others j (PK × SK)))
      (do let ks ← drawKeys G n; return tailOthers ks)
      (fun j => do let a ← G; let ks ← drawOthers G j; return consOthers j a ks) j

private theorem fix_bind (T : Tables H) (d : PublicComp H α) (f : α → PublicComp H Z) :
    fixed T (d >>= f) = (fixed T d >>= fun x => fixed T (f x)) := simulateQ_bind ..

/-- At any fixed public table, drawing the target first and then the remaining
coordinates yields the ordinary key-vector law under every adaptive continuation. -/
theorem fixed_insert (G : PublicComp H (PK × SK)) (j : Fin u) (T : Tables H)
    (k : (Fin u → PK × SK) → PublicComp H Z) (z : Z) :
    probOutput (fixed T (G >>= fun x => drawOthers G j >>= fun ks => k (insert j x ks))) z =
      probOutput (fixed T (drawKeys G u >>= k)) z := by
  induction u with
  | zero => exact j.elim0
  | succ n ih =>
    refine Fin.cases ?_ (fun j => ?_) j
    · simp only [drawOthers,Fin.cases_zero,drawKeys,bind_assoc,pure_bind,insert_zero]
    · simp only [drawOthers,Fin.cases_succ,drawKeys,bind_assoc,pure_bind,insert_succ,fix_bind]
      let cont (x a : PK×SK) := fixed T (drawOthers G j) >>= fun ks =>
        fixed T (k (Fin.cases (motive:=fun _ => PK × SK) a (insert j x ks)))
      change probOutput (fixed T G >>= fun x => fixed T G >>= cont x) z = _
      rw [STChance.output_comm (fixed T G) (fixed T G) cont z]
      apply ProbCompLaws.output_bind_congr; intro a
      simpa only [cont,fix_bind] using ih j (fun ks => k (Fin.cases (motive:=fun _ => PK×SK) a ks))

theorem fixed_insert_dist (G : PublicComp H (PK × SK)) (j : Fin u) (T : Tables H)
    (k : (Fin u → PK × SK) → PublicComp H Z) :
    (evalDist (fixed T (G >>= fun x => drawOthers G j >>= fun ks => k (insert j x ks)))).run =
      (evalDist (fixed T (drawKeys G u >>= k))).run := by
  apply evalDist_ext_probEvent
  exact fixed_insert G j T k

/-- The substitution also preserves the full output distribution with lazy shared
random oracles, including at oracles with infinite input spaces. -/
theorem rom_insert [DecidableEq ι] [H.DecidableEq] [Fintype ι]
    [∀ i, Fintype (H.range i)] [∀ i, Nonempty (H.range i)] [∀ i, SelectableType (H.range i)]
    (G : PublicComp H (PK × SK)) (j : Fin u) (k : (Fin u → PK × SK) → PublicComp H Z) :
    (evalDist (runROM (G >>= fun x => drawOthers G j >>= fun ks => k (insert j x ks)))).run =
      (evalDist (runROM (drawKeys G u >>= k))).run :=
  ROMExt.runROM_congr _ _ (fun T => fixed_insert_dist G j T k)

end
end Frodo.Security.Figure5UserSetup
