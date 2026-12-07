import SecurityProofs.Figure5.CoeffPKE

/-! Hiding a key expansion address and an encryption expansion address in a
classical coefficient-oracle program, with independent private draws. -/
namespace Frodo.Security.Figure5FreshHide
open Frodo.Ietf Games OracleComp OracleSpec Figure5Profile SampleBudget AdaptiveNoise USimulation
open Figure5DecapGuess DeferredSampling
open Frodo.KEM (Profile)
open scoped Classical ENNReal
noncomputable section

/-- Replace an abort by its public default, forwarding every earlier query. -/
def repair {O : OracleSpec I} (fallback : X) (A : OracleComp O X) : OracleComp O X :=
  A.construct' pure (fun i t _ next => OracleComp.lift (query (spec:=O) i t) >>= next) (pure fallback)

theorem repair_budget {O : OracleSpec I} (w : I → ℕ) (fallback : X) (A : OracleComp O X) (n : ℕ)
    (h : Within w A n) : Within w (repair fallback A) n := by
  induction A using OracleComp.inductionOn generalizing n with
  | pure | failure => trivial
  | query_bind i x f ih => exact ⟨h.1,fun v => ih v _ (h.2 v)⟩

theorem fixed_repair {p : Profile} (T : NoiseTape.Tables p) (fallback : X) (A : OracleComp (profileOracle p) X) :
    NoiseTape.fixed T (repair fallback A) = Figure5RevealIND.repair fallback (NoiseTape.fixed T A) := by
  induction A using OracleComp.inductionOn with
  | pure | failure => rfl
  | query_bind i x f ih =>
    rcases i with d | n
    · exact ih (T d x)
    · exact congrArg (fun k => OracleComp.lift (query (spec:=unifSpec) n x) >>= k) (funext ih)

private def answer (p : Profile) (T : NoiseTape.Tables p) : Answer (profileOracle p) :=
  ⟨fun | query i a => match i,a with
    | .inl d,s => pure (T d s)
    | .inr n,x => OracleComp.lift (query (spec:=unifSpec) n x)⟩

private def keyMark (p : Profile) (j : Seed p) : Mark (profileOracle p)
  | .inl .key,x => decide (x=j)
  | _,_ => false
private def encMark (p : Profile) (r : Seed p) : Mark (profileOracle p)
  | .inl .enc,x => decide (x=r)
  | _,_ => false

private theorem key_hits (p : Profile) (T : NoiseTape.Tables p) (A : OracleComp (profileOracle p) X)
    (k : ℕ) (hk : Within (NoiseTape.weight 1 0) A k) :
    mean (fun j => Pr (hits (answer p T) (keyMark p j) A)) ≤ (k:ℝ)/Fintype.card (Seed p) := by
  apply guess (answer p T) (keyMark p) (NoiseTape.weight 1 0) _ A k hk
  intro i x
  rcases i with (⟨⟩|⟨⟩)|n <;> simp [keyMark,NoiseTape.weight,mean]

private theorem enc_hits (p : Profile) (T : NoiseTape.Tables p) (A : OracleComp (profileOracle p) X)
    (e : ℕ) (he : Within (NoiseTape.weight 0 1) A e) :
    mean (fun r => Pr (hits (answer p T) (encMark p r) A)) ≤ (e:ℝ)/Fintype.card (Seed p) := by
  apply guess (answer p T) (encMark p) (NoiseTape.weight 0 1) _ A e he
  intro i x
  rcases i with (⟨⟩|⟨⟩)|n <;> simp [encMark,NoiseTape.weight,mean]

private theorem dev {S : Type} [Fintype S] [Nonempty S] (v : S → ℝ) (a : ℝ) :
    |mean v-a| ≤ mean (fun s => |v s-a|) := by
  calc
    _ = |mean (fun s => v s-a)| := by rw [← mean_sub,mean_const]
    _ ≤ _ := abs_mean_le _

/-- The two programs coincide up to a first read of one of the hidden
tagged addresses. The reference trace uses only the original table. -/
theorem gap_of_agree (p : Profile) (T : NoiseTape.Tables p) (P : Seed p → Seed p → NoiseTape.Tables p)
    (key : ∀ j r x, x ≠ j → P j r .key x = T .key x)
    (enc : ∀ j r x, x ≠ r → P j r .enc x = T .enc x)
    (A : OracleComp (profileOracle p) Bool) (k e : ℕ)
    (hk : Within (NoiseTape.weight 1 0) A k) (he : Within (NoiseTape.weight 0 1) A e) :
    |mean (fun j => mean (fun r => Pr (NoiseTape.fixed (P j r) A))) - Pr (NoiseTape.fixed T A)| ≤
      (k:ℝ)/Fintype.card (Seed p)+(e:ℝ)/Fintype.card (Seed p) := by
  let K := fun j => Pr (hits (answer p T) (keyMark p j) A)
  let E := fun r => Pr (hits (answer p T) (encMark p r) A)
  let b := Pr (NoiseTape.fixed T A)
  let v := fun j r => Pr (NoiseTape.fixed (P j r) A)
  have point (j r) : |v j r-b| ≤ K j + E r := by
    let m : Mark (profileOracle p) := fun i x => keyMark p j i x || encMark p r i x
    have ok : ∀ i (x : (profileOracle p).domain i), m i x = false →
        (answer p (P j r)).impl (query i x) = (answer p T).impl (query i x) ∧
          (answer p T).impl (query i x) = (answer p T).impl (query i x) := by
      intro i x miss
      refine ⟨?_,rfl⟩
      rcases i with (⟨⟩|⟨⟩)|n
      · change pure (P j r .key x) = pure (T .key x)
        rw [key j r x (by simpa [m,keyMark,encMark] using miss)]
      · change pure (P j r .enc x) = pure (T .enc x)
        rw [enc j r x (by simpa [m,keyMark,encMark] using miss)]
      · rfl
    exact (upto (answer p (P j r)) (answer p T) (answer p T) m ok A).trans
      (split_hits (answer p T) (keyMark p j) (encMark p r) A)
  calc
    |mean (fun j => mean (v j)) - b| ≤ mean (fun j => |mean (v j)-b|) := dev _ _
    _ ≤ mean (fun j => mean (fun r => |v j r-b|)) := mean_le _ _ (fun j => dev (v j) b)
    _ ≤ mean (fun j => mean (fun r => K j + E r)) := mean_le _ _ (fun j => mean_le _ _ (point j))
    _ = mean K + mean E := by simp only [DeferredSampling.mean_add_pointwise,mean_const]
    _ ≤ _ := add_le_add (key_hits p T A k hk) (enc_hits p T A e he)

end
end Frodo.Security.Figure5FreshHide
