import SecurityProofs.Quantum.Figure5.LimitedRecovery

/-! The ordinary one-challenge PKE tester draws a finite coefficient vector
for both public hashes. Its complete Boolean guess has the same distribution
as the full-table recovery tester used in the reduction. -/
namespace Frodo.Security.Figure5LimitedHash
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture Figure5MixtureSecurity SHAKEMatrix
open Figure5MeasuredCCA Figure5MeasuredCCA.Loose QuantumLimitedTables QuantumAdaptiveLoose
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
attribute [local instance 2000] Figure5MeasuredCCA.deriveEq
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 320000
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]
open private QuantumLimitedTables.uniform_restrict from SecurityProofs.Quantum.LimitedQuery
open private QuantumSearchOracle.mean_map from SecurityProofs.Quantum.SearchOracle
open private Figure5MeasuredCCA.avg_pair from SecurityProofs.Quantum.Figure5.MeasuredPublic
open private Figure5QuantumMonitorIND.bit Figure5QuantumMonitorIND.win_bit from SecurityProofs.Quantum.Figure5.QuantumMonitorIND
open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure Figure5QuantumCPA.preDraw Figure5QuantumCPA.postDraw Figure5QuantumCPA.atom_bind from SecurityProofs.Quantum.Figure5.QuantumRecovery

def seedSize (B : QROM.Budget) := 4*(B.q+B.qF+B.qD)

theorem monitored_mean (pr : Ietf.Primitives) (A : Strategy p Z) (B : QROM.Budget) (fit : boundedStrategy A B)
    (pk : Pub p) (fb : Field p) (ch : Cipher p) (z : Field p) (k : Figure5QuantumMonitor.Secrets p) :
    mean (flat (Fin (seedSize B)→Elem p)) (fun s => measured pr A pk fb ch z k (eval s))=
      mean (flat (G₁ p)) (fun g => mean (flat (F p)) (fun f => measured pr A pk fb ch z k (Sum.elim g f))) := by
  let N := seedSize B
  let μ := flat (Fin N → Elem p)
  let ν := flat (PublicTable p)
  let draw := fun seed : Fin N → Elem p => eval seed
  let v := measured pr A pk fb ch z k
  have agree : SameMarginals (μ.map draw) ν N := by
    intro s size
    rw [PMF.map_comp,QuantumLimitedTables.uniform_restrict]
    exact exact_on p N s size
  have eq := same_score (μ.map draw) ν N agree (fun H => (v H:ℂ)) (measured_local pr A B fit pk fb ch z k)
  simp only [Complex.ofReal_re] at eq
  let split := Equiv.sumArrowEquivProdArrow (Pub p) (Final p) (Field p)
  let paired := fun t : G₁ p × F p => v (Sum.elim t.1 t.2)
  have split_score : mean ν v=mean (flat (G₁ p×F p)) paired := by
    have e := QuantumSearchOracle.mean_map ν split paired
    rw [flat_equiv] at e
    apply Eq.trans _ e.symm
    apply congrArg (mean ν);funext H
    change v H = v (split.symm (split H))
    rw [Equiv.symm_apply_apply]
  exact ((QuantumSearchOracle.mean_map μ draw v).symm.trans eq).trans (split_score.trans (Figure5MeasuredCCA.avg_pair paired))

private theorem validMeasured (pr : Ietf.Primitives) (A : Strategy p Z) (pk : Pub p) (fb : Field p) (ch : Cipher p)
    (z m k : Field p) (H : PublicTable p) : measured pr A pk fb ch z (m,k) H ∈ Set.Icc (0:ℝ) 1 := by
  let W := extend (Prefix.family pr A fb)
  exact valid W pk ch.1 ch.2 (H ∘ Sum.inl) (fun _ => (Vector.replicate _ 0,fb)) z (H ∘ Sum.inr) m k

def seededTester (pr : Ietf.Primitives) (A : Strategy p Z) (fb : Field p) (B : QROM.Budget) :
    Figure5FreshPKE.Tester p (Pub p×Field p) where
  choose := Figure5External.Shared.pick
  guess st c := (flat (Salt p)).bind fun s => (flat (Field p)).bind fun z => (flat (Field p)).bind fun k =>
    (flat (Fin (seedSize B) → Elem p)).bind fun seed =>
      Figure5QuantumMonitorIND.bit (measured pr A st.1 fb (c,s) z (st.2,k) (eval seed)) (validMeasured ..)

private theorem boolean_ext (a b : PMF Bool) (h : Hybrid.win a=Hybrid.win b) : a=b := by
  have sum (t : PMF Bool) : (t false).toReal+(t true).toReal=1 := by
    have h := (AdaptiveNoise.mass_sum t).tsum_eq
    simpa only [tsum_fintype,Fintype.sum_bool,AdaptiveNoise.mass,add_comm] using h
  change (a true).toReal=(b true).toReal at h
  ext x
  apply (ENNReal.toReal_eq_toReal_iff' (PMF.apply_ne_top a x) (PMF.apply_ne_top b x)).mp
  cases x
  · linarith [sum a,sum b]
  · exact h

private theorem observed_split (pr : Ietf.Primitives) (A : Strategy p Z) (fb : Field p) (pk : Pub p)
    (c : Body p) (s : Salt p) (g : G₁ p) (h : G₂ p) (z : Field p) (f : F p) (m k : Field p) :
    observe (extend (Prefix.family pr A fb)) pk c s g h z f m k =
      measured pr A pk fb (c,s) z (m,k) (Sum.elim g f) := by
  unfold observe extend measured
  simp only [Function.comp_def,Sum.elim_inl,Sum.elim_inr]

private theorem guess_eq (pr : Ietf.Primitives) (A : Strategy p Z) (fb : Field p) (B : QROM.Budget) (fit : boundedStrategy A B)
    (st : Pub p × Field p) (c : Body p) : (seededTester pr A fb B).guess st c=
      (QuantumAdaptiveLoose.tester (extend (Prefix.family pr A fb))).guess st c := by
  apply boolean_ext
  simp only [seededTester,QuantumAdaptiveLoose.tester,Figure5QuantumMonitorIND.tester,Hybrid.win,
    privateCoins,Figure5QuantumCPA.preDraw,Figure5QuantumCPA.postDraw,Figure5QuantumCPA.atom_bind,
    Figure5QuantumCPA.mean_bind,Figure5QuantumCPA.mean_pure]
  let M := flat (Field p)
  let G := flat (G₁ p)
  let F₀ := flat (F p)
  let H₂ := flat (G₂ p)
  let win := fun s z k (H : PublicTable p) => measured pr A st.1 fb (c,s) z (st.2,k) H
  have value (v : ℝ) (ok : v∈Set.Icc (0:ℝ) 1) : ((Figure5QuantumMonitorIND.bit v ok) true).toReal=v :=
    Figure5QuantumMonitorIND.win_bit v ok
  simp only [value,observed_split,const_mean]
  apply congrArg (mean (flat (Salt p)));funext s
  have e z k := monitored_mean pr A B fit st.1 fb (c,s) z (st.2,k)
  simp only [e]
  change mean M (fun z => mean M (fun k => mean G (fun g => mean F₀ (fun f => win s z k (Sum.elim g f))))) =
    mean G (fun g => mean M (fun z => mean F₀ (fun f => mean M (fun k => win s z k (Sum.elim g f)))))
  rw [mean_switch G M]
  apply congrArg (mean M);funext z
  rw [mean_switch M G]
  apply congrArg (mean G);funext g
  apply mean_switch

theorem tester_eq (pr : Ietf.Primitives) (A : Strategy p Z) (fb : Field p) (B : QROM.Budget) (fit : boundedStrategy A B) :
    seededTester pr A fb B=QuantumAdaptiveLoose.tester (extend (Prefix.family pr A fb)) := by
  let choose := Figure5External.Shared.pick (p:=p)
  apply congrArg (fun g => Figure5FreshPKE.Tester.mk (p:=p) choose g)
  funext st c
  exact guess_eq pr A fb B fit st c

end
end Frodo.Security.Figure5LimitedHash
