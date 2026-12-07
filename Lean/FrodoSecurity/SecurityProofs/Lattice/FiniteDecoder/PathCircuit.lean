import SecurityProofs.Lattice.FiniteDecoder.CountBits

/-! Compose the compiled coordinate and comparison kernels along the actual
adaptive decoder. The public decision oracle remains a separate operation.
The clock records the tested coordinate updates and charges the proven
worst-case score-comparison price for each localization comparison. -/
namespace Frodo.Security.Lattice.BDDApprox
open MeasureTheory BDDBasisMetric BDDGridBudget BDDWalk BDDDescent BDDLocalization
open BDDFiniteGaussian.WordSampler.Binary.RatBits (Raw)
open private walk_sim from SecurityProofs.Lattice.FiniteDecoder.Program
set_option maxHeartbeats 120000
set_option maxRecDepth 450
set_option pp.maxSteps 350


structure Registers (n : ℕ) where
  data : RawPoint n
  height : ℕ
  good : ∀ i,(data i).Fits height
  clock : ℕ

def Registers.val (x : Registers n) := rawVal x.data

structure Control (n : ℕ) where
  W : ℕ
  d : Raw
  good : d.Fits W
  pos : 0≤d.value
  dim : 8*n+6≤W
  gain_le : gain n≤W

def stride (W : ℕ) := 32*(W+1)+1

def advance (C : Control n) (x : Registers n) (m : Motion n) (j : depth m≤C.W) : Registers n :=
  let p := rawStep x.height C.W x.data C.d m
  ⟨p.1,x.height+stride C.W,(step_correct _ _ _ _ _ x.good C.good C.pos C.dim C.gain_le j).2.1,x.clock+p.2⟩

theorem advance_val (C : Control n) (x : Registers n) (m : Motion n) (j : depth m≤C.W) :
    (advance C x m j).val=targetStep x.val C.d.value m :=
  (step_correct _ _ _ _ _ x.good C.good C.pos C.dim C.gain_le j).1

private theorem advance_price (C : Control n) (x : Registers n) (m : Motion n) (j : depth m≤C.W) :
    (advance C x m j).clock ≤ x.clock+stepPrice n x.height C.W :=
  Nat.add_le_add_left (step_correct _ _ _ _ _ x.good C.good C.pos C.dim C.gain_le j).2.2 _

abbrev RegOracle (n K : ℕ) := Registers n → Fin (count K+1)→PMF Bool
noncomputable section

def compareRegs (O : RegOracle n K) (x : Bool→Registers n) : PMF Bool :=
  let P := BDDEmpirical.probes (samples K) fun i : BDDDirection.Queries (count K) => (O (x i.1) i.2).toMeasure
  let law := P.map (fun ω => (decisionRun K ω).1)
  haveI : IsProbabilityMeasure P := by dsimp only [P];infer_instance
  haveI : IsProbabilityMeasure law := isProbabilityMeasure_map Measurable.of_discrete.aemeasurable
  law.toPMF

private theorem compare_regs (O : RegOracle n K) (P : ROracle n K) (sim : ∀ x i,O x i=P x.val i)
    (x : Bool→Registers n) : compareRegs O x=compareQ P (fun b => (x b).val) := by
  have eqFn : (fun ω : Transcript K => (decisionRun K ω).1) = decisionBit K :=
    funext (fun ω => (decision_run K ω).1)
  unfold compareRegs compareQ
  simp only [sim,eqFn]

/-- Every local comparison sets aside its bounded binary-score cost and
the two coordinate-query costs. The fresh tape is retained across the move. -/
def sitePrice (n K p W : ℕ) := 2*stepPrice n p W+decisionPrice K

def charge (x : Registers n) (cost : ℕ) : Registers n := {x with clock := x.clock+cost}

private theorem charge_val (x : Registers n) (cost : ℕ) : (charge x cost).val=x.val := rfl

def updateRegs (C : Control n) (x : Registers n) (m : Motion n) (h : depth m≤C.W)
    (K comparisons : ℕ) : Registers n :=
  let y := advance C x m h
  charge y (comparisons*sitePrice n K x.height C.W)

private theorem update_val (C : Control n) (x : Registers n) (m : Motion n) (h : depth m≤C.W) (K J : ℕ) :
    (updateRegs C x m h K J).val=targetStep x.val C.d.value m :=
  (charge_val (advance C x m h) (J*sitePrice n K x.height C.W)).trans (advance_val C x m h)

def warmRegs (C : Control n) (O : RegOracle n K) (x : Registers n) : PMF (Registers n) :=
  collect (fun i : Axis n => compareRegs O (fun b => advance C x (.probe i b) (Nat.zero_le _)))
    (fun v => updateRegs C x (.move ((ordered (Axis n)).find? v)) (Nat.zero_le _) K (2*n))

def halveRegs (C : Control n) (O : RegOracle n K) (j : ℕ) (x : Registers n) : PMF (Registers n) :=
  let k := min j C.W
  collect (fun i : Index n => compareRegs O (fun b => advance C x (.grid k i b) (Nat.min_le_right ..)))
    (fun v => updateRegs C x (.refine k v) (Nat.min_le_right ..) K (n*(8*n+1)))

def regPaths (C : Control n) (O : RegOracle n K) (L : ℕ) (x : Registers n) : PMF (Registers n) :=
  (walk (fun _ => warmRegs C O) x (gain n^2)).bind (fun y => walk (halveRegs C O) y L)

private theorem map_collect {I A B : Type*} [Fintype I] (tests : I→PMF Bool) (p : A→B) (f : (I→Bool)→A) :
    (collect tests f).map p=collect tests (p ∘ f) := by unfold collect;exact PMF.map_comp ..

private theorem update_bounds (C : Control n) (x : Registers n) (m : Motion n) (h : depth m≤C.W) (K J : ℕ) :
    (updateRegs C x m h K J).height=x.height+stride C.W ∧
    (updateRegs C x m h K J).clock≤x.clock+(stepPrice n x.height C.W+J*sitePrice n K x.height C.W) := by
  constructor
  · rfl
  · change (advance C x m h).clock + J*sitePrice n K x.height C.W ≤ _
    rw [←Nat.add_assoc]
    exact Nat.add_le_add_right (advance_price C x m h) _

attribute [local irreducible] advance updateRegs compareRegs

private theorem warm_projection (C : Control n) (O : RegOracle n K) (P : ROracle n K)
    (sim : ∀ x i,O x i=P x.val i) (x : Registers n) :
    (warmRegs C O x).map Registers.val = warmQ (compareQ P) C.d.value x.val := by
  unfold warmRegs warmQ;rw [map_collect]
  apply congrArg₂ collect
  · funext i
    apply (compare_regs O P sim _).trans
    apply congrArg (compareQ P);funext b
    exact advance_val C x (.probe i b) _
  · funext v
    change (updateRegs C x _ _ _ _).val=_
    apply (update_val C x _ _ _ _).trans
    unfold moveQ
    split <;> rename_i h <;> rw [h] <;> rfl

private theorem halve_projection (C : Control n) (O : RegOracle n K) (P : ROracle n K)
    (sim : ∀ x i,O x i=P x.val i) (j : ℕ) (hj : j≤C.W) (x : Registers n) :
    (halveRegs C O j x).map Registers.val = halveQ (compareQ P) (radiusQ (C.d.value/6) j) x.val := by
  unfold halveRegs halveQ;rw [map_collect]
  apply congrArg₂ collect
  · funext i
    apply (compare_regs O P sim _).trans
    apply congrArg (compareQ P);funext b
    apply (advance_val C x (.grid (min j C.W) i b) _).trans
    exact congrArg (fun k => probesQ x.val (radiusQ (C.d.value/6) k) i b) (Nat.min_eq_left hj)
  · funext v
    change (updateRegs C x _ _ _ _).val=_
    apply (update_val C x _ _ _ _).trans
    exact congrArg (fun k => refineQ x.val (radiusQ (C.d.value/6) k) v) (Nat.min_eq_left hj)

theorem path_projection (C : Control n) (O : RegOracle n K) (P : ROracle n K)
    (sim : ∀ x i,O x i=P x.val i) (L : ℕ) (hL : L≤C.W) (x : Registers n) :
    (regPaths C O L x).map Registers.val=pathsQ (compareQ P) C.d.value L x.val := by
  have last (a : Registers n) (j) (hj : j≤L) :
      (walk (halveRegs C O) a j).map Registers.val =
        walk (fun k => halveQ (compareQ P) (radiusQ (C.d.value/6) k)) a.val j := by
    induction j with
    | zero => exact PMF.pure_map _ _
    | succ j ih =>
      simp only [walk,PMF.map_bind,halve_projection C O P sim j (by omega : j≤C.W),←ih (by omega),PMF.bind_map,Function.comp_def]
  unfold regPaths pathsQ;rw [PMF.map_bind,←walk_sim Registers.val _ _ (fun _ => warm_projection C O P sim) x (gain n^2),PMF.bind_map]
  simp only [Function.comp_def,last _ L le_rfl]

private theorem stage_support {I : Type*} [Fintype I] (tests : I→PMF Bool)
    (C : Control n) (x : Registers n) (m : (I→Bool)→Motion n) (hj : ∀ v,depth (m v)≤C.W)
    (J K : ℕ) (y : Registers n) (hy : y∈(collect tests (fun v => updateRegs C x (m v) (hj v) K J)).support) :
    y.height=x.height+stride C.W ∧ y.clock≤x.clock+(stepPrice n x.height C.W+J*sitePrice n K x.height C.W) := by
  obtain ⟨v,_,rfl⟩ := (PMF.mem_support_map_iff ..).mp hy
  exact update_bounds C x (m v) (hj v) K J

private theorem walk_work (F : ℕ→Registers n→PMF (Registers n)) (d : ℕ) (J : ℕ→ℕ)
    (step : ∀ j x y, y∈(F j x).support → y.height=x.height+d ∧ y.clock≤x.clock+J x.height)
    (mono : Monotone J) (L : ℕ) (x y : Registers n) (hy : y∈(walk F x L).support) :
    y.height=x.height+L*d ∧ y.clock≤x.clock+L*J (x.height+L*d) := by
  induction L generalizing y with
  | zero => obtain rfl := (PMF.mem_support_pure_iff ..).mp hy;simp
  | succ j ih =>
    obtain ⟨a,ha,hb⟩ := (PMF.mem_support_bind_iff ..).mp hy
    obtain ⟨ea,ca⟩ := ih a ha
    obtain ⟨eb,cb⟩ := step j a y hb
    have inc : x.height+j*d≤x.height+(j+1)*d := by rw [Nat.add_mul];omega
    rw [ea] at eb cb
    constructor
    · rw [eb,Nat.add_mul];omega
    · apply cb.trans
      calc
        _ ≤ x.clock+j*J (x.height+(j+1)*d)+J (x.height+(j+1)*d) :=
          Nat.add_le_add (ca.trans (Nat.add_le_add_left (Nat.mul_le_mul_left _ (mono inc)) _)) (mono inc)
        _ = _ := by ring

def phasePrice (n K W comparisons p : ℕ) := stepPrice n p W + comparisons*sitePrice n K p W

theorem controller_work (C : Control n) (O : RegOracle n K) (L : ℕ) (x y : Registers n)
    (hy : y∈(regPaths C O L x).support) :
    let p := x.height+(gain n^2+L)*stride C.W
    y.height=p ∧ y.clock≤x.clock+(gain n^2)*phasePrice n K C.W (2*n) p+
      L*phasePrice n K C.W (n*(8*n+1)) p := by
  intro p
  have mono (j) : Monotone (phasePrice n K C.W j) := by intro a b h;dsimp [phasePrice,sitePrice,stepPrice];gcongr
  obtain ⟨a,ha,hb⟩ := (PMF.mem_support_bind_iff ..).mp hy
  have w := walk_work (fun _ => warmRegs C O) (stride C.W) (phasePrice n K C.W (2*n))
    (fun _ v z hz => stage_support (fun i : Axis n => compareRegs O (fun b => advance C v (.probe i b) (Nat.zero_le _))) C v
      (fun replies => .move ((ordered (Axis n)).find? replies)) (fun _ => Nat.zero_le _) (2*n) K z hz) (mono _) (gain n^2) x a ha
  have f := walk_work (halveRegs C O) (stride C.W) (phasePrice n K C.W (n*(8*n+1)))
    (fun j v z hz => stage_support (fun i : Index n => compareRegs O (fun b => advance C v (.grid (min j C.W) i b) (Nat.min_le_right ..))) C v
      (fun replies => .refine (min j C.W) replies) (fun _ => Nat.min_le_right ..) (n*(8*n+1)) K z hz) (mono _) L a y hb
  have fin : a.height+L*stride C.W=p := by rw [w.1];dsimp [p];ring
  have pre : x.height+gain n^2*stride C.W≤p := by dsimp [p];rw [Nat.add_mul];omega
  refine ⟨f.1.trans fin,?_⟩
  rw [←fin] at ⊢
  exact f.2.trans (Nat.add_le_add_right (w.2.trans (Nat.add_le_add_left (Nat.mul_le_mul_left _ (mono _ (pre.trans_eq fin.symm))) _)) _)

end
end Frodo.Security.Lattice.BDDApprox
