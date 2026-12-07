import SecurityProofs.Quantum.Tagged.AdaptiveFinal
import SecurityProofs.Quantum.Figure5.MeasuredGame
import SecurityProofs.Quantum.Figure5.ProspectiveCollision

/-! Exact joint programming of the two `uTagged` ROMs on the complete
prospective tape. Programming here is a distributional representation of one
fixed ROM from the start of play, not a late change to a queried oracle.
Only replies are issued lazily, one receiver-local slot at a time. -/
namespace Frodo.Security.Tagged.Adaptive

open Games QROM QuantumPuncture Figure5MixtureSecurity
open SHAKEMatrix (flat)
open QuantumJointProgramming (program mean_program program_off)
open Figure5MeasuredCCA (mean_switch)
open Figure5ProspectiveCollision (bad collisionMass uniform_collision)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
set_option maxRecDepth 6000
set_option maxHeartbeats 1500000

variable {PK SK C M Salt R K W : Type} {u cap lanes w : ℕ}
variable [Fintype PK] [Fintype C] [Fintype M] [Fintype Salt] [Fintype R] [Fintype K]
  [Nonempty R] [Nonempty K] [DecidableEq C] [DecidableEq Salt]

local notation "G" => GTable M Salt R
local notation "F" => FTable PK M C Salt K
local notation "X" => MsgTape M Salt u cap
local notation "RR" => DeriveTape R u cap
local notation "ZZ" => ReplyTape K u cap

/-- Generic joint law, at fixed keys and full message/salt tape. The observer
can see both entire effective tables, the entire derived-or-independent answer
tape, and the derivation coins. Thus the law applies to any adaptive source
interpreter; it does not require that observations miss the selected cells.
The random branch programs only G, leaving F unchanged. -/
theorem mean_joint_program (P : STU.Base PK SK C M R) (keys : Fin u → Key PK SK M)
    (x : X) (distinct : Function.Injective x) (real : Bool)
    (L : G → F → RR → ZZ → ℝ) :
    mean (flat G) (fun g => mean (flat F) (fun f => mean (flat ZZ) (fun z =>
      let r := g ∘ x
      L g f r (if real then f ∘ finalRows P keys x r else z)))) =
    mean (flat G) (fun g => mean (flat RR) (fun r => mean (flat F) (fun f => mean (flat ZZ) (fun z =>
      let a : Slot u cap ↪ FAddr PK M C Salt := ⟨finalRows P keys x r, finalRows_injective P keys x r distinct⟩
      L (program ⟨x,distinct⟩ g r) (if real then program a f z else f) r z)))) := by
  let aG : Slot u cap ↪ GAddr M Salt := ⟨x,distinct⟩
  let cont (g : G) (r : RR) := mean (flat F) (fun f => mean (flat ZZ) (fun z =>
    L g f r (if real then f ∘ finalRows P keys x r else z)))
  change mean (flat G) (fun g => cont g (g ∘ aG)) = _
  have gswap : mean (flat G) (fun g => cont g (g ∘ aG)) =
      mean (flat G) (fun g => mean (flat RR) (fun r => cont (program aG g r) r)) :=
    QuantumJointProgramming.mean_program_enumerations (I:=GAddr M Salt) (J:=Slot u cap)
      (Y:=R) aG cont (inferInstanceAs (Fintype G)) (inferInstanceAs (Fintype RR))
  rw [gswap]
  apply congrArg (mean (flat G)); funext g
  apply congrArg (mean (flat RR)); funext r
  cases real
  · rfl
  · simp only [cont, ite_true, const_mean]
    let aF : Slot u cap ↪ FAddr PK M C Salt := ⟨finalRows P keys x r, finalRows_injective P keys x r distinct⟩
    change mean (flat F) (fun f => L (program aG g r) f r (f ∘ aF)) =
      mean (flat F) (fun f => mean (flat ZZ) (fun z => L (program aG g r) (program aF f z) r z))
    exact QuantumJointProgramming.mean_program_enumerations (I:=FAddr PK M C Salt) (J:=Slot u cap)
      (Y:=K) aF (fun f z => L (program aG g r) f r z)
      (inferInstanceAs (Fintype F)) (inferInstanceAs (Fintype ZZ))

/-- Off the prospective rows programming preserves the whole original table. -/
theorem programDecapAddr
    (P : STU.Base PK SK C M R) (keys : Fin u → Key PK SK M)
    (x : X) (r : RR) (z : ZZ) (distinct : Function.Injective x)
    (g : G) (f : F) (h : History C Salt u cap) (j : Fin u) (ct : CT C Salt)
    (safe : ∀ i : Slot u cap, (i.1 = j ∧ cipher P (keys i.1).pk (x i) (r i) ∈ h.entries i.1) ∨
      (keys j).pk ≠ (keys i.1).pk) :
    (permittedAddr P keys g h j ct).map
      (program ⟨finalRows P keys x r, finalRows_injective P keys x r distinct⟩ f z) =
    (permittedAddr P keys g h j ct).map f := by
  cases eq : permittedAddr P keys g h j ct with
  | none => rfl
  | some a =>
    simp only [Option.map_some]
    congr 1
    apply program_off
    intro i hi
    have e : finalRows P keys x r i = a := hi
    exact no_replay P keys g h i.1 j (x i) (r i) ct (safe i) (eq.trans (congrArg some e.symm))

section Game
variable [Fintype W] [Nonempty M] [Nonempty Salt]
local notation "AType" => Strategy PK M C Salt K W u lanes w

/-- Program both tables on the same good event. On a repeated `(m,salt)`, use
unmodified auxiliary tables and keep the same independent issue tapes. -/
def programmedTables (P : STU.Base PK SK C M R) (keys : Fin u → Key PK SK M)
    (x : X) (g : G) (r : RR) (f : F) (z : ZZ) (real : Bool) : G × F :=
  if good : Function.Injective x then
    (program ⟨x,good⟩ g r,
      if real then program ⟨finalRows P keys x r, finalRows_injective P keys x r good⟩ f z else f)
  else (g,f)

/-- On the good event each issued reply agrees with genuine encapsulation
under the effective tables, including the independent random-branch key. -/
theorem programmed_reply (P : STU.Base PK SK C M R) (keys : Fin u → Key PK SK M)
    (x : X) (g : G) (r : RR) (f : F) (z : ZZ) (real : Bool) (i : Slot u cap)
    (good : Function.Injective x) :
    let t := programmedTables P keys x g r f z real
    honestReply P (keys i.1) t.1 t.2 real (x i,z i) = answerTape P keys x r z i := by
  simp only [programmedTables, dite_eq_left good, honestReply, answerTape]
  have onG : program (⟨x,good⟩ : Slot u cap ↪ GAddr M Salt) g r (x i) = r i :=
    QuantumJointProgramming.program_on (⟨x,good⟩ : Slot u cap ↪ GAddr M Salt) g r i
  rw [onG]
  cases real
  · rfl
  · simp only [ite_true]
    let aF : Slot u cap ↪ FAddr PK M C Salt := ⟨finalRows P keys x r, finalRows_injective P keys x r good⟩
    have onF : program aF f z (finalAddr P (keys i.1).pk (x i) (r i)) = z i :=
      QuantumJointProgramming.program_on aF f z i
    rw [onF]

/-- Conditional on the entire message/salt tape but not its ROM answers. -/
def rawAt (P : STU.Base PK SK C M R) (e : Encoding R K w) (keys : Fin u → Key PK SK M)
    (A : AType) (x : X) (real : Bool) : ℝ :=
  mean (flat G) fun g => mean (flat F) fun f => mean (flat ZZ) fun z =>
    let r := g ∘ x
    start P e keys g f (answerTape P keys x r (if real then f ∘ finalRows P keys x r else z)) A

def programmedAt (P : STU.Base PK SK C M R) (e : Encoding R K w) (keys : Fin u → Key PK SK M)
    (A : AType) (x : X) (real : Bool) : ℝ :=
  mean (flat G) fun g => mean (flat RR) fun r => mean (flat F) fun f => mean (flat ZZ) fun z =>
    let t := programmedTables P keys x g r f z real
    start P e keys t.1 t.2 (answerTape P keys x r z) A

theorem rawAt_eq_programmedAt (P : STU.Base PK SK C M R) (e : Encoding R K w)
    (keys : Fin u → Key PK SK M) (A : AType) (x : X) (real : Bool)
    (good : Function.Injective x) : rawAt P e keys A x real = programmedAt P e keys A x real := by
  simpa only [rawAt,programmedAt,programmedTables,dite_eq_left good] using
    mean_joint_program P keys x good real (fun g f r z => start P e keys g f (answerTape P keys x r z) A)

def programmed (P : STU.Base PK SK C M R) (e : Encoding R K w) (keys : Fin u → Key PK SK M)
    (A : AType) (cap : ℕ) (real : Bool) : ℝ :=
  mean (flat (MsgTape M Salt u cap)) fun x => programmedAt P e keys A x real

open private Figure5MeasuredCCA.avg_pair from SecurityProofs.Quantum.Figure5.MeasuredPublic
open private Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure
  from SecurityProofs.Quantum.Figure5.QuantumRecovery

private theorem mean_split (L : FullTape M Salt K u cap → ℝ) :
    mean (flat (FullTape M Salt K u cap)) L =
    mean (flat X) (fun x => mean (flat ZZ) (fun z => L (fun i => (x i,z i)))) := by
  let E : FullTape M Salt K u cap ≃ X × ZZ :=
    { toFun := fun t => (fun i => (t i).1,fun i => (t i).2)
      invFun := fun t i => (t.1 i,t.2 i)
      left_inv := by intro t; funext i; exact Prod.eta _
      right_inv := by intro t; cases t; rfl }
  rw [←SHAKEMatrix.flat_equiv E.symm]
  simp only [PMF.map, Figure5QuantumCPA.mean_bind, Figure5QuantumCPA.mean_pure, Function.comp_apply]
  rw [Figure5MeasuredCCA.avg_pair]
  rfl

/-- Exact source equality before the programming hop: moving to one complete
prospective coin tape does not change any adaptive behavior. -/
theorem source_eq_raw (P : STU.Base PK SK C M R) (e : Encoding R K w) (keys : Fin u → Key PK SK M)
    (A : AType) (cap : ℕ) (real : Bool) :
    source P e keys A cap real = mean (flat (MsgTape M Salt u cap)) (fun x => rawAt P e keys A x real) := by
  unfold source rawAt
  simp_rw [← mean_taped_eq_fresh,mean_split]
  simp_rw [mean_switch (flat F) (flat (MsgTape M Salt u cap))]
  rw [mean_switch (flat G) (flat (MsgTape M Salt u cap))]
  apply congrArg (mean (flat (MsgTape M Salt u cap))); funext x
  apply congrArg (mean (flat G)); funext g
  apply congrArg (mean (flat F)); funext f
  apply congrArg (mean (flat (ReplyTape K u cap))); funext z
  cases real <;> rfl

private theorem mean_bounds {I : Type} [Fintype I] (μ : PMF I) (L : I → ℝ)
    (h : ∀ i, L i ∈ Set.Icc (0:ℝ) 1) : mean μ L ∈ Set.Icc (0:ℝ) 1 :=
  ⟨(const_mean μ 0).symm.trans_le (mean_mono μ (fun i _ => (h i).1)),
    (mean_mono μ (fun i _ => (h i).2)).trans_eq (const_mean μ 1)⟩

private theorem point_loss (P : STU.Base PK SK C M R) (e : Encoding R K w)
    (keys : Fin u → Key PK SK M) (A : AType) (x : X) (real : Bool) :
    |rawAt P e keys A x real - programmedAt P e keys A x real| ≤ bad x := by
  by_cases good : Function.Injective x
  · simp [rawAt_eq_programmedAt P e keys A x real good,bad,good]
  · have h₁ : rawAt P e keys A x real ∈ Set.Icc (0:ℝ) 1 := by
      unfold rawAt
      apply mean_bounds; intro g
      apply mean_bounds; intro f
      apply mean_bounds; intro z
      exact start_bounds ..
    have h₂ : programmedAt P e keys A x real ∈ Set.Icc (0:ℝ) 1 := by
      unfold programmedAt
      apply mean_bounds; intro g
      apply mean_bounds; intro r
      apply mean_bounds; intro f
      apply mean_bounds; intro z
      exact start_bounds ..
    rw [bad,ite_eq_right good]
    exact abs_le.mpr ⟨by linarith [h₁.1,h₂.2],by linarith [h₁.2,h₂.1]⟩

/-- One prospective collision charge per changed branch. This applies to
both branches because both replace G; only the real branch replaces F. The
bound counts the whole tape once, not one guessed or selected slot. -/
theorem source_programmed_bound (P : STU.Base PK SK C M R) (e : Encoding R K w)
    (keys : Fin u → Key PK SK M) (A : AType) (cap : ℕ) (real : Bool) :
    |source P e keys A cap real - programmed P e keys A cap real| ≤
      ((u*cap).choose 2 : ℝ) / (Fintype.card M * (Fintype.card Salt : ℝ)) := by
  rw [source_eq_raw,programmed]
  apply (QuantumPuncture.mean_abs_diff _ _ _).trans
  refine (mean_mono _ (fun x _ => point_loss P e keys A x real)).trans ?_
  simpa only [collisionMass,id,Slot,Fintype.card_prod,Fintype.card_fin,Nat.cast_mul] using
    (@uniform_collision (Slot u cap) (GAddr M Salt) _ _ _ _)

end Game
end
end Frodo.Security.Tagged.Adaptive
