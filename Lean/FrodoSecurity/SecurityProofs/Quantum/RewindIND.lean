import SecurityProofs.Quantum.RewindAdaptive
import SecurityProofs.Quantum.RewindFlag
import SecurityProofs.Quantum.Figure5.MeasuredGame
import SecurityProofs.Quantum.Figure5.QuantumMonitorIND

/-! The public side of the GHS reduction. One classical left/right
challenge is made per slot with a single hidden bit. The final test is
a reversible circuit with classical output. Its arguments exclude the
challenger's bit, plaintext selection and encryption coins. -/
namespace Frodo.Security.QuantumPuncture.Rewind.Public
open Frodo Figure5MixtureSecurity SHAKEMatrix RewindAmplify
open private Figure5QuantumCPA.atom_bind Figure5QuantumCPA.mean_bind Figure5QuantumCPA.mean_pure
  from SecurityProofs.Quantum.Figure5.QuantumRecovery
open private Figure5FreshPKE.fair_score from SecurityProofs.Figure5.FreshPKEGame
open private Figure5QuantumMonitorIND.bit Figure5QuantumMonitorIND.win_bit
  from SecurityProofs.Quantum.Figure5.QuantumMonitorIND
open scoped Classical
noncomputable section
variable {I J PK M R S C W Z : Type} [Fintype I] [Fintype J] [Fintype PK]
  [Fintype M] [Nonempty M] [Fintype R] [Nonempty R] [Fintype S] [Nonempty S] [Fintype W]
set_option maxHeartbeats 300000
set_option linter.unusedSectionVars false

/-- For u users and c challenges take J = Fin u × Fin c. Each row
uses one public key, including when several users have equal keys. -/
def slotKeys {u : ℕ} (c : ℕ) (keys : PMF (Fin u → PK)) :
    PMF (Fin u × Fin c → PK) :=
  keys.map fun pk j => pk j.1

structure Adversary (J PK M C Z : Type) where
  choose : (J → PK) → PMF ((J → M) × (J → M) × Z)
  guess : Z → (J → C) → PMF Bool

abbrev Encrypt (PK M R C : Type) := PK → M → R → C

def ciphertexts (enc : Encrypt PK M R C) (pk : J → PK) (m : J → M) (r : J → R) : J → C :=
  fun j => enc (pk j) (m j) (r j)

def branch (keys : PMF (J → PK)) (enc : Encrypt PK M R C)
    (A : Adversary J PK M C Z) (b : Bool) : PMF Bool :=
  keys.bind fun pk => (A.choose pk).bind fun t => (flat (J → R)).bind fun r =>
    A.guess t.2.2 (ciphertexts enc pk (if b then t.2.1 else t.1) r)

def advantage (keys : PMF (J → PK)) (enc : Encrypt PK M R C)
    (A : Adversary J PK M C Z) : ℝ :=
  |Hybrid.win ((flat Bool).bind fun b => (branch keys enc A b).map fun y => y == b) - 1/2|

theorem fair_gap (keys : PMF (J → PK)) (enc : Encrypt PK M R C)
    (A : Adversary J PK M C Z) :
    advantage keys enc A =
      |Hybrid.win (branch keys enc A true) - Hybrid.win (branch keys enc A false)|/2 := by
  let f := branch keys enc A
  unfold advantage
  rw [Figure5FreshPKE.fair_score]
  conv_rhs => rw [← abs_of_pos (by norm_num : (0:ℝ) < 2), ← abs_div]
  have norm := (AdaptiveNoise.mass_sum (f false)).tsum_eq
  simp only [tsum_fintype,Fintype.sum_bool,AdaptiveNoise.mass] at norm
  change |((f false false).toReal + (f true true).toReal) / 2 - 1/2| =
    |((f true true).toReal - (f false true).toReal) / 2|
  congr 1
  linarith

/-- U prepares the state from a known basis input. -/
structure Plan (I J M : Type) [Fintype I] where
  U : Unitary I
  initial : I
  event : Finset I
  probes : List (Probe I J M)

inductive Mode
  | once
  | amplified (L : ℕ) (pos : 0 < L)

def Mode.score : Mode → ℝ → ℝ
  | .once => id
  | .amplified L _ => success L

def Plan.steps (P : Plan I J M) (m : J → M) :=
  monitorLayers (P.probes.map (Probe.layer m)) P.event

def Plan.input (P : Plan I J M) := prepared P.U P.initial

theorem Plan.unit (P : Plan I J M) : ‖P.input‖ = 1 := by simp [input,prepared]

private def measure {B : Type} [Fintype B] (E : Finset B) (x : State B) (hx : ‖x‖=1) :=
  Figure5QuantumMonitorIND.bit (QROM.acceptMass E x)
    ⟨QROM.acceptMass_nonneg .., QROM.acceptMass_le_one _ _ hx⟩

private theorem measure_win {B : Type} [Fintype B] (E : Finset B) (x : State B) (hx : ‖x‖=1) :
    Hybrid.win (measure E x hx) = QROM.acceptMass E x :=
  Figure5QuantumMonitorIND.win_bit _ _

theorem uniform_mean {B : Type} [Fintype B] [Nonempty B] (f : B → ℝ) :
    mean (flat B) f = (∑ b, f b) / Fintype.card B := by
  simp only [mean,flat,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,ENNReal.toReal_natCast,
    ←Finset.mul_sum,div_eq_mul_inv,mul_comm,Finset.sum_mul]

def readout (P : Plan I J M) (m : J → M) (mode : Mode) : PMF Bool :=
  let qs := P.steps m
  let E := Flag.hits (Fin qs.length) I
  let U := Flag.monitorU qs P.U
  match mode with
  | .once => measure E (prepared U (none,P.initial)) (by simp [prepared])
  | .amplified L pos =>
    letI : NeZero L := ⟨pos.ne'⟩
    (flat (Fin L)).bind fun j =>
      measure E (RewindAmplify.amplified U (none,P.initial) E j.val) (amplified_norm ..)

theorem readout_probability (P : Plan I J M) (m : J → M) (mode : Mode) :
    Hybrid.win (readout P m mode) = mode.score (find (P.steps m) P.input) := by
  cases mode with
  | once =>
    simp only [readout, measure_win, Flag.monitor_mass, Mode.score, id_eq, Plan.input]
  | amplified L pos =>
    letI : NeZero L := ⟨pos.ne'⟩
    simp only [readout,Hybrid.win,Figure5QuantumCPA.atom_bind]
    rw [uniform_mean,Fintype.card_fin,Mode.score,Plan.input, ←Flag.amplified_find,
      ← Fin.sum_univ_eq_sum_range]
    apply congrArg (· / (L:ℝ))
    exact Finset.sum_congr rfl fun i _ => measure_win ..

/-- The public simulation takes only the public keys, salts, independent
simulator randomness W and the challenger-supplied ciphertexts. -/
abbrev Simulation (I J PK M S C W : Type) [Fintype I] :=
  (J → PK) → (J → S) → W → (J → C) → Plan I J M

def eligible (pk : J → PK) (s : J → S) (m : J → M) : Bool :=
  decide (Function.Injective fun j => (pk j,m j,s j))

def adversary (P : Simulation I J PK M S C W) (ν : PMF W) (mode : Mode) :
    Adversary J PK M C ((J → PK) × (J → M)) where
  choose pk := (flat (J → M)).bind fun other => (flat (J → M)).bind fun m =>
    PMF.pure (other,m,pk,m)
  guess st ct := (flat (J → S)).bind fun s => ν.bind fun w =>
    if eligible st.1 s st.2 then readout (P st.1 s w ct) st.2 mode else PMF.pure false

/-- The probability space used to analyze the programmed experiments.
Only the proof sees r. -/
structure Draw (J PK M R S W : Type) where
  pk : J → PK
  msg : J → M
  coins : J → R
  salt : J → S
  aux : W
deriving Fintype

def law (keys : PMF (J → PK)) (ν : PMF W) : PMF (Draw J PK M R S W) :=
  keys.bind fun pk => (flat (J → M)).bind fun m => (flat (J → R)).bind fun r =>
    (flat (J → S)).bind fun s => ν.bind fun w => PMF.pure ⟨pk,m,r,s,w⟩

def view (enc : Encrypt PK M R C) (P : Simulation I J PK M S C W) (t : Draw J PK M R S W) :=
  P t.pk t.salt t.aux (ciphertexts enc t.pk t.msg t.coins)

/-- Only the two programmed runs may depend on the challenger's secrets. -/
structure Programs (enc : Encrypt PK M R C) (P : Simulation I J PK M S C W) where
  run : Draw J PK M R S W → Bool → List (Layer I)
  agree : ∀ t b, eligible t.pk t.salt t.msg →
    (run t b).map referenceOnly = (view enc P t).probes.map (Probe.layer t.msg)

variable {enc : Encrypt PK M R C} {P : Simulation I J PK M S C W}

def Programs.trial (A : Programs enc P) (t : Draw J PK M R S W) : Trial I J M where
  left := A.run t true
  right := A.run t false
  probes := (view enc P t).probes
  tape := t.msg
  eligible := eligible t.pk t.salt
  E := (view enc P t).event
  x := (view enc P t).input
  unit := (view enc P t).unit
  left_match := A.agree t true
  right_match := A.agree t false

private def output (P : Simulation I J PK M S C W) (mode : Mode)
    (pk : J → PK) (s : J → S) (w : W) (ct : J → C) (m : J → M) : PMF Bool :=
  if eligible pk s m then readout (P pk s w ct) m mode else PMF.pure false

private theorem test_output (A : Programs enc P) (mode : Mode)
    (t : Draw J PK M R S W) (m : J → M) :
    Hybrid.win (output P mode t.pk t.salt t.aux (ciphertexts enc t.pk t.msg t.coins) m) =
      (A.trial t).test mode.score m := by
  unfold output Trial.test
  split
  next ok =>
    rw [readout_probability,ite_eq_left (show (A.trial t).eligible m from ok)]
    rfl
  next no =>
    rw [ite_eq_right (show ¬ (A.trial t).eligible m from no)]
    simp [Hybrid.win]

def weight (keys : PMF (J → PK)) (ν : PMF W) (t : Draw J PK M R S W) :=
  (law keys ν t).toReal

/-- The encrypted candidate is exactly the correlated-tape experiment.
The unused first message vector marginalizes out. -/
theorem correlated (keys : PMF (J → PK)) (ν : PMF W) (A : Programs enc P) (mode : Mode) :
    Hybrid.win (branch keys enc (adversary P ν mode) true) =
      avg (weight keys ν) (fun t => (A.trial t).test mode.score t.msg) := by
  have eq : branch keys enc (adversary P ν mode) true =
      (law keys ν : PMF (Draw J PK M R S W)).bind (fun t =>
        output P mode t.pk t.salt t.aux (ciphertexts enc t.pk t.msg t.coins) t.msg) := by
    simp only [branch,adversary,PMF.bind_bind,PMF.pure_bind,ite_true,law,output]
    congr 1
    funext pk
    exact PMF.bind_const ..
  rw [eq, Hybrid.win, Figure5QuantumCPA.atom_bind]
  change mean (law keys ν) (fun t => Hybrid.win
    (output P mode t.pk t.salt t.aux (ciphertexts enc t.pk t.msg t.coins) t.msg)) = _
  simp_rw [test_output A]
  rfl

/-- When the other vector is encrypted the candidate can be moved
after ciphertext generation, salt sampling and simulation randomness. -/
theorem independent (keys : PMF (J → PK)) (ν : PMF W) (A : Programs enc P) (mode : Mode) :
    Hybrid.win (branch keys enc (adversary P ν mode) false) =
      avg (weight keys ν) (fun t => (A.trial t).dummy mode.score) := by
  have eq : branch keys enc (adversary P ν mode) false =
      (law keys ν : PMF (Draw J PK M R S W)).bind (fun t =>
        (flat (J → M)).bind fun m =>
          output P mode t.pk t.salt t.aux (ciphertexts enc t.pk t.msg t.coins) m) := by
    simp only [branch,adversary,PMF.bind_bind,PMF.pure_bind,Bool.false_eq_true,ite_false,law,output]
    congr 1
    funext pk
    congr 1
    funext other
    rw [PMF.bind_comm (flat (J → M)) (flat (J → R))]
    congr 1
    funext r
    rw [PMF.bind_comm (flat (J → M)) (flat (J → S))]
    congr 1
    funext s
    exact PMF.bind_comm _ _ _
  rw [eq, Hybrid.win, Figure5QuantumCPA.atom_bind]
  change mean (law keys ν) _ = mean (law keys ν) (fun t => (A.trial t).dummy mode.score)
  apply congrArg (mean _)
  funext t
  rw [Figure5QuantumCPA.atom_bind,uniform_mean]
  unfold Trial.dummy
  exact congrArg (· / (Fintype.card (J → M):ℝ))
    (Finset.sum_congr rfl fun m _ => test_output A mode t m)

/-- No extra computational or indistinguishability hypothesis enters
the identification of the abstract bias with a fair-bit CPA advantage. -/
theorem bias_eq_advantage (keys : PMF (J → PK)) (ν : PMF W) (A : Programs enc P) (mode : Mode) :
    bias (weight keys ν) A.trial mode.score = advantage keys enc (adversary P ν mode) := by
  rw [fair_gap,correlated keys ν A,independent keys ν A]
  rfl

private theorem uniform_product (f : (J → M) → (J → S) → ℝ) :
    mean (flat (J → M)) (fun m => mean (flat (J → S)) (f m)) =
    mean (flat (J → M × S)) (fun y => f (fun j => (y j).1) (fun j => (y j).2)) := by
  let e := Equiv.arrowProdEquivProdArrow J (fun _ => M) (fun _ => S)
  let F := fun t : (J → M) × (J → S) => f t.1 t.2
  change _ = mean (flat _) (fun y => F (e y))
  simp only [uniform_mean]
  rw [e.sum_comp, Fintype.card_congr e, Fintype.card_prod, Fintype.sum_prod_type]
  simp only [F,Nat.cast_mul,←Finset.sum_div]
  ring

theorem rare (keys : PMF (J → PK)) (ν : PMF W) (A : Programs enc P) :
    avg (weight keys ν) (fun t => (A.trial t).bad) ≤
      ((Fintype.card J).choose 2:ℝ) / (Fintype.card M * (Fintype.card S:ℝ)) := by
  change mean (law keys ν : PMF (Draw J PK M R S W))
    (fun t => if eligible t.pk t.salt t.msg then (0:ℝ) else 1) ≤ _
  simp only [law,Figure5QuantumCPA.mean_bind,Figure5QuantumCPA.mean_pure,const_mean]
  refine (mean_mono keys (g:=fun _ => ((Fintype.card J).choose 2:ℝ) /
    (Fintype.card M * (Fintype.card S:ℝ))) ?_).trans_eq (const_mean ..)
  intro pk _
  let f := fun (m : J → M) (s : J → S) => if eligible pk s m then (0:ℝ) else 1
  change mean (flat (J → M)) (fun m => mean (flat (J → R)) (fun _ =>
    mean (flat (J → S)) (fun s => mean ν (fun _ => f m s)))) ≤ _
  simp only [const_mean]
  rw [uniform_product f,uniform_mean]
  simp only [f,eligible,decide_eq_true_eq]
  exact duplicate_mean pk M S

def tau (J S : Type) [Fintype J] [Fintype S] : ℝ :=
  1 + ((Fintype.card J).choose 2:ℝ) / Fintype.card S

theorem cost (keys : PMF (J → PK)) (ν : PMF W) (A : Programs enc P)
    (q : ℕ) (slots : ∀ pk s w ct, budget (P pk s w ct).probes ≤ q * occupancy pk s) :
    guessCost (weight keys ν) A.trial ≤ 8 * (q * tau J S) / Fintype.card M := by
  let price := (8:ℝ) * q / Fintype.card M
  have point (t : Draw J PK M R S W) :
      8 * (budget (A.trial t).probes : ℝ) / Fintype.card M ≤
      price * occupancy t.pk t.salt := by
    have h := slots t.pk t.salt t.aux (ciphertexts enc t.pk t.msg t.coins)
    have le : (budget (A.trial t).probes:ℝ) ≤ (q:ℝ) * occupancy t.pk t.salt := by
      change (budget (view enc P t).probes:ℝ) ≤ _
      unfold view
      exact_mod_cast h
    apply (div_le_div_of_nonneg_right (mul_le_mul_of_nonneg_left le (by norm_num : (0:ℝ) ≤ 8))
      (Nat.cast_nonneg _)).trans_eq
    unfold price
    ring
  change mean (law keys ν) (fun t => 8 * (budget (A.trial t).probes:ℝ) / Fintype.card M) ≤ _
  apply (mean_mono _ (fun t _ => point t)).trans
  rw [mean_scale]
  simp only [law,Figure5QuantumCPA.mean_bind,Figure5QuantumCPA.mean_pure,const_mean]
  have h : mean keys (fun pk => mean (flat (J → S)) (fun s => (occupancy pk s:ℝ))) ≤ tau J S := by
    apply (mean_mono keys (g:=fun _ => tau J S) ?_).trans_eq (const_mean ..)
    intro pk _
    rw [uniform_mean]
    exact occupancy_mean pk S
  apply (mul_le_mul_of_nonneg_left h (by unfold price; positivity : 0 ≤ price)).trans_eq
  unfold price
  ring

variable {V H : Type} [Fintype V] [Fintype H]

/-- Fair-bit versions of both rewind bounds for the public batched
PKE test. Online.Adversary.adaptive constructs both KEM games explicitly. -/
theorem rates (keys : PMF (J → PK)) (ν : PMF W) (A : Programs enc P)
    (q d L : ℕ) (hL : 0 < L) (size : 2*d ≤ L^2)
    (depth : ∀ pk s w ct, (P pk s w ct).probes.length ≤ d)
    (slots : ∀ pk s w ct, budget (P pk s w ct).probes ≤ q * occupancy pk s)
    {a h : ℝ} (ha : 0 ≤ a) (small : a ≤ 1/2)
    (e : Endpoints V H (weight keys ν) A.trial (Fintype.card J) a h) :
    |e.actual true - e.actual false| / 2 ≤ readCost (Fintype.card J) a h +
      ((Fintype.card J).choose 2:ℝ) / (Fintype.card M * (Fintype.card S:ℝ)) / 2 +
      min (2*d*advantage keys enc (adversary P ν .once) +
            8*d*(q*tau J S) / Fintype.card M)
          (4*advantage keys enc (adversary P ν (.amplified L hL)) +
            16*((4*(L:ℝ)^2-1)/3)*(q*tau J S) / Fintype.card M) := by
  rw [← bias_eq_advantage keys ν A .once, ← bias_eq_advantage keys ν A (.amplified L hL)]
  exact e.rates (fun _ => ENNReal.toReal_nonneg) ha small d L
    (fun t => depth t.pk t.salt t.aux (ciphertexts enc t.pk t.msg t.coins))
    hL size _ _ (rare keys ν A) (cost keys ν A q slots)

end
end Frodo.Security.QuantumPuncture.Rewind.Public
