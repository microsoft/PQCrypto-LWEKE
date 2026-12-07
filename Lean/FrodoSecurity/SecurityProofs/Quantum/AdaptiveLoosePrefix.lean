import SecurityProofs.Quantum.Figure5.AdaptiveLooseGame
import SecurityProofs.Quantum.Figure5.MeasuredCompileLocal
import SecurityProofs.Quantum.AdaptiveLoosePKE

/-! The PKE observer executes the unaltered measured prefix on its private
ordinary table before handing the surviving state to a compressed-table
suffix at challenge delivery. No accepting mass is recorded at untouched leaves. -/
namespace Frodo.Security.QuantumAdaptiveLoose.Prefix
open Frodo Figure5Profile Figure5QuantumCPA Figure5QuantumMonitor Figure5MixtureSecurity
open QuantumPuncture QuantumDecapInstrument Sequence Figure5MeasuredCCA Figure5MeasuredCCA.Loose
open Figure5MeasuredCompiler (changeDB change_sub_ket)
open Frodo.KEM (Profile)
open scoped Classical
noncomputable section
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
attribute [local instance 2000] Figure5MeasuredCCA.deriveEq
set_option linter.unusedSectionVars false
set_option maxRecDepth 6500
set_option maxHeartbeats 100000
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

abbrev Basis (p : Profile) (Z : Type) := Z × Figure5ExtractQuery.Database p
abbrev Post (p : Profile) (Z : Type) [Fintype Z] [LinearOrder (Derive p)] := Continuation p Z → Tree p (Basis p Z)

open private Sequence.atTable from SecurityProofs.Quantum.DecapCircuit

section Generic
variable {X Y : Type} [Fintype X] [LinearOrder X] [Fintype Y] [Nonempty Y]
local instance (priority := 2200) dbEq (X : Type) [lo : LinearOrder X] : DecidableEq X := lo.toDecidableEq

private def workG (U : Unitary Z) : Move (Z × QuantumDecapInstrument.DB X Y) where
  act := compute (X:=X) (Y:=Y) (Z:=Z) U
  norm := compute_norm (X:=X) (Y:=Y) (Z:=Z) U
  sub v w := by ext ⟨z,d⟩; exact congrArg (fun t : State Z => t z) (U.map_sub (Sequence.atTable (X:=X) (Y:=Y) v d) (Sequence.atTable (X:=X) (Y:=Y) w d))

private def compressG : Move (Z × QuantumDecapInstrument.DB X Y) := ⟨changeDB (X:=X) (Y:=Y) (Z:=Z),Sparse.compressed_norm (X:=X) (Y:=Y) (Z:=Z),change_sub_ket (X:=X) (Y:=Y) (Z:=Z)⟩

private def obsG (l : Z→Z) : Instrument (Z × QuantumDecapInstrument.DB X Y) Z := ⟨Measured.visible (X:=X) (Y:=Y) (Z:=Z) l,Measured.visible_total (X:=X) (Y:=Y) (Z:=Z) l,Measured.visible_sub (X:=X) (Y:=Y) (Z:=Z) l⟩

private def replyG (pr : Ietf.Primitives) (r : Request p X) : Instrument (Z × QuantumDecapInstrument.DB X (QuantumExtract.G2Answer p)) (Option X × Field p) where
  out v o := by
    dsimp only [State,Ket] at v ⊢
    exact Measured.branch (p:=p) (X:=X) (Z:=Z) .sim pr r v o.1 o.2
  total v := by
    dsimp only [State,Ket] at v ⊢
    exact Measured.branch_total (p:=p) (X:=X) (Z:=Z) .sim pr r v
  sub v w o := by
    dsimp only [State,Ket] at v w ⊢
    exact Measured.branch_sub (p:=p) (X:=X) (Z:=Z) .sim pr r v w o.1 o.2

end Generic
private abbrev work (U : Unitary Z) := workG (X:=Derive p) (Y:=Pair p) U
private abbrev compress := compressG (X:=Derive p) (Y:=Pair p) (Z:=Z)
private abbrev obs (l : Z→Z) := obsG (X:=Derive p) (Y:=Pair p) l
private abbrev reply (pr : Ietf.Primitives) (u : Setup p) (ct : Cipher p) := replyG (Z:=Z) pr (request u ct)

def joined (pr : Ietf.Primitives) (u : Setup p) (post : Post p Z) :
    {b : Bool} → Program p Z b → Tree p (Basis p Z)
  | _,.done _ => .done ∅
  | _,.gate U t => .gate (work (p:=p) U) (joined pr u post t)
  | _,.g1 P t => .gate (work (p:=p) (fixedQuery P u.g)) (joined pr u post t)
  | _,.g2 P t => .gate (Move.ofUnitary (I:=Basis p Z) (Sequence.query P)) (joined pr u post t)
  | _,.finalHash P t => .gate (work (p:=p) (fixedQuery P u.f)) (joined pr u post t)
  | _,.observe l t => .split (obs (p:=p) l) (fun o => joined pr u post (t o))
  | _,.decap ct t => .split (reply pr u ct) (fun o => joined pr u post (t (some o.2)))
  | _,.challenge t => .gate (compress (p:=p) (Z:=Z)) (post t)

def reaches (C : Continuation p Z→Prop) : {b : Bool} → Program p Z b → Prop
  | _,.done _ => True
  | _,.gate _ t | _,.g1 _ t | _,.g2 _ t | _,.finalHash _ t => reaches C t
  | _,.observe _ t => ∀ o,reaches C (t o)
  | _,.decap _ t => ∀ k,reaches C (t (some k))
  | _,.challenge t => C t

theorem fits (pr : Ietf.Primitives) (u : Setup p) (post : Post p Z) {b : Bool} (P : Program p Z b)
    (q : ℕ) (cap : reaches (fun t => QuantumAdaptiveLoose.fits (post t) q) P) :
    QuantumAdaptiveLoose.fits (joined pr u post P) q := by
  induction P with
  | done => trivial
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => exact ih cap
  | observe _ _ ih => exact fun o => ih o (cap o)
  | decap _ _ ih => exact fun o => ih (some o.2) (cap o.2)
  | challenge _ => exact cap

theorem observed (pr : Ietf.Primitives) (u : Setup p) (post : Post p Z) (k : Secrets p)
    {b : Bool} (P : Program p Z b) (v : Input p Z) :
    hit (joined pr u post P) k v =
    prefixRun pr u (fun _ _ => 0) (fun t w => hit (post t) k (changeDB (X:=Derive p) (Y:=Pair p) (Z:=Z) w)) P v := by
  induction P generalizing v with
  | done | challenge => rfl
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => exact ih _
  | observe _ _ ih => exact Finset.sum_congr rfl fun o _ => ih o _
  | decap _ _ ih => exact Finset.sum_congr rfl fun o _ => ih (some o.2) _

open private QuantumDecapInstrument.Measured.diff_sum from SecurityProofs.Quantum.ClassicalDecapTree

private theorem fork {I O : Type} [Fintype I] [Fintype O] (M : Instrument I O) (q : ℕ) (v : State I)
    (x y e z : O→ℝ) (nn : ∀o, 0≤z o) (h : ∀o, |x o-y o| ≤ e o + 4*‖M.out v o‖*Real.sqrt ((q:ℝ)*z o)) :
    |(∑o,x o)-∑o,y o| ≤ (∑o,e o) + 4*‖v‖*Real.sqrt ((q:ℝ)*∑o,z o) := by
  apply (QuantumDecapInstrument.Measured.diff_sum ..).trans ((Finset.sum_le_sum fun i _ => h i).trans _)
  rw [Finset.sum_add_distrib]
  apply add_le_add_right
  have cs := Real.sum_mul_le_sqrt_mul_sqrt Finset.univ (fun i => ‖M.out v i‖) (fun i => Real.sqrt ((q:ℝ)*z i))
  simp_rw [Real.sq_sqrt (mul_nonneg (Nat.cast_nonneg q) (nn _))] at cs
  rw [M.total,Real.sqrt_sq (norm_nonneg _),←Finset.mul_sum] at cs
  simpa only [mul_assoc,Finset.mul_sum] using (mul_le_mul_of_nonneg_left cs (by norm_num : (0:ℝ)≤4))

theorem gap (pr : Ietf.Primitives) (u : Setup p) (D : Finset Z→Input p Z→ℝ)
    (H J err : Continuation p Z→Input p Z→ℝ) (post : Post p Z) (q : ℕ) (k : Secrets p)
    {b : Bool} (P : Program p Z b) (v : Input p Z)
    (localGap : reaches (fun t => ∀ w, |H t w-J t w| ≤ err t w+4*‖w‖*Real.sqrt ((q:ℝ)*hit (post t) k (changeDB (X:=Derive p) (Y:=Pair p) (Z:=Z) w))) P) :
    |prefixRun pr u D H P v-prefixRun pr u D J P v| ≤
      prefixRun pr u (fun _ _ => 0) err P v+4*‖v‖*Real.sqrt ((q:ℝ)*hit (joined pr u post P) k v) := by
  induction P generalizing v with
  | done E => simp [prefixRun,joined,hit]
  | challenge t => exact localGap v
  | gate U t ih =>
    simpa only [prefixRun,joined,hit,work,workG,compute_norm] using ih (compute U v) localGap
  | g1 U t ih =>
    simpa only [prefixRun,joined,hit,work,workG,compute_norm] using ih (compute (fixedQuery U u.g) v) localGap
  | finalHash U t ih =>
    simpa only [prefixRun,joined,hit,work,workG,compute_norm] using ih (compute (fixedQuery U u.f) v) localGap
  | g2 U t ih =>
    simpa only [prefixRun,joined,hit,Move.ofUnitary,MeasNoRecord.applyPort,LinearIsometryEquiv.norm_map] using ih (MeasNoRecord.applyPort U v) localGap
  | observe l t ih =>
    apply fork (obs l) q v _ _ _ (fun o => hit (joined pr u post (t o)) k ((obs l).out v o))
    · intro o;exact (hit_bounds ..).1
    · exact fun o => ih o _ (localGap o)
  | decap ct t ih =>
    apply fork (reply pr u ct) q v _ _ _ (fun o => hit (joined pr u post (t (some o.2))) k ((reply pr u ct).out v o))
    · intro o;exact (hit_bounds ..).1
    · exact fun o => ih (some o.2) _ (localGap o.2)

end
end Frodo.Security.QuantumAdaptiveLoose.Prefix
