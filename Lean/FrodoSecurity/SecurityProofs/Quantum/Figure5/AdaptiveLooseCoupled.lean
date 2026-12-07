import SecurityProofs.Quantum.Figure5.AdaptiveLooseGame
import SecurityProofs.Quantum.Figure5.TerminalSource

/-! An independent PKE encryption seed supplies the adaptive challenge.
The true branch reprograms F at (c,s,k) and the random branch preserves F.
Both show a uniform key z. -/
namespace Frodo.Security.Figure5MeasuredCCA.Loose
open Frodo Figure5Profile Figure5QuantumCPA QuantumPuncture QuantumDecapInstrument Sequence
open QuantumDecapInstrument.Measured QuantumChallengeCell Figure5MixtureSecurity SHAKEMatrix Figure5Expansion
open Frodo.KEM (Profile)
open scoped Classical
open private QuantumDecapInstrument.Measured.change_smul from SecurityProofs.Quantum.MeasuredScale
open private QuantumChallengeCell.amp_sq from SecurityProofs.Quantum.ChallengeFramed
open private Figure5MeasuredCCA.bareAux from SecurityProofs.Quantum.Figure5.MeasuredPost
open private Figure5MeasuredCCA.TerminalSource.mean_program from SecurityProofs.Quantum.Figure5.TerminalSource
noncomputable section
attribute [local instance 2000] Figure5MeasuredCCA.deriveEq
attribute [local instance] Figure5QuantumCPA.bodyFinite Figure5Profile.finitePub
set_option linter.unusedSectionVars false
set_option maxHeartbeats 380000
set_option maxRecDepth 6500
variable {p : Profile} {Z : Type} [Fintype Z] [LinearOrder (Derive p)]

private theorem decompress_smul {X Y W : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype W]
    (c : ℂ) (v : Ket X Y W) :
    Sparse.asCompressed (X:=X) (Y:=Y) (Z:=W) (c • v) = c • Sparse.asCompressed (X:=X) (Y:=Y) (Z:=W) v := by
  ext ⟨z,db⟩
  have e : compress (c • v) = c • compress v := QuantumDecapInstrument.Measured.change_smul _ _ _
  exact congrFun (congrFun e db) z

private theorem norm_sample (a : Derive p) (y : Pair p) (v : Input p Z)
    (pr : Ietf.Primitives) (tree : Measured.Tree p (Derive p) Z) :
    fromCompressed .sim pr tree (sampleFrame a y v) =
    (Fintype.card (Pair p):ℝ)⁻¹ * fromCompressed .sim pr tree (frame a y v) := by
  unfold fromCompressed sampleFrame
  rw [decompress_smul,Measured.run_smul,QuantumChallengeCell.amp_sq]

def cleanSetup (pk : Pub p) (fb : Field p) (g : G₁ p) (f : F p) :=
  fixedSetup pk fb (Vector.replicate _ 0) g f

private theorem bare_fields (u : Setup p) (m d : Field p) (s : Salt p) (ch : Cipher p)
    {i : Bool} (P : Program p Z i) (e : i=false) :
    Figure5MeasuredCCA.bareAux {u with message:=m,salt:=s,dummy:=d} ch P e =
      Figure5MeasuredCCA.bareAux u ch P e := by
  induction P with
  | done => rfl
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih =>
    simp only [Figure5MeasuredCCA.bareAux,ih e]
  | observe l t ih =>
    simp only [Figure5MeasuredCCA.bareAux]; congr 1; funext o;exact ih o e
  | decap ct t ih =>
    simp only [Figure5MeasuredCCA.bareAux];split
    · exact ih none e
    · congr 1;funext k;exact ih (some k) e
  | challenge => contradiction

private theorem pre_fields (pr : Ietf.Primitives) (u : Setup p) (dummy : Field p)
    (D : Finset Z → Input p Z → ℝ) (H : Continuation p Z → Input p Z → ℝ)
    {i : Bool} (P : Program p Z i) (v : Input p Z) :
    prefixRun pr {u with dummy:=dummy} D H P v = prefixRun pr u D H P v := by
  induction P generalizing v with
  | done | challenge => rfl
  | gate _ _ ih | g1 _ _ ih | g2 _ _ ih | finalHash _ _ ih => exact ih _
  | observe _ _ ih => exact Finset.sum_congr rfl fun o _ => ih o _
  | decap _ _ ih => exact Finset.sum_congr rfl fun o _ => ih (some o.2) _

def post (pr : Ietf.Primitives) (u : Setup p) (ch : Cipher p) (z m : Field p) (y : Pair p)
    (t : Continuation p Z) (v : Input p Z) : ℝ :=
  fromCompressed .sim pr (bareLower u ch (t ch z))
    (frame (u.g u.pk,m,ch.2) y (Sparse.asCompressed (X:=Derive p) (Y:=Pair p) (Z:=Z) v))

def session (pr : Ietf.Primitives) (A : Strategy p Z) (pk : Pub p) (fb : Field p) (g : G₁ p)
    (early late : F p) (ch : Cipher p) (z m : Field p) (y : Pair p) : ℝ :=
  let u := cleanSetup pk fb g early
  prefixRun pr u D (post pr (cleanSetup pk fb g late) ch z m y) (A.play pk) (rooted u A)

private theorem fix_plant (pr : Ietf.Primitives) (A : Strategy p Z) (pk : Pub p) (fb dummy : Field p)
    (g : G₁ p) (f : F p) (b : Bool) :
    plant pr (fixedSetup pk fb dummy g f) A b =
    mean (flat (Field p × Salt p)) (fun ms => mean (flat (Pair p)) (fun y =>
      let c := (pke p pr).encrypt pk ms.1 y.1
      session pr A pk fb g f f (c,ms.2) (if b then f (c,ms.2,y.2) else dummy) ms.1 y)) := by
  let u := cleanSetup pk fb g f
  let H := fun (ms : Field p × Salt p) (y : Pair p) =>
    let c := (pke p pr).encrypt pk ms.1 y.1
    post (Z:=Z) pr u (c,ms.2) (if b then f (c,ms.2,y.2) else dummy) ms.1 y
  change plant pr _ A b = mean _ (fun ms => mean _ (fun y => prefixRun pr u D (H ms y) (A.play pk) (rooted u A)))
  simp_rw [prefix_mean]
  unfold plant
  change prefixRun pr {u with dummy:=dummy} D _ (A.play pk) (rooted u A) = _
  rw [pre_fields]
  apply congrArg (fun J => prefixRun pr u D J (A.play pk) (rooted u A))
  funext t v
  apply congrArg (mean (flat (Field p × Salt p)));funext ms
  unfold postTree H post
  simp only [norm_sample,mean,flat,PMF.uniformOfFintype_apply,ENNReal.toReal_inv,ENNReal.toReal_natCast]
  apply Finset.sum_congr rfl;intro y _
  apply congrArg (fun x : ℝ => (Fintype.card (Pair p):ℝ)⁻¹*x)
  let ch : Cipher p := ((pke p pr).encrypt pk ms.1 y.1,ms.2)
  let z := if b then f (ch.1,ch.2,y.2) else dummy
  exact congrArg (fun tree => fromCompressed .sim pr tree
    (frame (g pk,ms) y (Sparse.asCompressed (X:=Derive p) (Y:=Pair p) (Z:=Z) v)))
    (bare_fields u ms.1 dummy ms.2 ch (t ch z) rfl)

def changed (b : Bool) (f : F p) (ch : Cipher p) (k z : Field p) : F p :=
  if b then Function.update f (ch.1,ch.2,k) z else f

/-- The hidden prekey is the final independent draw, so its value can be
averaged after fixing the reference prefix. -/
def coins (keys : PMF (Pub p)) (φ : Pub p → Field p → G₁ p → (Field p × Salt p) → Seed p →
    Field p → F p → Field p → ℝ) :=
  mean keys fun pk => mean (flat (Field p)) fun fb => mean (flat (G₁ p)) fun g =>
  mean (flat (Field p × Salt p)) fun ms => mean (flat (Seed p)) fun r =>
  mean (flat (Field p)) fun z => mean (flat (F p)) fun f => mean (flat (Field p)) fun k => φ pk fb g ms r z f k

def coupled (pr : Ietf.Primitives) (keys : PMF (Pub p)) (A : Strategy p Z) (b : Bool) (early : Bool) : ℝ :=
  coins keys fun pk fb g ms r z f k =>
    let ch := ((pke p pr).encrypt pk ms.1 r,ms.2)
    let f' := changed b f ch k z
    session pr A pk fb g (if early then f' else f) f' ch z ms.1 (r,k)

open private Figure5MeasuredCCA.avg_pair from SecurityProofs.Quantum.Figure5.MeasuredPublic

theorem coupled_law (pr : Ietf.Primitives) (keys : PMF (Pub p)) (A : Strategy p Z) (b : Bool) :
    draws keys (fun u => plant pr u A b) = coupled pr keys A b true := by
  unfold draws coupled coins
  apply congrArg (mean keys);funext pk
  apply congrArg (mean (flat (Field p)));funext fb
  apply congrArg (mean (flat (G₁ p)));funext g
  simp only [fix_plant,if_true]
  let M := flat (Field p)
  let F₀ := flat (F p)
  let MS := flat (Field p × Salt p)
  let R := flat (Seed p)
  have swap (K : F p → Field p → (Field p × Salt p) → Pair p → ℝ) :
    mean F₀ (fun f => mean M (fun d => mean MS (fun ms => mean (flat (Pair p)) (K f d ms)))) =
    mean MS (fun ms => mean R (fun r => mean M (fun k => mean M (fun d => mean F₀ (fun f => K f d ms (r,k)))))) := by
    simp_rw [Figure5MeasuredCCA.avg_pair (I:=Seed p) (J:=Field p)]
    conv_lhs => enter [2,f,2,d]; rw [mean_switch MS R]; enter [2,r]; rw [mean_switch MS M]
    conv_lhs => enter [2,f]; rw [mean_switch M R]; enter [2,r]; rw [mean_switch M M]; enter [2,k]; rw [mean_switch M MS]
    conv_lhs => rw [mean_switch F₀ R]; enter [2,r]; rw [mean_switch F₀ M]; enter [2,k]; rw [mean_switch F₀ MS]; enter [2,ms]; rw [mean_switch F₀ M]
    conv_lhs => enter [2,r]; rw [mean_switch M MS]
    rw [mean_switch R MS]
  rw [swap]
  apply congrArg (mean MS);funext ms
  apply congrArg (mean R);funext r
  let c := (pke p pr).encrypt pk ms.1 r
  let K := fun (k : Field p) (f : F p) (z : Field p) => session pr A pk fb g f f (c,ms.2) z ms.1 (r,k)
  have single (k : Field p) : mean M (fun dummy => mean F₀ (fun f => K k f (if b then f (c,ms.2,k) else dummy))) =
      mean M (fun z => mean F₀ (fun f => K k (changed b f (c,ms.2) k z) z)) := by
    cases b with
    | false => rfl
    | true => simp only [if_true,const_mean,changed]; exact Figure5MeasuredCCA.TerminalSource.mean_program (c,ms.2,k) (K k)
  change mean M (fun k => mean M (fun d => mean F₀ (fun f => K k f (if b then f (c,ms.2,k) else d))))=_
  simp_rw [single]
  rw [mean_switch M M]
  apply congrArg (mean M); funext z
  rw [mean_switch M F₀]

end
end Frodo.Security.Figure5MeasuredCCA.Loose
