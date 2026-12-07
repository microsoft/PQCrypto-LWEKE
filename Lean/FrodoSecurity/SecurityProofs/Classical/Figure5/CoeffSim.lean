import SecurityProofs.Classical.Figure5.CoeffSimScan

/-! The public single-challenge decapsulation simulator with a shared
signed expansion oracle. Direct expansion queries and transcript scans
are charged against the same oracle budget. -/
namespace Frodo.Security.Figure5CoeffSim
open OracleSpec OracleComp Games AdaptiveNoise Figure5Profile USimulation
open Frodo.KEM (Profile)
open Frodo.Ietf (Primitives)
open scoped Classical
noncomputable section
set_option maxHeartbeats 1200000

def run (p : Profile) (base : Primitives) (pk : Pub p) (d fb : Field p)
    (h : Hist 1 cap (Body p × Salt p)) (A : OracleComp (Source p) X) :
    Rows p → OracleComp (Target p) X :=
  A.construct' (fun y _ => pure y) (fun i x _ next rows => match i,x,next with
    | .inl (.inl i),x,f =>
      OracleComp.lift (query (spec:=Target p) (.inl i) x) >>= fun v => f v (Figure5SimDec.extend i x v rows)
    | .inl (.inr (.inl ())),_,_ => failure
    | .inl (.inr (.inr ())), (j,ct),f => if ct ∈ h.entries j then f none rows else do
      let result ← scan p base pk d ct rows
      let address := Figure5DecapExclusion.finish (wire p) ct (match result with
        | some (_,k) => Sum.inl k | none => Sum.inr fb)
      let z ← OracleComp.lift (query (spec:=Target p) (.inl (.inr .F)) address)
      f (some z) rows
    | .inr d,s,f => OracleComp.lift (query (spec:=Target p) (.inr d) s) >>= fun v => f v rows) (fun _ => failure)

private theorem decap_step {PK SK C M S D R K Z SS X : Type} [DecidableEq C] [DecidableEq S]
    (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (dec : List Bool → Option M)
    (pk : PK) (d : D) (fb : Z) (h : Hist 1 cap (C × S)) (j : Fin 1) (ct : C × S)
    (f : Option SS → OracleComp (Figure5DecapGuess.Full D R K SS C S) X) (rows : Figure5SimDec.Rows R K) :
    Figure5SimDec.run P w dec pk d fb h
      (OracleComp.lift (query (spec:=Figure5DecapGuess.Full D R K SS C S) (.inr (.inr ())) (j,ct)) >>= f) rows =
      (if ct ∈ h.entries j then Figure5SimDec.run P w dec pk d fb h (f none) rows else
        hquery .F (Figure5SimDec.endAddress P w dec pk d fb ct rows) >>= fun z =>
          Figure5SimDec.run P w dec pk d fb h (f (some z)) rows) := rfl

theorem fixed_run (p : Profile) (base : Primitives) (T : NoiseTape.Tables p) (pk : Pub p) (d fb : Field p)
    (h : Hist 1 cap (Body p × Salt p)) (A : OracleComp (Source p) X) (rows : Rows p) :
    freeze T (run p base pk d fb h A rows) =
      Figure5SimDec.run (Figure5CoeffPKE.frozen p base T) (wire p) (decode p) pk d fb h (freeze T A) rows := by
  induction A using OracleComp.inductionOn generalizing rows with
  | pure | failure => rfl
  | query_bind i x f ih =>
    rcases i with (i | (⟨⟩ | ⟨⟩)) | dom
    · change freeze T (OracleComp.lift (query (spec:=Target p) (.inl i) x) >>= _) = _
      rw [freeze_left]
      exact congrArg (fun cont => OracleComp.lift (query (spec:=Public p) i x) >>= cont) (funext fun v => ih v _)
    · rfl
    · obtain ⟨j,ct⟩ := x
      erw [freeze_left (O:=Original p) T (.inr (.inr ())) (j,ct) f]
      erw [decap_step]
      change freeze T (if ct ∈ h.entries j then _ else _) = _
      by_cases blocked : ct ∈ h.entries j
      · simp only [if_pos blocked]
        exact ih none rows
      · simp only [if_neg blocked]
        rw [freeze_bind,fixed_scan,pure_bind,freeze_left]
        dsimp only [Figure5SimDec.endAddress,hquery]
        congr 1
        · cases List.findSome? (Figure5SimDec.candidate (Figure5CoeffPKE.frozen p base T) (wire p)
              (decode p) pk d ct) rows with
          | none => rfl
          | some pair => cases pair; rfl
        · exact funext (fun v => ih (some v) rows)
    · change freeze T (OracleComp.lift (query (spec:=Target p) (.inr dom) x) >>= _) = _
      rw [freeze_right]
      exact ih (T dom x) rows

def observer (p : Profile) (base : Primitives) (A : Observer p) (pk : Pub p) (fb d : Field p)
    (ct : Body p × Salt p) (z : Field p) : OracleComp (Target p) Bool :=
  run p base pk d fb (Figure5DecapGuessROMGame.logged ct) (A pk ct z) []

theorem fixed_observer (p : Profile) (base : Primitives) (T : NoiseTape.Tables p) (A : Observer p)
    (pk : Pub p) (fb d : Field p) (ct : Body p × Salt p) (z : Field p) :
    freeze T (observer p base A pk fb d ct z) =
      Figure5SimDec.observer (Figure5CoeffPKE.frozen p base T) (wire p) (decode p)
        (fun pk ct z => freeze T (A pk ct z)) pk fb d ct z :=
  fixed_run ..

theorem run_budget (p : Profile) (base : Primitives) (pk : Pub p) (d fb : Field p)
    (h : Hist 1 cap (Body p × Salt p)) (A : OracleComp (Source p) X) (rows : Rows p) (k e n g decap : ℕ)
    (bn : Within (rowCost k e) A n) (bg : Within gCost A g) (bd : Within dCost A decap) :
    Within (rowCost k e) (run p base pk d fb h A rows) (n+decap*(rows.length+g)*e) := by
  induction A using OracleComp.inductionOn generalizing rows n g decap with
  | pure | failure => trivial
  | query_bind i x f ih =>
    obtain ⟨nc,nf⟩ := bn
    obtain ⟨gc,gf⟩ := bg
    obtain ⟨dc,df⟩ := bd
    rcases i with ((s|(⟨⟩|⟨⟩|⟨⟩)) | (⟨⟩|⟨⟩)) | dom
    · exact ⟨Nat.zero_le _,fun v => ih v rows n g decap (nf v) (gf v) (df v)⟩
    · exact ⟨Nat.zero_le _,fun v => ih v rows n g decap (nf v) (gf v) (df v)⟩
    · change 1 ≤ g at gc
      refine ⟨Nat.zero_le _,fun v => ?_⟩
      have bound := ih v ((x,v)::rows) n (g-1) decap (nf v) (gf v) (df v)
      have eqn : ((x,v)::rows).length+(g-1) = rows.length+g := by simp only [List.length_cons]; omega
      rw [eqn] at bound
      exact bound
    · exact ⟨Nat.zero_le _,fun v => ih v rows n g decap (nf v) (gf v) (df v)⟩
    · trivial
    · obtain ⟨j,ct⟩ := x
      change 1 ≤ decap at dc
      change Within _ (if ct ∈ h.entries j then _ else _) _
      split
      · exact ih none rows n g decap (nf _) (gf _) (Within.mono (df _) (Nat.sub_le ..))
      · apply (Within.bind (scan_budget p base pk d ct rows k e)
            (m:=n+(decap-1)*(rows.length+g)*e) (fun _ => ?_)).mono
        · have paid := Nat.mul_le_mul_right e (Nat.le_add_right rows.length g)
          have eqn : decap*(rows.length+g)*e = (decap-1)*(rows.length+g)*e+(rows.length+g)*e := by
            conv_lhs => rw [show decap = (decap-1)+1 by omega,Nat.add_mul,one_mul,Nat.add_mul]
          omega
        · exact ⟨Nat.zero_le _,fun v => ih (some v) rows n g (decap-1) (nf _) (gf _) (df _)⟩
    · cases dom <;> first
      | exact ⟨nc.trans (Nat.le_add_right _ _), fun v => (ih v rows (n-k) g decap (nf v) (gf v) (df v)).mono
          (by change k ≤ n at nc; change n-k+decap*(rows.length+g)*e ≤ n+decap*(rows.length+g)*e-k; omega)⟩
      | exact ⟨nc.trans (Nat.le_add_right _ _), fun v => (ih v rows (n-e) g decap (nf v) (gf v) (df v)).mono
          (by change e ≤ n at nc; change n-e+decap*(rows.length+g)*e ≤ n+decap*(rows.length+g)*e-e; omega)⟩

/-- `q` covers direct coefficient reads. Each permitted scan costs at
most one encryption row per earlier G₂ query, including repeated seeds. -/
theorem observer_budget (p : Profile) (base : Primitives) (A : Observer p) (pk : Pub p) (fb d : Field p)
    (ct : Body p × Salt p) (z : Field p) (k e q g decap : ℕ) (bn : Within (rowCost k e) (A pk ct z) q)
    (bg : Within gCost (A pk ct z) g) (bd : Within dCost (A pk ct z) decap) :
    Within (rowCost k e) (observer p base A pk fb d ct z) (q+decap*g*e) := by
  simpa only [List.length_nil,Nat.zero_add] using! run_budget p base pk d fb (Figure5DecapGuessROMGame.logged ct)
    (A pk ct z) [] k e q g decap bn bg bd

end
end Frodo.Security.Figure5CoeffSim
