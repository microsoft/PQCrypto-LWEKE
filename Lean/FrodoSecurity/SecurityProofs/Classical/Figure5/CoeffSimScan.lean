import SecurityProofs.Classical.Figure5.CoeffSimCore
import SecurityProofs.Figure5.CoeffPKE

/-! Re-encryption in a public transcript scan reads the signed coefficients
belonging to the seed recorded in the corresponding G₂ reply. -/
namespace Frodo.Security.Figure5CoeffSim
open OracleSpec OracleComp Games AdaptiveNoise Figure5Profile USimulation
open Frodo.KEM (Profile)
open Frodo.Ietf (Primitives)
open scoped Classical
noncomputable section
abbrev Rows (p : Profile) := Figure5SimDec.Rows (Seed p) (Field p)
abbrev decode (p : Profile) := Figure5Wire.decodeField p.secBytes

theorem freeze_left {p : Profile} {O : OracleSpec I} (T : NoiseTape.Tables p) (i : I) (x : O.domain i)
    (f : O.range i → OracleComp (O ++ₒ NoiseTape.Expand p) X) :
    freeze T (OracleComp.lift (query (spec := O ++ₒ NoiseTape.Expand p) (.inl i) x) >>= f) =
      (OracleComp.lift (query i x) >>= fun v => freeze T (f v)) := by
  unfold freeze
  erw [simulateQ_query_bind]
  rfl

theorem freeze_right {p : Profile} {O : OracleSpec I} (T : NoiseTape.Tables p) (d : Domain) (s : Seed p)
    (f : (slots p.n d → ℤ) → OracleComp (O ++ₒ NoiseTape.Expand p) X) :
    freeze T (OracleComp.lift (query (spec := O ++ₒ NoiseTape.Expand p) (.inr d) s) >>= f) =
      freeze T (f (T d s)) := by
  unfold freeze
  erw [simulateQ_query_bind,pure_bind]

/-- Stop on the first matching candidate in reverse query order, as in
`Figure5SimDec.candidate`. Malformed addresses need no coefficient read. -/
def scan (p : Profile) (base : Primitives) (pk : Pub p) (d : Field p)
    (ct : Body p × Salt p) : Rows p → OracleComp (Target p) (Option (Field p × Field p))
  | [] => pure none
  | row::rs =>
    match Figure5Reveal.parse (wire p) (decode p) d ct.2 row.1 with
    | none => scan p base pk d ct rs
    | some m =>
      if row.1 = Figure5Public.addr (wire p) m ct.2 d then do
        let noise ← OracleComp.lift (query (spec := Target p) (.inr .enc) row.2.1)
        if ct.1 = Figure5CoeffPKE.encAt p base pk m noise then return some (m,row.2.2)
        else scan p base pk d ct rs
      else scan p base pk d ct rs

theorem fixed_scan (p : Profile) (base : Primitives) (T : NoiseTape.Tables p) (pk : Pub p) (d : Field p)
    (ct : Body p × Salt p) (rows : Rows p) :
    freeze T (scan p base pk d ct rows) =
      pure (rows.findSome? (Figure5SimDec.candidate (Figure5CoeffPKE.frozen p base T) (wire p) (decode p) pk d ct)) := by
  induction rows with
  | nil => rfl
  | cons row rs ih =>
    cases parsed : Figure5Reveal.parse (wire p) (decode p) d ct.2 row.1 with
    | none => simpa [scan,Figure5SimDec.candidate,List.findSome?,parsed] using ih
    | some m =>
      by_cases addr : row.1 = Figure5Public.addr (wire p) m ct.2 d
      · rw [scan,parsed]
        dsimp only
        rw [if_pos addr,freeze_right]
        have cand : Figure5SimDec.candidate (Figure5CoeffPKE.frozen p base T) (wire p) (decode p) pk d ct row =
            (if ct.1 = Figure5CoeffPKE.encAt p base pk m (T .enc row.2.1) then some (m,row.2.2) else none) := by
          unfold Figure5SimDec.candidate
          rw [parsed]
          change (if _ ∧ _ then _ else _) = _
          simp only [and_iff_right addr]
          rfl
        rw [List.findSome?,cand]
        split
        · rfl
        · exact ih
      · simpa [scan,parsed,addr,List.findSome?,Figure5SimDec.candidate] using ih

theorem scan_budget (p : Profile) (base : Primitives) (pk : Pub p) (d : Field p) (ct : Body p × Salt p)
    (rows : Rows p) (k e : ℕ) : Within (rowCost k e) (scan p base pk d ct rows) (rows.length*e) := by
  induction rows with
  | nil => trivial
  | cons row rs ih =>
    have eqn : (row::rs).length*e = rs.length*e+e := by simp [Nat.add_mul]
    rw [eqn]
    have tail := ih.mono (Nat.le_add_right _ e)
    unfold scan
    split
    · exact tail
    · split
      · refine ⟨Nat.le_add_left e _,fun noise => ?_⟩
        change Within (rowCost k e) (if _ then _ else _) (rs.length*e+e-e)
        split
        · trivial
        · simpa using ih
      · exact tail

end
end Frodo.Security.Figure5CoeffSim
