import SecurityProofs.Figure5.DecapGuessCCA

/-! Public simulation of a Figure 5 decapsulation from the transcript of
explicit G₂ queries. Re-encryption uses the coins in the recorded answer.
Checking the entire address excludes malformed inputs and other salts or digests. -/
namespace Frodo.Security.Figure5SimDec
open Games OracleComp OracleSpec Figure5DecapGuess
open Figure5Public (addr)
open Figure5DecapExclusion (finish)
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {PK SK C M S D R K Z SS X : Type} [DecidableEq C] [DecidableEq S]

abbrev Rows (R K : Type) := List (List Bool × (R × K))
def Aligned (T : Tables D R K SS) (rows : Rows R K) : Prop := ∀ t ∈ rows, T.G₂ t.1 = t.2

theorem push (T : Tables D R K SS) (rows : Rows R K) (ok : Aligned T rows) (a : List Bool) :
    Aligned T ((a,T.G₂ a)::rows) := by
  intro t ht
  rcases List.mem_cons.mp ht with rfl | mem
  · rfl
  · exact ok t mem

def candidate (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (decode : List Bool → Option M) (pk : PK) (d : D) (ct : C×S) (row : List Bool × (R×K)) : Option (M×K) := do
  let m ← Figure5Reveal.parse w decode d ct.2 row.1
  if row.1 = addr w m ct.2 d ∧ ct.1 = P.encrypt pk m row.2.1 then some (m,row.2.2) else none

/-- A listed re-encryption is valid but its message fails decryption. -/
def ListedWrong (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (pk : PK) (sk : SK) (d : D) (ct : C×S) (rows : Rows R K) : Prop :=
  ∃ m v, (addr w m ct.2 d,v) ∈ rows ∧ ct.1 = P.encrypt pk m v.1 ∧ P.decrypt sk ct.1 ≠ m

/-- Real decapsulation accepts at a derivation address not in the public transcript. -/
def Unlisted (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (T : Tables D R K SS) (pk : PK) (sk : SK) (d : D) (ct : C×S) (rows : Rows R K) : Prop :=
  let m := P.decrypt sk ct.1
  let a := addr w m ct.2 d
  a ∉ rows.map Prod.fst ∧ ct.1 = P.encrypt pk m (T.G₂ a).1

def bad (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z)
    (T : Tables D R K SS) (pk : PK) (sk : SK) (d : D) (h : Hist u cap (C×S)) (j : Fin u) (ct : C×S)
    (rows : Rows R K) : Prop :=
  ct ∉ h.entries j ∧ (ListedWrong P w pk sk d ct rows ∨ Unlisted P w T pk sk d ct rows)

def endAddress (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : List Bool → Option M)
    (pk : PK) (d : D) (fb : Z) (ct : C×S) (rows : Rows R K) : List Bool :=
  finish w ct (match rows.findSome? (candidate P w decode pk d ct) with
    | some (_,k) => Sum.inl k | none => Sum.inr fb)

def sim (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : List Bool → Option M)
    (pk : PK) (d : D) (fb : Z) (h : Hist u cap (C×S)) (j : Fin u) (ct : C×S) (rows : Rows R K) :
    PublicComp (hashSpec D R K SS) (Option SS) := do
  if ct ∈ h.entries j then return none
  return some (← hquery .F (endAddress P w decode pk d fb ct rows))

private theorem candidate_some (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : List Bool → Option M)
    (pk : PK) (d : D) (ct : C×S) (row : List Bool × (R×K)) (m : M) (k : K)
    (found : candidate P w decode pk d ct row = some (m,k)) :
    row.1 = addr w m ct.2 d ∧ ct.1 = P.encrypt pk m row.2.1 ∧ row.2.2 = k := by
  unfold candidate at found
  cases hp : Figure5Reveal.parse w decode d ct.2 row.1 with
  | none => simp [hp] at found
  | some n =>
    rw [hp] at found
    change (if row.1 = addr w n ct.2 d ∧ ct.1 = P.encrypt pk n row.2.1 then some (n,row.2.2) else none) = some (m,k) at found
    split at found
    next ok => cases found; exact ⟨ok.1,ok.2,rfl⟩
    next => contradiction

private theorem suffix_eq (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : List Bool → Option M)
    (left : ∀ m, decode (w.msg m) = some m) (T : Tables D R K SS)
    (pk : PK) (sk : SK) (d : D) (fb : Z) (ct : C×S) (rows : Rows R K) (aligned : Aligned T rows)
    (correct : ¬ ListedWrong P w pk sk d ct rows) (listed : ¬ Unlisted P w T pk sk d ct rows) :
    let m := P.decrypt sk ct.1
    let a := addr w m ct.2 d
    (match rows.findSome? (candidate P w decode pk d ct) with | some (_,k) => Sum.inl k | none => Sum.inr fb) =
      (if ct.1 = P.encrypt pk m (T.G₂ a).1 then Sum.inl (T.G₂ a).2 else Sum.inr fb) := by
  intro m a
  cases found : rows.findSome? (candidate P w decode pk d ct) with
  | some v =>
    obtain ⟨n,k⟩ := v
    obtain ⟨row,mem,chosen⟩ := List.exists_of_findSome?_eq_some found
    obtain ⟨ha,hc,hk⟩ := candidate_some P w decode pk d ct row n k chosen
    have val : T.G₂ (addr w n ct.2 d) = row.2 := ha ▸ aligned row mem
    have mem' : (addr w n ct.2 d,row.2) ∈ rows := by simpa only [←ha] using mem
    have mn : m = n := Classical.byContradiction (fun ne => correct ⟨n,row.2,mem',hc,ne⟩)
    simp [a,mn,val,hc,hk]
  | none =>
    change Sum.inr fb = (if ct.1 = P.encrypt pk m (T.G₂ a).1 then Sum.inl (T.G₂ a).2 else _)
    split
    next acc =>
      have inside : a ∈ rows.map Prod.fst := Classical.byContradiction (fun ne => listed ⟨ne,acc⟩)
      obtain ⟨row,mem,ha⟩ := List.mem_map.mp inside
      have same := (List.findSome?_eq_none_iff.mp found) row mem
      have hv : T.G₂ a = row.2 := ha ▸ aligned row mem
      rw [hv] at acc
      have parse : Figure5Reveal.parse w decode d ct.2 (addr w m ct.2 d) = some m := by
        simp [Figure5Reveal.parse,addr,List.append_assoc,left]
      simp [candidate,ha,a,parse,acc] at same
    next => rfl

variable [Fintype M] [Nonempty M] [Fintype S] [Nonempty S] [Fintype Z] [Nonempty Z]

/-- Literal two-F-query Figure 5 decapsulation and the public one-F-query
simulator have identical responses outside the two explicit failure modes. -/
theorem fixed_eq (P : ExplicitPKE PK SK C M R) (w : Wire PK C M S D K Z) (decode : List Bool → Option M)
    (left : ∀ m, decode (w.msg m) = some m) (T : Tables D R K SS)
    (pk : PK) (sk : SK) (d : D) (fb : Z) (h : Hist u cap (C×S)) (j : Fin u) (ct : C×S)
    (rows : Rows R K) (aligned : Aligned T rows) (safe : ¬ bad P w T pk sk d h j ct rows) :
    fixedTable T (allowedDecaps (saltedFO P w) (fun _ : Fin u => (sk,pk,fb,d)) h j ct) =
      fixedTable T (sim P w decode pk d fb h j ct rows) := by
  unfold allowedDecaps sim
  by_cases banned : ct ∈ h.entries j
  · simp [banned]
  simp only [banned,if_false,fixed_bind,fixed_f,pure_bind,fixed_pure]
  let actual := P.decrypt sk ct.1
  let cell := T.G₂ (addr w actual ct.2 d)
  have chosen := suffix_eq P w decode left T pk sk d fb ct rows aligned
    (fun e => safe ⟨banned,Or.inl e⟩) (fun e => safe ⟨banned,Or.inr e⟩)
  unfold endAddress
  rw [chosen]
  rcases ct with ⟨c,s⟩
  simp only [saltedFO,sfoDecAt,fixed_map,fixed_bind]
  rw [fixed_g2, pure_bind]
  repeat' first | rw [fixed_f] | rw [pure_bind]
  simp only [fixed_pure, map_pure]
  unfold addr finish
  split <;> rfl

end
end Frodo.Security.Figure5SimDec
