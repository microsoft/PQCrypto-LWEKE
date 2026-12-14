import SecurityProofs.Quantum.ExtractSparseResponse
import SecurityProofs.Quantum.MeasuredRecordErasure

/-! Move the entire prefix of private records across each read in an adaptive
classical decapsulation tree. At a visible branch the previous labels are
kept private, while the branch may choose its own next extraction request.
The records disappear exactly at a visible terminal test. -/
namespace Frodo.Security.QuantumDecapInstrument.MeasNoRecord
open Frodo Figure5Profile QuantumExtract QuantumPuncture Sequence QROM
open Measured (Tree visible projected branch)
open Frodo.KEM (Profile)
open scoped Classical
open private database_split from SecurityProofs.Quantum.ExtractDatabase
open private MarkedDB.view_table from SecurityProofs.Quantum.ExtractMarked
open private init init_norm init_compress read_init from SecurityProofs.Quantum.MeasuredQuerySwap
open private realPort action_at project_place project_gather from SecurityProofs.Quantum.MeasuredReplySwap
open private Measured.diff_sum from SecurityProofs.Quantum.ClassicalDecapTree
open private Measured.transfer from SecurityProofs.Quantum.ClassicalDecapCoupling
noncomputable section
set_option maxRecDepth 6500
set_option maxHeartbeats 550000
set_option synthInstance.maxSize 3000
set_option linter.unusedSectionVars false
variable {X Z L : Type} [LinearOrder X] [Fintype X] [Fintype Z] [Fintype L] {p : Profile}
  {ε : ℝ} {n : ℕ}

/-- A sequence of private projections already requested along one visible
history. The label is deterministic in the compressed basis. -/
private structure History (p : Profile) (X L : Type) [LinearOrder X] [Fintype X] [Fintype L]
    (ε : ℝ) (n : ℕ) where
  label : DB X (G2Answer p) → L
  act : {Z : Type} → [Fintype Z] → Ket X (G2Answer p) Z → L → Ket X (G2Answer p) Z
  density : ∀ b : Block X (G2Answer p), (changedValues (fun o => label (table b o))).card /
    (Fintype.card (G2Answer p):ℝ) ≤ n * ε
  mask : ∀ {Z : Type} [Fintype Z] (v : Ket X (G2Answer p) Z) l db z,
    compress (act v l) db z = if label db = l then compress v db z else 0
  total : ∀ {Z : Type} [Fintype Z] (v : Ket X (G2Answer p) Z), ∑ l, ‖act v l‖^2 = ‖v‖^2
  marginal : ∀ {Z : Type} [Fintype Z] (v : Ket X (G2Answer p) Z) (V : Finset Z),
    ∑ l, acceptMass (V ×ˢ Finset.univ) (act v l) = acceptMass (V ×ˢ Finset.univ) v
  gate : ∀ {Z : Type} [Fintype Z] (v : Ket X (G2Answer p) Z) (U : Unitary Z) l,
    act (compute U v) l = compute U (act v l)
  observe : ∀ {Z : Type} [Fintype Z] (v : Ket X (G2Answer p) Z) (f : Z → Z) o l,
    act (visible f v o) l = visible f (act v l) o
  put : ∀ {Z : Type} [Fintype Z] (v : Ket X (G2Answer p) Z) (k : Field p) l,
    act (place k v) l = place k (act v l)
  collect : ∀ {Z : Type} [Fintype Z] (w : Field p → Ket X (G2Answer p) Z) l,
    act (gather w) l = gather (fun k => act (w k) l)

private def History.empty : History p X Unit ε 0 where
  label := fun _ => ()
  act := fun v _ => v
  density := by simp [changedValues]
  mask := by simp
  total := by simp
  marginal := by simp
  gate := by intros; rfl
  observe := by intros; rfl
  put := by intros; rfl
  collect := by intros; rfl

private def History.push (H : History p X L ε n) (pr : Ietf.Primitives) (r : Request p X)
    (cap : ∀ x, (targetFiber pr r x).card / (Fintype.card (G2Answer p):ℝ) ≤ ε) :
    History p X (L × Option X) ε (n+1) where
  label := fun db => (H.label db,extraction (targetFiber pr r) db)
  act := fun v a => projected pr r (H.act v a.1) a.2
  density := by
    intro b
    let old := changedValues (fun o => H.label (table b o))
    let new := changedValues (fun o => (H.label (table b o),extraction (targetFiber pr r) (table b o)))
    have sub : new ⊆ old ∪ targetFiber pr r b.1 := by
      intro y hy
      by_contra miss
      rw [Finset.mem_union,not_or] at miss
      apply (mem_changedValues _ _).mp hy
      have same : H.label (table b (some y)) = H.label (table b none) :=
        by_contra fun ne => miss.1 ((mem_changedValues _ _).mpr ne)
      simp only [Prod.mk.injEq,same,true_and]
      rw [database_split,database_split]
      simp [inFiber,miss.2]
    have count : (new.card:ℝ) ≤ (old.card:ℝ) + (targetFiber pr r b.1).card :=
      by exact_mod_cast (Finset.card_le_card sub).trans (Finset.card_union_le _ _)
    apply (div_le_div_of_nonneg_right count (Nat.cast_nonneg _)).trans
    rw [add_div,Nat.cast_add,Nat.cast_one,add_mul,one_mul]
    exact add_le_add (H.density b) (cap _)
  mask := by
    rintro Z inst v ⟨l,x⟩ db z
    simp only [Measured.compress_projected,recordBranch,H.mask,Prod.mk.injEq]
    split_ifs <;> simp_all
  total := by intros; simp only [Fintype.sum_prod_type,projected_total,H.total]
  marginal := by intros; simp only [Fintype.sum_prod_type,visible_mass,H.marginal]
  gate := by intros; rw [H.gate,project_gate]
  observe := by intros; rw [H.observe,project_visible]
  put := by intros; rw [H.put,project_place]
  collect := by intros; rw [H.collect,project_gather]

private theorem History.route (H : History p X L ε n) (a : Z → X) (v : Ket X (G2Answer p) Z) (l : L) :
    packet a (init (H.act v l)) = recordProjection H.label l (packet a (init v)) := by
  ext b ⟨z,t,e⟩ o
  cases e
  have view (w : Ket X (G2Answer p) Z) :
      packet a (init w) b (z,t,()) o =
        if a z=b.1 then if t=none then compress w (table b o) z else 0 else 0 := by
    simpa only [MarkedDB.view_table,init_compress] using packet_view a (init w) (table b o) b.1 z t
  change _ = if H.label (table b o)=l then packet a (init v) b (z,t,()) o else 0
  rw [view,view,H.mask]
  split_ifs <;> rfl

private theorem History.swap_of (H : History p X L ε n) (P : Port X (G2Answer p) Z) (c : ℝ)
    (cost : ∀ w : World X (G2Answer p) Z (Option X) Unit,
      Real.sqrt (∑ l, ‖readRO P.write (recordProjection H.label l w) -
        recordProjection H.label l (readRO P.write w)‖^2) ≤ c * ‖w‖)
    (v : Ket X (G2Answer p) Z) :
    Real.sqrt (∑ l, ‖applyPort P (H.act v l) - H.act (applyPort P v) l‖^2) ≤ c * ‖v‖ := by
  have bound := cost (packet P.address (init v))
  have inner (w : Ket X (G2Answer p) Z) :
      readRO P.write (packet P.address (init w)) = packet P.address (init (applyPort P w)) := by
    rw [←packet_read,read_init]
  have sub (u w : Ket X (G2Answer p) Z) : init u - init w = init (u-w) := by
    funext t
    by_cases h : t=none <;> simp [init,h]
  simp only [←H.route,inner,←packet_sub,sub,init_norm] at bound
  exact bound

private theorem History.swap_reply (H : History p X L ε n) (pr : Ietf.Primitives) (r : Request p X)
    (cap : ∀ x, (targetFiber pr r x).card / (Fintype.card (G2Answer p):ℝ) ≤ ε)
    (v : Ket X (G2Answer p) Z) :
    Real.sqrt (∑ o : L × Field p,
      ‖reply pr r o.2 (H.act v o.1) - H.act (reply pr r o.2 v) o.1‖^2) ≤
      min (4 * Real.sqrt (n*ε)) (4 * Real.sqrt 2 * Real.sqrt ε) * ‖v‖ := by
  let P := realPort (Z:=Z) pr r
  have miss (y) (hy : y ∉ targetFiber pr r (secretAddress pr r)) : P.write y = Equiv.refl _ := by
    ext z <;> simp [P,realPort,replyAt,hy]
  have h := H.swap_of P (min (4 * Real.sqrt (n*ε)) (4 * Real.sqrt 2 * Real.sqrt ε))
    (fun w => by
      rw [min_mul_of_nonneg _ _ (norm_nonneg _)]
      exact le_min (query_record _ _ H.density P.write w)
        (sparse_query_record _ _ ε (cap _) P.write miss w)) (place (fallbackKey r) v)
  dsimp only [P] at h
  simp only [H.put,action_at,H.collect,place_norm] at h
  have eq (u w : Field p → Ket X (G2Answer p) Z) : gather u-gather w=gather (u-w) := rfl
  simpa only [eq,gather_weight,Pi.sub_apply,Fintype.sum_prod_type] using h

/-- The signed acceptance bias has twice the one-sided probability
difference for ensembles of equal total weight. -/
private def signed (pr : Ietf.Primitives) (t : Tree p X Z) (v : Ket X (G2Answer p) Z) :=
  2 * Measured.run .real pr t v - ‖v‖^2

private theorem signed_diff (pr : Ietf.Primitives) (t : Tree p X Z) (u v : Ket X (G2Answer p) Z) :
    |signed pr t u - signed pr t v| ≤ (‖u‖+‖v‖) * ‖u-v‖ := by
  induction t generalizing u v with
  | done E =>
    have eq (w : Ket X (G2Answer p) Z) :
        signed pr (.done E) w = run pr true (.done E) w - run pr false (.done E) w := by
      rw [signed,←conserve pr (.done E) w]
      simp only [Measured.run,run,if_true]
      ring
    rw [eq,eq,sub_sub_sub_comm,mul_comm]
    exact (abs_sub ..).trans (variation_tree pr (.done E) u v)
  | gate U t ih =>
    simpa only [signed,Measured.run,compute_norm,compute_dist] using ih (compute U u) (compute U v)
  | read P t ih =>
    simpa only [signed,Measured.run,←map_sub,LinearIsometryEquiv.norm_map] using
      ih (Sequence.query P u) (Sequence.query P v)
  | observe l t ih =>
    have split (w : Ket X (G2Answer p) Z) :
        signed pr (.observe l t) w = ∑ o, signed pr (t o) (visible l w o) := by
      simp only [signed,Measured.run,Finset.sum_sub_distrib,←Finset.mul_sum,Measured.visible_total]
    rw [split,split]
    apply Measured.transfer (visible l u) (visible l v) _ _ _ _ _
      (norm_nonneg _) (norm_nonneg _) (norm_nonneg _)
      (Measured.visible_total ..) (Measured.visible_total ..) _ (fun i => ih i _ _)
    simp_rw [←Measured.visible_sub,Measured.visible_total]
    rfl
  | decap r t ih =>
    let b := fun (w : Ket X (G2Answer p) Z) (o : Option X × Field p) => branch .real pr r w o.1 o.2
    have split (w : Ket X (G2Answer p) Z) :
        signed pr (.decap r t) w = ∑ o, signed pr (t o.2) (b w o) := by
      simp only [signed,Measured.run,b,Finset.sum_sub_distrib,←Finset.mul_sum,Measured.branch_total]
    rw [split,split]
    apply Measured.transfer (b u) (b v) _ _ _ _ _
      (norm_nonneg _) (norm_nonneg _) (norm_nonneg _)
      (Measured.branch_total ..) (Measured.branch_total ..) _ (fun o => ih o.2 _ _)
    simp only [b,←Measured.branch_sub,Measured.branch_total,le_refl]

private theorem measured_ensemble (pr : Ietf.Primitives) (t : L → Tree p X Z)
    (u v : L → Ket X (G2Answer p) Z) (a : ℝ) (ha : 0 ≤ a)
    (hu : ∑ i, ‖u i‖^2=a^2) (hv : ∑ i, ‖v i‖^2=a^2) :
    |(∑ i, Measured.run .real pr (t i) (u i)) - ∑ i, Measured.run .real pr (t i) (v i)| ≤
      Real.sqrt (∑ i, ‖u i-v i‖^2)*a := by
  have h := Measured.transfer u v (fun i => signed pr (t i) (u i)) (fun i => signed pr (t i) (v i))
    a a (Real.sqrt (∑ i, ‖u i-v i‖^2)) ha ha (by positivity) hu hv
    (Real.sq_sqrt (by positivity)).symm.le (fun i => signed_diff pr (t i) _ _)
  simp only [signed,Finset.sum_sub_distrib,←Finset.mul_sum,hu,hv,sub_sub_sub_cancel_right,
    ←mul_sub,abs_mul,abs_of_pos (by norm_num : (0:ℝ)<2)] at h
  linarith


/-- Worst-path record cost, starting with n private measurements. A public
read before the first extraction costs zero. The decapsulation itself
measures first, so its internal read has one additional record. -/
def recordBudget (ε : ℝ) : ℕ → Tree p X Z → ℝ → Prop
  | _, .done _, b => 0 ≤ b
  | n, .gate _ t, b => recordBudget ε n t b
  | n, .observe _ t, b => ∀ o, recordBudget ε n (t o) b
  | n, .read _ t, b => recordBudget ε n t (b - 4 * Real.sqrt (n*ε))
  | n, .decap _ t, b => ∀ k, recordBudget ε (n+1) (t k)
      (b - min (4 * Real.sqrt ((n+1:ℕ)*ε)) (4 * Real.sqrt 2 * Real.sqrt ε))

private theorem history_erase (pr : Ietf.Primitives) (ε : ℝ) (tree : Tree p X Z)
    (hv : visibleEnds tree) (cap : Measured.bounded pr ε tree) :
    ∀ {L : Type} [Fintype L] {n : ℕ} (H : History p X L ε n)
      (b : ℝ) (_ : recordBudget ε n tree b) (v : Ket X (G2Answer p) Z),
    |(∑ i, Measured.run .real pr tree (H.act v i)) - run pr true tree v| ≤ b*‖v‖^2 := by
  induction tree with
  | done E =>
    intro L inst n H b hb v
    obtain ⟨V,rfl⟩ := hv
    simp only [run,Measured.run,if_true,H.marginal,sub_self,abs_zero]
    exact mul_nonneg hb (sq_nonneg _)
  | gate U t ih =>
    intro L inst n H b hb v
    simpa only [run,Measured.run,H.gate,compute_norm] using ih hv cap H b hb (compute U v)
  | observe l t ih =>
    intro L inst n H b hb v
    simp only [run,Measured.run,←H.observe]
    rw [Finset.sum_comm]
    apply (Measured.diff_sum _ _).trans
    apply (Finset.sum_le_sum (fun o _ => ih o (hv o) (cap o) H b (hb o) (visible l v o))).trans_eq
    rw [←Finset.mul_sum,Measured.visible_total]
  | read P t ih =>
    intro L inst n H b hb v
    let u := fun i => applyPort P (H.act v i)
    let w := H.act (applyPort P v)
    have hu : ∑ i, ‖u i‖^2=‖v‖^2 := by simp only [u,applyPort,LinearIsometryEquiv.norm_map,H.total]
    have hw : ∑ i, ‖w i‖^2=‖v‖^2 := by simp only [w,H.total,applyPort,LinearIsometryEquiv.norm_map]
    have exch := (measured_ensemble pr (fun _ => t) u w ‖v‖ (norm_nonneg _) hu hw).trans
      (mul_le_mul_of_nonneg_right (H.swap_of P _ (query_record _ _ H.density P.write) v) (norm_nonneg v))
    have tail := ih hv cap H _ hb (applyPort P v)
    simp only [applyPort,LinearIsometryEquiv.norm_map] at tail
    exact (abs_sub_le ..).trans ((add_le_add exch tail).trans_eq (by ring))
  | decap r t ih =>
    intro L inst n H b hb v
    let J := H.push pr r cap.1
    let u := fun (o : (L × Option X) × Field p) => reply pr r o.2 (J.act v o.1)
    let w := fun (o : (L × Option X) × Field p) => J.act (reply pr r o.2 v) o.1
    have hu : ∑ o, ‖u o‖^2=‖v‖^2 := by
      rw [Fintype.sum_prod_type]
      simp only [u,reply_total,J.total]
    have hw : ∑ o, ‖w o‖^2=‖v‖^2 := by
      rw [Fintype.sum_prod_type,Finset.sum_comm]
      simp only [w,J.total,reply_total]
    have exch := (measured_ensemble pr (fun (o : (L × Option X) × Field p) => t o.2)
      u w ‖v‖ (norm_nonneg _) hu hw).trans
      (mul_le_mul_of_nonneg_right (J.swap_reply pr r cap.1 v) (norm_nonneg v))
    have tail := (Measured.diff_sum (fun k => ∑ i, Measured.run .real pr (t k) (J.act (reply pr r k v) i))
      (fun k => run pr true (t k) (reply pr r k v))).trans
      (Finset.sum_le_sum fun k _ => ih k (hv k) (cap.2 k) J _ (hb k) (reply pr r k v))
    rw [←Finset.mul_sum,reply_total] at tail
    have start : (∑ i, Measured.run .real pr (.decap r t) (H.act v i)) =
        ∑ o, Measured.run .real pr (t o.2) (u o) := by
      simp only [Measured.run,Fintype.sum_prod_type]
      rfl
    rw [←start,Fintype.sum_prod_type,Finset.sum_comm] at exch
    exact (abs_sub_le ..).trans ((add_le_add exch tail).trans_eq (by ring))

/-- Adaptive erasure with a cost charged only for records already present
on the current classical path. -/
theorem pathErase (pr : Ietf.Primitives) (ε : ℝ) (tree : Tree p X Z) (b : ℝ)
    (hb : recordBudget ε 0 tree b) (hv : visibleEnds tree) (cap : Measured.bounded pr ε tree)
    (v : Ket X (G2Answer p) Z) :
    |run pr true tree v - Measured.run .real pr tree v| ≤ b*‖v‖^2 := by
  rw [abs_sub_comm]
  simpa only [Fintype.sum_unique,History.empty] using history_erase pr ε tree hv cap History.empty b hb v


private theorem charge_read (ε : ℝ) {q n D : ℕ} {b : ℝ} (hq : 0 < q) (hn : n ≤ D)
    (hb : q * (4 * Real.sqrt (D*ε)) ≤ b) :
    ((q-1:ℕ):ℝ) * (4 * Real.sqrt (D*ε)) ≤ b - 4 * Real.sqrt (n*ε) := by
  have step : Real.sqrt (n*ε) ≤ Real.sqrt (D*ε) := by
    rw [Real.sqrt_mul (Nat.cast_nonneg _),Real.sqrt_mul (Nat.cast_nonneg _)]
    gcongr
  have eq : (q:ℝ) = ((q-1:ℕ):ℝ)+1 := by exact_mod_cast (by omega : q=(q-1)+1)
  rw [eq,add_mul,one_mul] at hb
  linarith

private theorem uniform_budget (ε : ℝ) (D : ℕ) (tree : Tree p X Z) (n q d : ℕ)
    (hq : queries tree q) (hd : Measured.budget tree d) (hn : n + d ≤ D) (b : ℝ)
    (hb : q * (4 * Real.sqrt (D*ε)) ≤ b) : recordBudget ε n tree b := by
  induction tree generalizing n q d b with
  | done E => exact le_trans (by positivity) hb
  | gate U t ih => exact ih n q d hq hd hn b hb
  | observe l t ih => exact fun o => ih o n q d (hq o) (hd o) hn b hb
  | read P t ih =>
    exact ih n (q-1) d hq.2 hd hn _ (charge_read ε hq.1 (by omega) hb)
  | decap r t ih =>
    have pos : 0 < d := hd.1
    exact fun k => ih k (n+1) (q-1) (d-1) (hq.2 k) (hd.2 k) (by omega) _
      ((charge_read ε hq.1 (show n+1 ≤ D by omega) hb).trans (sub_le_sub_left (min_le_left _ _) b))

/-- Every adaptive real-game extraction can be erased together at cost
4 q √(d ε). Here q includes each internal decapsulation read. -/
theorem batchErase (pr : Ietf.Primitives) (ε : ℝ) (tree : Tree p X Z) (q d : ℕ)
    (hq : queries tree q) (hd : Measured.budget tree d) (hv : visibleEnds tree)
    (cap : Measured.bounded pr ε tree) (v : Ket X (G2Answer p) Z) :
    |run pr true tree v - Measured.run .real pr tree v| ≤
      (q:ℝ)*(4 * Real.sqrt (d*ε))*‖v‖^2 :=
  pathErase pr ε tree _ (uniform_budget ε d tree 0 q d hq hd (by omega) _ le_rfl) hv cap v

/-- Count only explicit read ports. Internal decapsulation reads are
charged to the separate request budget. -/
def explicitReads : Tree p X Z → ℕ → Prop
  | .done _, _ => True
  | .gate _ t, q => explicitReads t q
  | .read _ t, q => 0 < q ∧ explicitReads t (q-1)
  | .observe _ t, q => ∀ o, explicitReads (t o) q
  | .decap _ t, q => ∀ k, explicitReads (t k) q

private theorem split_budget (ε : ℝ) (D : ℕ) (tree : Tree p X Z) (n q d : ℕ)
    (hq : explicitReads tree q) (hd : Measured.budget tree d) (hn : n + d ≤ D) (b : ℝ)
    (hb : q * (4 * Real.sqrt (D*ε)) + d * (4 * Real.sqrt 2 * Real.sqrt ε) ≤ b) :
    recordBudget ε n tree b := by
  induction tree generalizing n q d b with
  | done E => exact le_trans (by positivity) hb
  | gate U t ih => exact ih n q d hq hd hn b hb
  | observe l t ih => exact fun o => ih o n q d (hq o) (hd o) hn b hb
  | read P t ih =>
    apply ih n (q-1) d hq.2 hd hn
    have h := charge_read ε hq.1 (show n ≤ D by omega) (le_sub_iff_add_le.mpr hb)
    linarith
  | decap r t ih =>
    have pos : 0 < d := hd.1
    intro k
    apply ih k (n+1) q (d-1) (hq k) (hd.2 k) (by omega)
    apply le_trans _ (sub_le_sub_left (min_le_right _ _) b)
    have eq : (d:ℝ) = ((d-1:ℕ):ℝ)+1 := by exact_mod_cast (by omega : d=(d-1)+1)
    rw [eq,add_mul,one_mul] at hb
    linarith

/-- The real reply acts only on the current target fiber. Consequently
each internal read can be charged independently of the prefix length. -/
theorem sparseErase (pr : Ietf.Primitives) (ε : ℝ) (tree : Tree p X Z) (q d : ℕ)
    (hq : explicitReads tree q) (hd : Measured.budget tree d) (hv : visibleEnds tree)
    (cap : Measured.bounded pr ε tree) (v : Ket X (G2Answer p) Z) :
    |run pr true tree v - Measured.run .real pr tree v| ≤
      ((q:ℝ)*(4 * Real.sqrt (d*ε)) + d * (4 * Real.sqrt 2 * Real.sqrt ε))*‖v‖^2 :=
  pathErase pr ε tree _ (split_budget ε d tree 0 q d hq hd (by omega) _ le_rfl) hv cap v

end
end Frodo.Security.QuantumDecapInstrument.MeasNoRecord
