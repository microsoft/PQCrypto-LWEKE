import SecurityProofs.Quantum.GHS5.Stability

/-! Group the private records of GHS Theorem 5 on each adaptive history.
The union of matching fibers controls an ordinary query. Only records for
the same salt can interfere with a challenger read. A private decryption
test acts on a single sparse fiber even with many prior records. -/
namespace Frodo.Security.GHS5.Tree
open QuantumDecapInstrument QuantumExtract QuantumPuncture QuantumDecapInstrument.Sequence
open QuantumDecapInstrument.Measured (visible)
open QuantumDecapInstrument.MeasNoRecord (applyPort packet packet_view packet_read packet_sub)
open private Measured.diff_sum from SecurityProofs.Quantum.ClassicalDecapTree
open private Measured.transfer from SecurityProofs.Quantum.ClassicalDecapCoupling
open private database_split from SecurityProofs.Quantum.ExtractDatabase
open private MarkedDB.view_table from SecurityProofs.Quantum.ExtractMarked
open private MeasNoRecord.init MeasNoRecord.init_norm MeasNoRecord.init_compress
  MeasNoRecord.read_init from SecurityProofs.Quantum.MeasuredQuerySwap
open private bundle bundle_weight ext_bundle fresh fresh_norm ext_fresh cutPort read_cut
  from SecurityProofs.Quantum.GHS5.Project
open private label_query_sq from SecurityProofs.Quantum.ExtractJointRecord
open scoped Classical
noncomputable section
set_option maxRecDepth 6000
set_option maxHeartbeats 420000
set_option synthInstance.maxSize 3000
set_option linter.unusedSectionVars false
variable {X Y Z I L : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]
  [Fintype I] [Fintype L] {J S : Type} [DecidableEq J] [DecidableEq S] {ε : ℝ} {bucket : X → S}

/-- A challenge spends one slot. Each decapsulation can only match
cells in its own bucket, typically those using its salt. -/
def Budget (bucket : X → S) (s : J → S) (ε : ℝ) : Tree X Y Z → Finset J → ℕ → ℕ → Prop
  | .done _, _, _, _ => True
  | .gate _ t, slots, q, d => Budget bucket s ε t slots q d
  | .read _ t, slots, q, d => 0 < q ∧ Budget bucket s ε t slots (q-1) d
  | .observe _ t, slots, q, d => ∀ i, Budget bucket s ε (t i) slots q d
  | .draw x _ t, slots, q, d =>
    ∃ j ∈ slots, bucket x = s j ∧ ∀ i, Budget bucket s ε (t i) (slots.erase j) q d
  | .decap r t, slots, q, d =>
    0 < d ∧ r.Small ε ∧ (∀ i, bucket i ≠ bucket r.x → r.S i = ∅) ∧
      ∀ i, Budget bucket s ε (t i) slots q (d-1)

theorem Budget.within {bucket : X → S} {s : J → S} {ε : ℝ} {t : Tree X Y Z}
    {slots : Finset J} {q d : ℕ} (cap : Budget bucket s ε t slots q d) :
    Within ε t (q + slots.card) d := by
  induction t generalizing slots q d with
  | done => trivial
  | gate _ _ ih => exact ih cap
  | read _ _ ih =>
    obtain ⟨pos,h⟩ := cap
    refine ⟨by omega, ?_⟩
    rw [show q + slots.card - 1 = q - 1 + slots.card by omega]
    exact ih h
  | observe _ _ ih => exact fun i => ih i (cap i)
  | draw _ _ _ ih =>
    obtain ⟨j,mem,_,next⟩ := cap
    have pos : 0 < slots.card := Finset.card_pos.mpr ⟨j,mem⟩
    refine ⟨by omega, fun i => ?_⟩
    have h := ih i (next i)
    rw [Finset.card_erase_of_mem mem,show q + (slots.card-1) = q + slots.card - 1 by omega] at h
    exact h
  | decap _ _ ih => exact ⟨cap.1,cap.2.1,fun i => ih i (cap.2.2.2 i)⟩

/-- A record is a function of the compressed database. Its projection
acts only there, and can be extended by one new target at a time. -/
private structure Pending (bucket : X → S) (Y L : Type) [Fintype Y] [Nonempty Y] [Fintype L]
    (ε : ℝ) where
  count : S → ℕ
  label : DB X Y → L
  act : {Z : Type} → [Fintype Z] → Ket X Y Z → L → Ket X Y Z
  density : ∀ b : Block X Y, (changedValues (fun o => label (table b o))).card /
    (Fintype.card Y:ℝ) ≤ count (bucket b.1) * ε
  mask : ∀ {Z : Type} [Fintype Z] (v : Ket X Y Z) l db z,
    compress (act v l) db z = if label db = l then compress v db z else 0
  total : ∀ {Z : Type} [Fintype Z] (v : Ket X Y Z), ∑ l, ‖act v l‖^2 = ‖v‖^2
  marginal : ∀ {Z : Type} [Fintype Z] (v : Ket X Y Z) (V : Finset Z),
    ∑ l, QROM.acceptMass (V ×ˢ Finset.univ) (act v l) = QROM.acceptMass (V ×ˢ Finset.univ) v
  gate : ∀ {Z : Type} [Fintype Z] (v : Ket X Y Z) (U : Unitary Z) l,
    act (compute U v) l = compute U (act v l)
  observe : ∀ {Z : Type} [Fintype Z] (v : Ket X Y Z) (f : Z → Z) o l,
    act (visible f v o) l = visible f (act v l) o
  put : ∀ {Z I : Type} [Fintype Z] [Fintype I] (v : Ket X Y Z) (k : I) l,
    act (fresh k v) l = fresh k (act v l)
  collect : ∀ {Z I : Type} [Fintype Z] [Fintype I] (w : I → Ket X Y Z) l,
    act (bundle w) l = bundle (fun k => act (w k) l)

private def Pending.empty : Pending bucket Y Unit ε where
  count := fun _ => 0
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

private def Pending.push (H : Pending bucket Y L ε) (r : Request X Y) (small : r.Small ε)
    (away : ∀ x, bucket x ≠ bucket r.x → r.S x = ∅) :
    Pending bucket Y (L × Option X) ε where
  count := fun a => H.count a + if a = bucket r.x then 1 else 0
  label := fun db => (H.label db,extraction r.S db)
  act := fun v a => extPart r.S (H.act v a.1) a.2
  density := by
    intro b
    let old := changedValues (fun o => H.label (table b o))
    let new := changedValues (fun o => (H.label (table b o),extraction r.S (table b o)))
    have sub : new ⊆ old ∪ r.S b.1 := by
      intro y hy
      by_contra miss
      rw [Finset.mem_union,not_or] at miss
      apply (mem_changedValues _ _).mp hy
      have same : H.label (table b (some y)) = H.label (table b none) :=
        by_contra fun ne => miss.1 ((mem_changedValues _ _).mpr ne)
      simp only [Prod.mk.injEq,same,true_and]
      rw [database_split,database_split]
      simp [inFiber,miss.2]
    have count : (new.card:ℝ) ≤ (old.card:ℝ) + (r.S b.1).card :=
      by exact_mod_cast (Finset.card_le_card sub).trans (Finset.card_union_le _ _)
    apply (div_le_div_of_nonneg_right count (Nat.cast_nonneg _)).trans
    rw [add_div,Nat.cast_add,add_mul]
    apply add_le_add (H.density b)
    by_cases h : bucket b.1 = bucket r.x
    · simpa only [if_pos h,Nat.cast_one,one_mul] using small b.1
    · simp [away _ h,h]
  mask := by
    rintro Z inst v ⟨l,x⟩ db z
    simp only [ext_mask,recordBranch,H.mask,Prod.mk.injEq]
    split_ifs <;> simp_all
  total := by intros; simp only [Fintype.sum_prod_type,ext_total,H.total]
  marginal := by intros; simp only [Fintype.sum_prod_type,ext_mass,H.marginal]
  gate := by intros; rw [H.gate,ext_gate]
  observe := by intros; rw [H.observe,ext_visible]
  put := by intros; rw [H.put,ext_fresh]
  collect := by intros; rw [H.collect,ext_bundle]

private theorem Pending.route (H : Pending bucket Y L ε) (a : Z → X) (v : Ket X Y Z) (l : L) :
    packet a (MeasNoRecord.init (H.act v l)) =
      recordProjection H.label l (packet a (MeasNoRecord.init v)) := by
  ext b ⟨z,t,e⟩ o
  cases e
  have view (w : Ket X Y Z) :
      packet a (MeasNoRecord.init w) b (z,t,()) o =
        if a z=b.1 then if t=none then compress w (table b o) z else 0 else 0 := by
    simpa only [MarkedDB.view_table,MeasNoRecord.init_compress] using
      packet_view a (MeasNoRecord.init w) (table b o) b.1 z t
  change _ = if H.label (table b o)=l then packet a (MeasNoRecord.init v) b (z,t,()) o else 0
  rw [view,view,H.mask]
  split_ifs <;> rfl

private theorem Pending.swap_of (H : Pending bucket Y L ε) (P : Port X Y Z) (c : ℝ)
    (v : Ket X Y Z)
    (cost : let w := packet P.address (MeasNoRecord.init v)
            Real.sqrt (∑ l, ‖readRO P.write (recordProjection H.label l w) -
              recordProjection H.label l (readRO P.write w)‖^2) ≤ c * ‖w‖) :
    Real.sqrt (∑ l, ‖applyPort P (H.act v l) - H.act (applyPort P v) l‖^2) ≤ c * ‖v‖ := by
  have inner (w : Ket X Y Z) :
      readRO P.write (packet P.address (MeasNoRecord.init w)) =
        packet P.address (MeasNoRecord.init (applyPort P w)) := by
    rw [←packet_read,MeasNoRecord.read_init]
  have sub (u w : Ket X Y Z) :
      MeasNoRecord.init u - MeasNoRecord.init w = MeasNoRecord.init (u-w) := by
    funext t
    by_cases h : t=none <;> simp [MeasNoRecord.init,h]
  simp only [←H.route,inner,←packet_sub,sub,MeasNoRecord.init_norm] at cost
  exact cost

private theorem Pending.read (H : Pending bucket Y L ε) (P : Port X Y Z)
    (D : ℕ) (room : ∀ a, H.count a ≤ D) (v : Ket X Y Z) :
    Real.sqrt (∑ l, ‖applyPort P (H.act v l) - H.act (applyPort P v) l‖^2) ≤
      4 * Real.sqrt (D*ε) * ‖v‖ := by
  by_cases h : 0 ≤ ε
  · apply H.swap_of
    refine query_record H.label _ ?_ P.write (packet P.address (MeasNoRecord.init v))
    intro b
    exact (H.density b).trans (mul_le_mul_of_nonneg_right
      (Nat.cast_le.mpr (room _)) h)
  · have eq : ∀ b : Block X Y, (changedValues (fun o => H.label (table b o))).card /
        (Fintype.card Y:ℝ) ≤ 0 := by
      intro b
      exact (H.density b).trans (mul_nonpos_of_nonneg_of_nonpos (Nat.cast_nonneg _) (le_of_not_ge h))
    rw [Real.sqrt_eq_zero_of_nonpos (mul_nonpos_of_nonneg_of_nonpos (Nat.cast_nonneg D) (le_of_not_ge h))]
    apply H.swap_of
    simpa using query_record _ 0 eq P.write (packet P.address (MeasNoRecord.init v))

/-- The active blocks of a classical read have a single fixed address.
They use only the density accumulated at its particular salt. -/
private theorem Pending.fixed_read (H : Pending bucket Y L ε) (P : Port X Y Z)
    (x : X) (fixed : ∀ z, P.address z = x) (v : Ket X Y Z) :
    Real.sqrt (∑ l, ‖applyPort P (H.act v l) - H.act (applyPort P v) l‖^2) ≤
      4 * Real.sqrt (H.count (bucket x)*ε) * ‖v‖ := by
  apply H.swap_of
  intro w
  apply Real.sqrt_le_iff.mpr
  refine ⟨by positivity, ?_⟩
  rw [mul_pow]
  simp_rw [PiLp.norm_sq_eq_of_L2 (fun _ : Block X Y => Joint Y (Registers Z (Option X) Unit))]
  rw [Finset.sum_comm, Finset.mul_sum]
  apply Finset.sum_le_sum
  intro b _
  let ans := fun o : Option Y => writeAnswer (E:=Option X) (W:=Unit) (o.elim (Equiv.refl Z) P.write)
  apply (label_query_sq (fun o => H.label (table b o)) ans (w b)).trans
  by_cases eq : x = b.1
  · rw [eq]
    have bound := H.density b
    have pos : 0 ≤ H.count (bucket b.1) * ε := le_trans (by positivity) bound
    apply mul_le_mul_of_nonneg_right _ (sq_nonneg _)
    rw [mul_pow,Real.sq_sqrt pos]
    norm_num
    exact bound
  · have zero : w b = 0 := by
      ext ⟨z,t,e⟩ o
      cases e
      simpa only [MarkedDB.view_table, fixed, if_neg eq] using!
        packet_view P.address (MeasNoRecord.init v) (table b o) b.1 z t
    simp [zero]

private theorem Pending.swap_cut (H : Pending bucket Y L ε) (x : X) (f : Option Y → I)
    (v : Ket X Y Z) (c : ℝ)
    (swap : let P := cutPort (Z:=Z) x f
            let u := fresh (f none) v
            Real.sqrt (∑ l, ‖applyPort P (H.act u l) - H.act (applyPort P u) l‖^2) ≤ c*‖u‖) :
    Real.sqrt (∑ o : L × I, ‖cut x f (H.act v o.1) o.2 - H.act (cut x f v o.2) o.1‖^2) ≤
      c*‖v‖ := by
  have eq (u w : I → Ket X Y Z) : bundle u - bundle w = bundle (u-w) := rfl
  simpa only [H.put,read_cut,H.collect,fresh_norm,eq,bundle_weight,Pi.sub_apply,
    Fintype.sum_prod_type] using swap

private theorem Pending.draw (H : Pending bucket Y L ε) (x : X) (f : Option Y → I) (v : Ket X Y Z) :
    Real.sqrt (∑ o : L × I, ‖cut x f (H.act v o.1) o.2 - H.act (cut x f v o.2) o.1‖^2) ≤
      4 * H.count (bucket x) * Real.sqrt ε * ‖v‖ := by
  apply (H.swap_cut x f v (4 * Real.sqrt (H.count (bucket x)*ε))
    (H.fixed_read (cutPort x f) x (fun _ => rfl) (fresh (f none) v))).trans
  rw [Real.sqrt_mul (Nat.cast_nonneg _),←mul_assoc]
  have bound (n : ℕ) : Real.sqrt n ≤ n := by
    apply Real.sqrt_le_iff.mpr
    refine ⟨by positivity,?_⟩
    cases n with
    | zero => norm_num
    | succ n =>
      push_cast
      nlinarith [Nat.cast_nonneg (α:=ℝ) n, sq_nonneg (n:ℝ)]
  gcongr
  exact bound _

private theorem Pending.test (H : Pending bucket Y L ε) (r : Request X Y) (small : r.Small ε)
    (v : Ket X Y Z) :
    Real.sqrt (∑ o : L × Bool,
      ‖cut r.x r.pred (H.act v o.1) o.2 - H.act (cut r.x r.pred v o.2) o.1‖^2) ≤
        sharpScale ε * ‖v‖ := by
  let P := cutPort (Z:=Z) r.x r.pred
  have miss (y) (hy : y ∉ r.S r.x) : P.write y = Equiv.refl _ := by
    have eq : r.pred (some y) = r.pred none := by simp [Request.pred,inFiber,hy]
    ext z <;> simp [P,cutPort,eq]
  exact H.swap_cut r.x r.pred v _ (H.swap_of P _ _
    (sparse_query_record H.label (r.S r.x) ε (small _) P.write miss _))

private theorem joint_cross (t : I → Tree X Y Z) (u w : I → Ket X Y Z) (n s : ℝ)
    (hn : 0 ≤ n) (hs : 0 ≤ s) (hu : ∑ i, ‖u i‖^2 = n^2) (hw : ∑ i, ‖w i‖^2 = n^2)
    (bound : Real.sqrt (∑ i, ‖u i - w i‖^2) ≤ s*n) :
    |(∑ i, recorded (t i) (u i)) - ∑ i, recorded (t i) (w i)| ≤ 2*s*n^2 := by
  have h := (Real.sqrt_le_iff.mp bound).2
  exact (Measured.transfer u w _ _ n n (s*n) hn hn (mul_nonneg hs hn) hu hw h
    (fun i => (stable (t i)).1.change (u i) (w i))).trans_eq (by ring)

/-- The result of a classical read can affect the continuation, while
all the pending extraction labels are hidden from that continuation. -/
private theorem Pending.cross_cut (H : Pending bucket Y L ε) (x : X) (f : Option Y → I)
    (t : I → Tree X Y Z) (v : Ket X Y Z) (c b : ℝ) (hc : 0 ≤ c)
    (swap : Real.sqrt (∑ o : L × I,
      ‖cut x f (H.act v o.1) o.2 - H.act (cut x f v o.2) o.1‖^2) ≤ c*‖v‖)
    (tail : ∀ i w, |(∑ j, recorded (t i) (H.act w j)) - real (t i) w| ≤ b * ‖w‖^2) :
    |(∑ j, ∑ i, recorded (t i) (cut x f (H.act v j) i)) -
      ∑ i, real (t i) (cut x f v i)| ≤ (2*c+b)*‖v‖^2 := by
  let u := fun o : L × I => cut x f (H.act v o.1) o.2
  let w := fun o : L × I => H.act (cut x f v o.2) o.1
  have hu : ∑ o, ‖u o‖^2 = ‖v‖^2 := by
    simp only [u,Fintype.sum_prod_type,cut_total,H.total]
  have hw : ∑ o, ‖w o‖^2 = ‖v‖^2 := by
    rw [Fintype.sum_prod_type,Finset.sum_comm]
    simp only [w,H.total,cut_total]
  have step := joint_cross (fun o : L × I => t o.2) u w ‖v‖ c (norm_nonneg _) hc hu hw swap
  simp only [u,w,Fintype.sum_prod_type] at step
  rw [Finset.sum_comm (f := fun j i => recorded (t i) (H.act (cut x f v i) j))] at step
  have rest := (Measured.diff_sum (fun i => ∑ j, recorded (t i) (H.act (cut x f v i) j))
    (fun i => real (t i) (cut x f v i))).trans
      (Finset.sum_le_sum fun i _ => tail i (cut x f v i))
  rw [←Finset.mul_sum,cut_total] at rest
  rw [add_mul]
  exact (abs_sub_le ..).trans (add_le_add step rest)

/-- Each pending record pays once for every remaining challenge slot at
its salt. The total payment for a new record is bounded by the peak. -/
private def Pending.fees (H : Pending bucket Y L ε) (s : J → S) (slots : Finset J) : ℝ :=
  ∑ j ∈ slots, (H.count (s j) : ℝ)

private theorem Pending.add_fees (H : Pending bucket Y L ε) (s : J → S) (slots : Finset J)
    (T : ℕ) (occ : ∀ a, (slots.filter fun j => s j = a).card ≤ T)
    (r : Request X Y) (small : r.Small ε)
    (away : ∀ x, bucket x ≠ bucket r.x → r.S x = ∅) :
    (H.push r small away).fees s slots ≤ H.fees s slots + T := by
  simp only [fees,push,Nat.cast_add,Finset.sum_add_distrib]
  apply add_le_add le_rfl
  have flag (j : J) : ((if s j = bucket r.x then 1 else 0 : ℕ):ℝ) =
      if s j = bucket r.x then 1 else 0 := by split <;> simp
  simp only [flag,←Finset.sum_filter,Finset.sum_const,nsmul_eq_mul,mul_one]
  exact Nat.cast_le.mpr (occ _)

private theorem Pending.consume (H : Pending bucket Y L ε) (s : J → S) (slots : Finset J)
    (j : J) (mem : j ∈ slots) :
    H.fees s slots = H.count (s j) + H.fees s (slots.erase j) :=
  (Finset.add_sum_erase slots (fun j => (H.count (s j):ℝ)) mem).symm

private theorem joint_history (bucket : X → S) (s : J → S) (ε : ℝ) (t : Tree X Y Z)
    (D T : ℕ) (slots : Finset J) (q d : ℕ) (cap : Budget bucket s ε t slots q d)
    (occ : ∀ a, (slots.filter fun j => s j = a).card ≤ T) :
    ∀ {L : Type} [Fintype L] (H : Pending bucket Y L ε)
      (_ : ∀ a, H.count a + d ≤ D) (v : Ket X Y Z),
    |(∑ i, recorded t (H.act v i)) - real t v| ≤
      ((q:ℝ) * (8 * Real.sqrt (D*ε)) + d * (8*T*Real.sqrt ε + 2*sharpScale ε)
       + H.fees s slots * (8 * Real.sqrt ε)) * ‖v‖^2 := by
  induction t generalizing slots q d with
  | done E =>
    intro L inst H room v
    simp only [recorded,real,H.marginal,sub_self,abs_zero]
    unfold Pending.fees sharpScale
    positivity
  | gate U t ih =>
    intro L inst H room v
    simpa only [real,recorded,H.gate,compute_norm] using
      ih slots q d cap occ H room (compute U v)
  | observe f t ih =>
    intro L inst H room v
    simp only [real,recorded,←H.observe]
    rw [Finset.sum_comm]
    apply (Measured.diff_sum _ _).trans
    apply (Finset.sum_le_sum fun i _ =>
      ih i slots q d (cap i) occ H room (visible f v i)).trans_eq
    rw [←Finset.mul_sum,Measured.visible_total]
  | read P t ih =>
    intro L inst H room v
    let u := fun i => applyPort P (H.act v i)
    let w := H.act (applyPort P v)
    have hu : ∑ i, ‖u i‖^2 = ‖v‖^2 := by
      simp only [u,applyPort,LinearIsometryEquiv.norm_map,H.total]
    have hw : ∑ i, ‖w i‖^2 = ‖v‖^2 := by
      simp only [w,H.total,applyPort,LinearIsometryEquiv.norm_map]
    have swap := H.read P D (fun a => (Nat.le_add_right ..).trans (room a)) v
    have step := joint_cross (fun _ => t) u w ‖v‖ (4 * Real.sqrt (D*ε)) (norm_nonneg _) (by positivity) hu hw swap
    have rest := ih slots (q-1) d cap.2 occ H room (applyPort P v)
    simp only [applyPort,LinearIsometryEquiv.norm_map,Nat.cast_sub cap.1,Nat.cast_one] at rest
    exact (abs_sub_le ..).trans ((add_le_add step rest).trans_eq (by ring))
  | draw x z t ih =>
    intro L inst H room v
    obtain ⟨j,mem,eq,next⟩ := cap
    have fewer (a : S) : ((slots.erase j).filter fun k => s k = a).card ≤ T := by
      rw [Finset.filter_erase]
      exact (Finset.card_le_card (Finset.erase_subset ..)).trans (occ _)
    have cross := H.cross_cut x (fun o => o.getD z) t v
      (4 * H.count (bucket x) * Real.sqrt ε) _ (by positivity) (H.draw ..)
      (fun y => ih y _ q d (next y) fewer H room)
    apply cross.trans_eq
    rw [H.consume s slots j mem,eq]
    ring
  | decap r t ih =>
    intro L inst H room v
    obtain ⟨pos,small,away,next⟩ := cap
    let K := H.push r small away
    have room' (a : S) : K.count a + (d-1) ≤ D := by
      have h := room a
      dsimp only [K,Pending.push]
      split <;> omega
    have cross := K.cross_cut r.x r.pred (fun b => t (r.answer b)) v
      (sharpScale ε) _ (by positivity) (K.test r small v)
      (fun b => ih (r.answer b) slots q (d-1) (next _) occ K room')
    rw [Fintype.sum_prod_type] at cross
    simp only [real,recorded]
    apply cross.trans
    apply mul_le_mul_of_nonneg_right _ (sq_nonneg _)
    have extra : K.fees s slots * (8*Real.sqrt ε) ≤ (H.fees s slots + T) * (8*Real.sqrt ε) :=
      mul_le_mul_of_nonneg_right (H.add_fees s slots T occ r small away) (by positivity)
    rw [Nat.cast_sub pos,Nat.cast_one]
    linarith only [extra]

/-- Joint extraction for adaptive GHS decapsulation. Public query cost
is proportional to the square root of the decapsulation budget. The
challenger pays per matching salt, and each secret check pays only for
its own fiber. -/
theorem joint_erase (bucket : X → S) (s : J → S) (ε : ℝ) (t : Tree X Y Z)
    (slots : Finset J) (q d T : ℕ) (cap : Budget bucket s ε t slots q d)
    (occ : ∀ a, (slots.filter fun j => s j = a).card ≤ T) (v : Ket X Y Z) :
    |real t v - recorded t v| ≤
      ((q:ℝ) * (8 * Real.sqrt (d*ε)) + d * (8*T*Real.sqrt ε + 2*sharpScale ε)) * ‖v‖^2 := by
  rw [abs_sub_comm]
  simpa only [Fintype.sum_unique,Pending.fees,Pending.empty,Nat.cast_zero,Finset.sum_const_zero,
    zero_mul,add_zero] using
    joint_history bucket s ε t d T slots q d cap occ Pending.empty (by simp [Pending.empty]) v

end
end Frodo.Security.GHS5.Tree
