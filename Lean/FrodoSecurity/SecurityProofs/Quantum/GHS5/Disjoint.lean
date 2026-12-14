import SecurityProofs.Quantum.GHS5.Project

/-! Exact commutation of extraction with an ordinary read at an address
that cannot match the requested ciphertext, for example a distinct salt. -/
namespace Frodo.Security.GHS5
open QuantumDecapInstrument QuantumExtract QuantumDecapInstrument.Sequence
open scoped Classical
noncomputable section
set_option linter.unusedSectionVars false
variable {X Y Z : Type} [LinearOrder X] [Fintype X] [Fintype Y] [Nonempty Y] [Fintype Z]

open private Spectral.select Spectral.mask_rest Spectral.erase_order
  from SecurityProofs.Quantum.ExtractSpectral

private theorem record_away (S : X → Finset Y) (x : X) (off : S x = ∅)
    (t : Option X) (v : Amplitudes X Y Z) :
    switch x (recordBranch (fun _ => S) v t) =
      recordBranch (fun _ => S) (switch x v) t := by
  have stable (d : X → Option Y) (o : Option Y) :
      extraction S (Function.update d x o) = extraction S d := by
    unfold extraction
    apply congrArg first
    ext j
    erw [Finset.mem_filter, Finset.mem_filter]
    by_cases e : j = x
    · subst j
      cases e' : d x <;> cases o <;> simp [inFiber,off,e']
    · simp [Function.update_of_ne e]
  funext d z
  by_cases e : extraction S d = t <;> simp [switch,recordBranch,stable,e]

/-- The two changes of basis on x cancel because the extraction predicate
is independent of the value stored there. All other cells commute with the read. -/
theorem ext_cut_away {I : Type} [Fintype I] (S : X → Finset Y)
    (x : X) (off : S x = ∅) (f : Option Y → I) (v : Ket X Y Z)
    (t : Option X) (k : I) :
    cut x f (extPart S v t) k = extPart S (cut x f v k) t := by
  let xs := (Finset.univ : Finset X).toList
  have nd : xs.Nodup := Finset.nodup_toList _
  let P := fun o => decide (f o = k)
  have fact (w : Ket X Y Z) :
      amplitude (extPart S w t) = basisChange (xs.erase x)
        (recordBranch (fun _ => S) (basisChange (xs.erase x) (amplitude w)) t) := by
    change basisChange xs (recordBranch (fun _ => S) (basisChange xs (amplitude w)) t) = _
    rw [Spectral.erase_order xs x (by simp [xs]),record_away S x off,
      Spectral.erase_order xs x (by simp [xs]) (amplitude w),basisChange_switch,switch_twice]
  have sel (w : Ket X Y Z) : amplitude (cut x f w k) = Spectral.select x P (amplitude w) := by
    funext d z
    simp [Spectral.select,P,amplitude,cut]
  have eq : amplitude (cut x f (extPart S v t) k) = amplitude (extPart S (cut x f v k) t) := by
    rw [sel,fact,fact,sel,Spectral.mask_rest _ _ nd.not_mem_erase,
      ← Spectral.mask_rest _ _ nd.not_mem_erase P (amplitude v)]
    apply congrArg (basisChange (xs.erase x))
    funext d z
    by_cases e : extraction S d = t <;> simp [Spectral.select,recordBranch,e]
  ext ⟨z,d⟩
  exact congrFun (congrFun eq d) z

end
end Frodo.Security.GHS5
