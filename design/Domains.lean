module

@[expose] public section

namespace EquanimityDomains

structure Id where
  artifact : String
  path : List Nat
  deriving DecidableEq

structure Identifier where
  occurrence : Id
  spelling : String
  symbol : Id
  space : Id
  scopes : Int → List Id

def Eligible (phase : Int) (ref b : Identifier) : Prop :=
  ref.symbol = b.symbol ∧ ref.space = b.space ∧
  ∀ s ∈ b.scopes phase, s ∈ ref.scopes phase

def Greatest (phase : Int) (env : List Identifier) (ref b : Identifier) : Prop :=
  b ∈ env ∧ Eligible phase ref b ∧
  ∀ c ∈ env, Eligible phase ref c → ∀ s ∈ c.scopes phase, s ∈ b.scopes phase

inductive Resolution (phase : Int) (env : List Identifier) (ref : Identifier) where
  | unbound (noneEligible : ∀ b ∈ env, ¬ Eligible phase ref b)
  | found (b : Identifier) (best : Greatest phase env ref b)
      (uniqueBest : ∀ c, Greatest phase env ref c → c.occurrence = b.occurrence)
  | ambiguous (someEligible : ∃ b ∈ env, Eligible phase ref b)
      (noUnique : ¬ ∃ b, Greatest phase env ref b ∧
        ∀ c, Greatest phase env ref c → c.occurrence = b.occurrence)

private def scopeId (n : Nat) : Id := ⟨"fixture", [n]⟩
private def ident (n : Nat) (ss : List Nat) : Identifier :=
  ⟨scopeId n, "x", scopeId 10, scopeId 11, fun _ => ss.map scopeId⟩

example : ¬ Greatest 0 [ident 1 [1,2,3], ident 2 [1,4]]
    (ident 0 [1,2,3,4]) (ident 1 [1,2,3]) := by
  intro h
  have bad := h.2.2 (ident 2 [1,4]) (by simp) (by
    simp [Eligible, ident, scopeId])
  have := bad (scopeId 4) (by decide)
  exact (by decide : scopeId 4 ∉ (ident 1 [1,2,3]).scopes 0) this

inductive Level (params : Nat) (Meta : Type) where
  | zero
  | succ (u : Level params Meta)
  | max (u v : Level params Meta)
  | imax (u v : Level params Meta)
  | param (index : Fin params)
  | levelHole (m : Meta)

structure GlobalDecl where
  name : Id
  levelBinders : List String
  distinctBinders : levelBinders.Nodup

inductive Term (params : Nat) (UM TM : Type) where
  | sort (u : Level params UM)
  | global (d : GlobalDecl) (actuals : Fin d.levelBinders.length → Level params UM)
  | var (index : Nat)
  | natLit (n : Nat)
  | app (f a : Term params UM TM)
  | lam (domain body : Term params UM TM)
  | pi (domain body : Term params UM TM)
  | hole (m : TM)

structure UniverseMeta where
  serial : Nat
structure TermMeta where
  serial : Nat

abbrev Intermediate (n : Nat) := Term n UniverseMeta TermMeta
abbrev KernelSyntax (n : Nat) := Term n Empty Empty

private def opaqueT : GlobalDecl := ⟨scopeId 99, ["l"], by decide⟩
private def appliedT (i : Fin 2) : KernelSyntax 2 :=
  .app (.global opaqueT (fun _ => .param i)) (.natLit 0)

-- An observation on syntax only. Kernel definitional equality is a separate judgment.
private def levelAtHead : KernelSyntax 2 → Option (Fin 2)
  | .app (.global d args) _ =>
    if h : 0 < d.levelBinders.length then
      match args ⟨0,h⟩ with
      | .param i => some i
      | _ => none
    else none
  | _ => none

example : appliedT 0 = appliedT 0 := rfl
example : appliedT 0 ≠ appliedT 1 := by
  intro h
  have bad : (some (0 : Fin 2)) = some 1 := congrArg levelAtHead h
  contradiction

inductive Goal (n : Nat) where
  | hasType (expected : KernelSyntax n)
  | defEqTo (other : KernelSyntax n)
  | wellFormed
structure Query (n : Nat) where
  locals : List (KernelSyntax n)
  subject : KernelSyntax n
  goal : Goal n
inductive Discharge where
  | staticAt (compilerOccurrence : Id)
  | guardedAt (runtimeOccurrence guard : Id)

structure Checked {n : Nat} (means : Query n → Discharge → Prop)
    (q : Query n) (atPoint : Discharge) : Prop where
  valid : means q atPoint

structure MetaSolution (n : Nat) (hasType : List (Intermediate n) →
    Intermediate n → Intermediate n → Prop) where
  hole : TermMeta
  locals : List (Intermediate n)
  expected : Intermediate n
  solution : Intermediate n
  valid : hasType locals solution expected

end EquanimityDomains
