module

@[expose] public section

namespace Equanimity

/-- Semantic adapters supply this relation from a projected AYXG model.
    This file neither enumerates successors nor implements UTEM or WRUH. -/
structure GuardedRun (Request Raw Guard : Type) where
  completed : Request → Raw → Guard → Raw → Prop

/-- A valuation assigns each symbolic variable a value of its declared sort. -/
structure Signature where
  Ty : Type
  Value : Ty → Type
  Var : Ty → Type

abbrev Valuation (s : Signature) := (i : s.Ty) → s.Var i → s.Value i

structure Boundary (A Raw B : Type) where
  enter : A → Raw → Prop
  leave : Raw → B → Prop

def repack {Q S G A B : Type} (run : GuardedRun Q S G) (b : Boundary A S B)
    (q : Q) (x : A) (entry : S) (g : G) (y : B) : Prop :=
  b.enter x entry ∧ ∃ finish, run.completed q entry g finish ∧ b.leave finish y

/-- The specification is independent of the chosen raw representative. -/
structure Realizes {Q S G A B : Type} (run : GuardedRun Q S G)
    (b : Boundary A S B) (admits : A → Prop) (spec : Q → A → G → B → Prop) : Prop where
  entries : ∀ x, admits x → ∃ s, b.enter x s
  covers : ∀ q x s g t, admits x → b.enter x s → run.completed q s g t →
    ∃ y, b.leave t y
  exactAt : ∀ q x s g y, admits x → b.enter x s →
    (repack run b q x s g y ↔ spec q x g y)

/-- Relational evaluation allows non-injective symbolic representations.
    The exact symbolic endpoint stays fixed on both sides. -/
structure Evaluation (V G S B T D : Type) where
  holds : V → G → Prop
  raw : V → S → T
  result : V → B → D
  read : T → D → Prop

def Commutes {V G S B T D A : Type} (e : Evaluation V G S B T D)
    (b : Boundary A S B) : Prop :=
  ∀ v g t d, e.holds v g →
    ((∃ y, b.leave t y ∧ e.result v y = d) ↔ e.read (e.raw v t) d)

theorem repack_eval {V G S B T D A Q : Type} (e : Evaluation V G S B T D)
    (run : GuardedRun Q S G) (b : Boundary A S B) (law : Commutes e b)
    (q : Q) (x : A) (s : S) (g : G) (v : V) (d : D) (hg : e.holds v g) :
    (∃ y, repack run b q x s g y ∧ e.result v y = d) ↔
    (b.enter x s ∧ ∃ t, run.completed q s g t ∧ e.read (e.raw v t) d) := by
  constructor
  · rintro ⟨y, ⟨he, t, hr, hb⟩, hd⟩
    exact ⟨he, t, hr, (law v g t d hg).mp ⟨y, hb, hd⟩⟩
  · rintro ⟨he, t, hr, hd⟩
    obtain ⟨y, hb, hy⟩ := (law v g t d hg).mpr hd
    exact ⟨y, ⟨he, t, hr, hb⟩, hy⟩

/-- X is pulled back along the supplied successor update u. -/
def splitCut {V S : Type} (g : V → Prop) (u : V → S) (X : S → Prop) :=
  ((fun v => g v ∧ X (u v)), (fun v => g v ∧ ¬ X (u v)))

theorem cut_partition {V S : Type} (g : V → Prop) (u : V → S)
    (X : S → Prop) (v : V) :
    ((splitCut g u X).1 v ∨ (splitCut g u X).2 v) ↔ g v := by
  change ((g v ∧ X (u v)) ∨ (g v ∧ ¬ X (u v))) ↔ g v
  constructor
  · intro h
    exact h.elim And.left And.left
  · intro h
    by_cases hx : X (u v)
    · exact Or.inl ⟨h, hx⟩
    · exact Or.inr ⟨h, hx⟩

/-- A predicate on finite observed AYXG paths. List entries are states after
    atomic edges. A nested completion only stops q when exits q holds. -/
inductive FirstExit {Q S : Type} (edge : S → S → Prop) (exits : Q → S → Prop)
    (q : Q) : S → List S → S → Prop where
  | here {s} : exits q s → FirstExit edge exits q s [] s
  | later {s t z rest} : ¬ exits q s → edge s t →
      FirstExit edge exits q t rest z → FirstExit edge exits q s (t :: rest) z

inductive SearchReport (Completed : Type) where
  | witnessed (value : Completed)
  | unknown (budget : Nat)

def Silent {S O : Type} (retain : S → O) (start : S) (after : List S) : Prop :=
  ∀ s ∈ after, retain s = retain start

example : ¬ Silent (fun n : Nat => n) 0 [1, 0] := by
  intro h
  have bad := h 1 (by simp)
  cases bad

structure Location where
  artifact : String
  edgeIndex : Nat
  expressionPath : List Nat

/-- An expression occurrence is inspected on an existing atomic edge.
    Its interpretation has no intermediate successor. -/
structure EdgeObservation (S O : Type) (edge : S → S → Prop) where
  origin : Location
  before : S
  after : S
  atomic : edge before after
  observe : O
  denotes : Location → S → S → O → Prop
  justified : denotes origin before after observe

structure Family where
  Key : Type
  Input : Key → Type
  Output : Key → Type

inductive Control (ports resumes : Family) (Answer : Type) where
  | done (a : Answer)
  | call (p : ports.Key) (x : ports.Input p) (k : resumes.Key)
      (pass : ports.Output p → resumes.Input k)
  | transfer (nextActivation : resumes.Key) (stateMapResult : resumes.Input nextActivation)

/-- AYXG permits general control. A Unit projection must realize typed
    control using its environment and supply a simulation at the chosen cut. -/
structure ControlEncoding (C Env : Type) (advance : C → C → Prop)
    (projected : (Unit × Env) → (Unit × Env) → Prop) where
  represents : C → Env → Prop
  total : ∀ c, ∃ e, represents c e
  corresponds : ∀ c e d, represents c e →
    (advance c d ↔ ∃ f, projected ((), e) ((), f) ∧ represents d f)

inductive Outcome (A : Type) (Diagnostic : Type := String) where
  | ok (a : A)
  | reject (reason : Diagnostic)
  | trap (reason : Diagnostic)

structure Frame (W E A : Type) (Diagnostic : Type := String) where
  outcome : Outcome A Diagnostic
  world : W
  events : List E

/-- The wire receives the original input too (e.g. the guest state retained
    across decode). The second port observes the first port's post-world. -/
def connected {V A B I C W E D : Type}
    (first : V → A → W → Frame W E B D → Prop)
    (wire : A → B → I) (second : V → I → W → Frame W E C D → Prop)
    (v : V) (a : A) (w : W) (out : Frame W E C D) : Prop :=
  ∃ mid, first v a w mid ∧
    match mid.outcome with
    | .reject why => out = ⟨.reject why, mid.world, mid.events⟩
    | .trap why => out = ⟨.trap why, mid.world, mid.events⟩
    | .ok b => ∃ last, second v (wire a b) mid.world last ∧
        out = ⟨last.outcome, last.world, mid.events ++ last.events⟩

/-- V can index both valuation and the observed guard. O includes the entire
    retained trace, result/effects and typed continuation when exposed. -/
def Agreement {V A O : Type} (admit : A → Prop) (left right : V → A → O → Prop) :=
  ∀ v a o, admit a → (left v a o ↔ right v a o)

theorem substituteView {V A O Z : Type} {admit : A → Prop} {l r : V → A → O → Prop}
    (h : Agreement admit l r) (resume : O → Z → Prop) (v : V) (a : A)
    (ha : admit a) (z : Z) :
    (∃ o, l v a o ∧ resume o z) ↔ (∃ o, r v a o ∧ resume o z) := by
  constructor
  · rintro ⟨o, ho, hz⟩
    exact ⟨o, (h v a o ha).mp ho, hz⟩
  · rintro ⟨o, ho, hz⟩
    exact ⟨o, (h v a o ha).mpr ho, hz⟩

def FusedLaw {V A B I C W E D : Type} (admit : A → W → Prop)
    (first : V → A → W → Frame W E B D → Prop) (wire : A → B → I)
    (second : V → I → W → Frame W E C D → Prop)
    (fused : V → A → W → Frame W E C D → Prop) : Prop :=
  ∀ v a w out, admit a w → (fused v a w out ↔ connected first wire second v a w out)

structure Source where
  artifact : String
  bytes : ByteArray

structure Span (src : Source) where
  lo : Nat
  hi : Nat
  ordered : lo ≤ hi
  bounded : hi ≤ src.bytes.size

structure Grammar where
  dialect : String
  Rule : Type
  entryRule : Rule

inductive Tree (g : Grammar) (src : Source) where
  | token (origin : Span src)
  | form (rule : g.Rule) (children : List (Tree g src))

structure Code where
  format : String
  words : Array UInt32

structure OpAt (c : Code) (site : Fin c.words.size) where
  opcode : Nat
  operands : List Nat
  companions : List (Fin c.words.size)

structure Guest (c : Code) where
  cursor : Option (Fin c.words.size)
  registers : List UInt64

structure Abi where
  interfaceName : String
  Op : Type
  Args : Op → Type
  Reply : Op → Type

inductive AbiEvent (api : Abi) where
  | request (invocation : Nat) (op : api.Op) (args : api.Args op)
  | reply (invocation : Nat) (op : api.Op) (answer : api.Reply op)

/-- A lineage record can exist without a semantic proof. Registering a role
    additionally requires its model-supplied specification at every entry. -/
structure Lineage where
  occurrence : Location
  derivedFrom : List Location

structure Role {Q S G A B : Type} (run : GuardedRun Q S G) (admits : A → Prop)
    (spec : Q → A → G → B → Prop) where
  lineage : Lineage
  boundary : Boundary A S B
  realizes : Realizes run boundary admits spec

/-- Dependent endpoint specifications anchor parse in a grammar derivation
    and decode in a mode-specific encoding relation at a particular site. -/
structure LanguageContracts (Mode : Type) where
  derives : (g : Grammar) → (src : Source) → Tree g src → Prop
  decodes : (c : Code) → (s : Fin c.words.size) → Mode → OpAt c s → Prop
  transitions : (c : Code) → (s : Fin c.words.size) → OpAt c s → Guest c → Guest c → Prop

def OneGuestStep {M : Type} (model : LanguageContracts M) (c : Code)
    (s : Fin c.words.size) (op : OpAt c s) (pre post : Guest c) : Prop :=
  pre.cursor = some s ∧ model.transitions c s op pre post

/-- Stage-independent pins must follow from the binary/environment contract. -/
structure ProjectionPins (Env : Type) (contract : Env → Prop) where
  pin : Env → Prop
  entailed : ∀ e, contract e → pin e

end Equanimity

namespace Equanimity

/-- A parse occurrence certifies a grammar relation (with pinned source and
    grammar); the binary region can be shared with other roles. -/
abbrev ParseRole {Q S G M : Type} (run : GuardedRun Q S G)
    (lc : LanguageContracts M) (gr : Grammar) (src : Source)
    (admits : Unit → Prop) (allows : Q → G → Prop) :=
  Role run admits (fun q _ g (out : Tree gr src) => allows q g ∧ lc.derives gr src out)

abbrev DecodeRole {Q S G M : Type} (run : GuardedRun Q S G)
    (lc : LanguageContracts M) (c : Code) (site : Fin c.words.size)
    (admits : M → Prop) (allows : Q → M → G → Prop) :=
  Role run admits (fun q m g (op : OpAt c site) => allows q m g ∧ lc.decodes c site m op)

/-- Typed maps for exporting a representation correspondence. Two artifact
    locations and lineage alone do not establish the correspondence. -/
structure RepresentationTransfer {Q S G A B Meaning : Type} (run : GuardedRun Q S G)
    (admits : A → Prop) (inputMeaning : A → Meaning) (outputMeaning : B → Meaning)
    (allows : Q → A → G → Prop) where
  sourceOccurrence : Location
  targetOccurrence : Location
  evidence : Role run admits
    (fun q a g b => allows q a g ∧ inputMeaning a = outputMeaning b)

abbrev OpsemRole {Q S G M : Type} (run : GuardedRun Q S G)
    (lc : LanguageContracts M) (c : Code) (site : Fin c.words.size)
    (op : OpAt c site) (admits : Guest c → Prop) (allows : Q → Guest c → G → Prop) :=
  Role run admits (fun q pre g post => allows q pre g ∧ OneGuestStep lc c site op pre post)

/-- Equanimity resumes only after the guarded output of an admitted call.
    The continuation itself may call a different or reentrant role. -/
inductive Handoff {P K : Family} {A G : Type}
    (resume : (k : K.Key) → K.Input k → Control P K A)
    (admits : (p : P.Key) → P.Input p → Prop)
    (view : (p : P.Key) → P.Input p → G → P.Output p → Prop) :
    Control P K A → G → Control P K A → Prop where
  | returned {p : P.Key} {x : P.Input p} {g : G} {y : P.Output p}
      {k : K.Key} {pass : P.Output p → K.Input k} :
      admits p x → view p x g y →
      Handoff resume admits view (.call p x k pass) g (resume k (pass y))

end Equanimity

namespace Equanimity

/-- At each satisfying valuation, the imported guard-indexed trace relation
    must describe exactly the first exits of the projected machine. Its
    endpoint relation must be the same completed relation supplied to repack.
    An adapter proving this law also accounts for a zero-edge completion. -/
structure FirstExitAdapter {V Q S G T : Type} (run : GuardedRun Q S G)
    (holds : V → G → Prop) (eval : V → S → T)
    (edge : T → T → Prop) (exits : Q → T → Prop)
    (traces : Q → S → G → List S → S → Prop) : Prop where
  endpoint : ∀ q s g t, run.completed q s g t ↔ ∃ path, traces q s g path t
  sound : ∀ v q s g path t, holds v g → traces q s g path t →
    FirstExit edge exits q (eval v s) (path.map (eval v)) (eval v t)
  completeAt : ∀ v q s path t, FirstExit edge exits q (eval v s) path t →
    ∃ g sp st, holds v g ∧ traces q s g sp st ∧ sp.map (eval v) = path ∧ eval v st = t

end Equanimity
