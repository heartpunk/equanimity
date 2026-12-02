module

public import Ports
public import FirstFutamura

@[expose] public section

namespace Mupu
open Equanimity
open Ayxg.QfAbv Ayxg.LTS.QfAbv Futamura.Sketch Wruh.FreshExtraction
open EquanimityDomains

variable [FPInterpretation]
variable {H R I : Ctx} {Binary Fixed HE E : Type}

/-- Feed the actual WRUH extraction to UTEM with lifted host-edge observations. -/
def projectHost (host : Adapter Binary HE H)
    (spec : ProjectionSpec Fixed HE E H R I)
    (projector : FirstProjector (extractionSpec spec)) (binary : Binary) (fixed : Fixed) :=
  projector.specialize fixed (extract host binary)

def entry (r : Residual R I E) (admissible : Expr I .bool) : QFAbvAdapter I R :=
  ⟨admissible, r.entry⟩

def projectedEntry (host : Adapter Binary HE H)
    (spec : ProjectionSpec Fixed HE E H R I)
    (projector : FirstProjector (extractionSpec spec)) (binary : Binary) (fixed : Fixed) :=
  entry (projectHost host spec projector binary fixed) (spec.admissible fixed)

/-- A request-specific cut observes a state after its simultaneous update.
    Only the guard changes. Both branches retain the same symbolic update. -/
def restrictAt (s : QFAbvAdapter I R) (test : Expr R .bool) : QFAbvAdapter I R :=
  { s with guard := .boolAnd s.guard (Expr.subst s.update.toSubst test) }

def successors (r : Residual R I E) (s : QFAbvAdapter I R) :=
  r.system.symbolicStep s

/-- A finite first-exit witness. Each retained edge and intermediate symbolic
    update is the actual AYXG successor; reaching an exit adds no guest edge. -/
inductive Path (r : Residual R I E) (test : Expr R .bool) :
    QFAbvAdapter I R → List (SymbolicTransitionSystem.SymbolicSuccessor E I R) →
    QFAbvAdapter I R → Prop where
  | exit (s) : Path r test s [] (restrictAt s test)
  | next {s edge tail last} :
      edge ∈ successors r (restrictAt s (.boolNot test)) →
      Path r test edge.step tail last → Path r test s (edge :: tail) last

/-- Interpret the original guarded-run interface as a projection of actual
    AYXG paths. The guard is exactly the guard at the selected exit. -/
abbrev Raw (I R : Ctx) (E : Type) :=
  List (SymbolicTransitionSystem.SymbolicSuccessor E I R) × QFAbvAdapter I R

def guardedRun {Q : Type} (r : Residual R I E) (exitTest : Q → Expr R .bool) :
    GuardedRun Q (Raw I R E) (Expr I .bool) where
  completed q s guard last := last.2.guard = guard ∧
    (∃ v : Env I, Eval.evalBool v guard = true) ∧
    ∃ edges, Path r (exitTest q) s.2 edges last.2 ∧ last.1 = s.1 ++ edges

def evalRaw (v : Env I) (s : Raw I R E) : List (E × Env R) × Env R :=
  (s.1.map (fun e => (e.edge, e.step.update.eval v)), s.2.update.eval v)

open Ports

/-- An occurrence selects its port; multiple occurrences can select the same
    port at the same host location. These keys index the existing Family. -/
inductive Port (api : Abi) where
  | parse (ctx : GrammarContext)
  | expand (g : Grammar) (src : Source)
  | resolve (binds : Occurrence → Scope → Namespace → Binding → Prop)
  | hygienicResolve (phase : Phase) (space : Namespace)
  | elaborate (g : Grammar) (src : Source) (n : Nat)
      (hasType : Context n → Intermediate n → Intermediate n → Prop)
  | check (g : Grammar) (src : Source) (n : Nat)
  | termCheck (n : Nat)
  | specialize (Stx : Type) (n : Nat)
      (entailed : Program Stx n → Assumption → Prop)
      (agrees : Program Stx n → Program Stx n → Prop)
  | encode (Stx : Type) (n : Nat) | compile (Stx : Type)
  | decode (Stx : Type) (decodes : DecodeInput Stx → Instruction → Prop)
  | link (Stx : Type) | instantiate (Stx : Type)
  | step (Stx : Type) (transition : Instruction → GuestState → World Stx →
      Frame (World Stx) (Event api) GuestState Diagnostic → Prop)
  | wordDecode (code : Code) (site : Fin code.words.size)
  | wordStep (code : Code) (site : Fin code.words.size)
  | invoke (Stx : Type)
  | withEffects (Stx : Type) (inner : Port api)

variable {api : Abi}
def Port.Input : Port api → Type
  | .parse _ => Source
  | .expand g src => Syntax g src × Scope × Phase
  | .resolve _ => Occurrence × Scope × Namespace
  | .hygienicResolve _ _ => Occurrence × List Binding
  | .elaborate g src n _ => ElabInput g src n
  | .termCheck n => Query n
  | .check g src n => CheckInput g src n
  | .specialize stx n _ _ => Program stx n × List Assumption
  | .encode stx n => Program stx n × Target
  | .compile _ => Source × Target
  | .decode stx _ => DecodeInput stx
  | .link stx => Artifact stx × List Provider
  | .instantiate stx => ResolvedArtifact stx × World stx
  | .step stx _ => (Instruction × GuestState) × World stx
  | .wordDecode _ _ => Mode
  | .wordStep c site => OpAt c site × Guest c
  | .invoke stx => Request api × World stx
  | .withEffects stx p => p.Input × World stx

def Port.Output (termMeans : (n : Nat) → Query n → Discharge → Prop)
    (means : (g : Grammar) → (src : Source) → (n : Nat) → CheckInput g src n → Discharge → Prop) :
    Port api → Type
  | .parse ctx => Outcome (Σ src, Syntax ctx.grammar src) Diagnostic
  | .expand g src => Outcome (Syntax g src) Diagnostic
  | .resolve _ => Outcome Binding Diagnostic
  | .hygienicResolve phase _ => Σ x : Occurrence × List Binding, Resolution phase.level x.2 x.1
  | .elaborate _ _ n _ => Outcome (ElabResult n) Diagnostic
  | .check gr src n => Outcome (Σ q, Σ' d, means gr src n q d) Diagnostic
  | .termCheck n => Outcome (Σ q, Σ' d, Checked (termMeans n) q d) Diagnostic
  | .specialize stx n _ _ => Outcome (Program stx n) Diagnostic
  | .encode stx _ | .compile stx => Outcome (Artifact stx) Diagnostic
  | .decode _ _ => Outcome Instruction Diagnostic
  | .link stx => Outcome (ResolvedArtifact stx) Diagnostic
  | .instantiate stx => Frame (World stx) (Event api) (Instance stx) Diagnostic
  | .step stx _ => Frame (World stx) (Event api) GuestState Diagnostic
  | .wordDecode c site => OpAt c site
  | .wordStep c _ => Guest c
  | .invoke stx => Frame (World stx) (Event api) (Σ req, Reply api req) Diagnostic
  | .withEffects stx p => World stx × List (Event api) × p.Output termMeans means

/-- Successful packets must obey the corresponding language law. Failures
    and their effects remain subject to the occurrence's complete specification. -/
def onSuccess {A D : Type} (p : A → Prop) : Outcome A D → Prop
  | .ok y => p y
  | .reject _ | .trap _ => True

/-- Structural obligations common to models. Additional implementation laws
    (encoding correctness, binding, ABI effects, etc.) go in the role spec. -/
def Port.valid (lc : LanguageContracts Mode)
    {tm : (n : Nat) → Query n → Discharge → Prop}
    {cm : (g : Grammar) → (src : Source) → (n : Nat) → CheckInput g src n → Discharge → Prop} :
    (p : Port api) → p.Input → p.Output tm cm → Prop
  | .parse ctx, src, y => onSuccess (fun t => t.1 = src ∧ lc.derives ctx.grammar t.1 t.2.tree) y
  | .expand _ _, (_, scope, phase), _ => scope.phase = phase
  | .resolve binds, (ref, scope, space), out => onSuccess (binds ref scope space) out
  | .hygienicResolve _ space, x, y => x.1.space = space.key ∧ y.1 = x
  | .elaborate _ _ _ hasType, input, out => onSuccess (fun res =>
      hasType input.context res.term res.inferredType ∧
      (∀ expected ∈ input.expected, hasType input.context res.term expected) ∧
      ∀ m ∈ res.state.metas, ∀ val ∈ m.solution, hasType m.context val m.expected) out
  | .check _ _ n, q, out => onSuccess (fun answer => answer.1 = q ∧
      match q.subject with
      | .term e => tm n ⟨q.context.locals, e, q.goal⟩ answer.2.1
      | _ => True) out
  | .termCheck _, q, out => onSuccess (fun answer => answer.1 = q) out
  | .specialize _ _ entailed agrees, (program, assumptions), out =>
      (∀ a ∈ assumptions, entailed program a) ∧ onSuccess (agrees program) out
  | .encode _ _, (_, target), out | .compile _, (_, target), out =>
      onSuccess (fun a => ∀ obj ∈ a.objects, obj.format = target.format) out
  | .decode _ decodes, x, out => onSuccess (fun op => decodes x op ∧ op.atSite = x.atSite ∧
      ∀ s ∈ op.consumed, s.code = x.object.id) out
  | .link _, (art, providers), out => onSuccess (fun a => a.artifact = art ∧
      (∀ need ∈ art.imports, ∃ provider, (need, provider) ∈ a.bindings) ∧
      ∀ pair ∈ a.bindings, pair.1 ∈ art.imports ∧ pair.2 ∈ providers ∧
        pair.1.abi = pair.2.abi ∧ pair.1.name = pair.2.exportName) out
  | .instantiate _, (image, _), out => onSuccess (fun i => i.image = image) out.outcome
  | .step _ transition, ((op, pre), world), out =>
      pre.cursor = some op.atSite ∧ transition op pre world out
  | .wordDecode c site, mode, op => lc.decodes c site mode op
  | .wordStep c site, (op, pre), post => OneGuestStep lc c site op pre post
  | .withEffects _ p, (x, _), (_, _, y) => p.valid lc x y
  | .invoke _, (req, _), out => onSuccess (fun answer => answer.1 = req) out.outcome

/-- A model declares just the occurrences it exposes. Their symbolic packets
    are interpreted at a common input valuation. The same guard, interpreter
    entry and typed output participate in the existing Role/Realizes law. -/
def stageFamily {K : Type} (port : K → Port api)
    (tm : (n : Nat) → Query n → Discharge → Prop)
    (cm : (g : Grammar) → (src : Source) → (n : Nat) → CheckInput g src n → Discharge → Prop) (I : Ctx) : Family where
  Key := K
  Input k := Env I → (port k).Input
  Output k := Env I → (port k).Output tm cm

structure Equanimity {K Q : Type} (r : Residual R I E)
    (exitTest : Q → Expr R .bool) (port : K → Port api)
    (lc : LanguageContracts Mode) (tm : (n : Nat) → Query n → Discharge → Prop)
    (cm : (g : Grammar) → (src : Source) → (n : Nat) → CheckInput g src n → Discharge → Prop)
    (admits : (k : K) → (stageFamily port tm cm I).Input k → Prop)
    (spec : (k : K) → Q → (stageFamily port tm cm I).Input k → Expr I .bool →
      (stageFamily port tm cm I).Output k → Prop) where
  occurrence : (k : K) → Role (guardedRun r exitTest) (admits k)
    (fun q x guard y => spec k q x guard y ∧ ∀ v, Eval.evalBool v guard = true →
      (port k).valid lc (x v) (y v))

  readAt : (k : K) → (List (E × Env R) × Env R) → (port k).Output tm cm → Prop
  commutes : ∀ k, Commutes
    (⟨fun (v : Env I) guard => Eval.evalBool v guard = true, evalRaw,
       fun v (out : (stageFamily port tm cm I).Output k) => out v, readAt k⟩ :
      Evaluation (Env I) (Expr I .bool) (Raw I R E) _ _ _)
    (occurrence k).boundary

/-- Instantiate the sketch's typed call/resume relation on a particular
    request and raw entry; a continuation receives exactly this port's packet. -/
def advances {K Q Answer : Type} {r : Residual R I E} {test : Q → Expr R .bool}
    {port : K → Port api} {lc tm cm admits spec}
    (eqm : Equanimity r test port lc tm cm admits spec)
    (q : Q) (s : Raw I R E) (resumes : Family)
    (resume : (k : resumes.Key) → resumes.Input k →
      Control (stageFamily port tm cm I) resumes Answer) :=
  Handoff resume admits (fun k x guard y =>
    repack (guardedRun r test) (eqm.occurrence k).boundary q x s guard y)

/-- The observation law at the caller's particular host entry. In the
    wordStep specialization, valid reduces to the cursor and OneGuestStep
    judgment. In step, it reduces to the effectful machine transition. -/
theorem observation_iff {K Q : Type} {r : Residual R I E} {test : Q → Expr R .bool}
    {port : K → Port api} {lc tm cm admits spec}
    (eqm : Equanimity r test port lc tm cm admits spec) (k q x s guard y)
    (ha : admits k x) (hs : (eqm.occurrence k).boundary.enter x s) :
    repack (guardedRun r test) (eqm.occurrence k).boundary q x s guard y ↔
      spec k q x guard y ∧ ∀ v, Eval.evalBool v guard = true →
        (port k).valid lc (x v) (y v) :=
  (eqm.occurrence k).realizes.exactAt q x s guard y ha hs

/-- The opcode interpretation of Equanimity. A fixed code object and site
    select the layer; both the decoded operation and guest state may still
    depend on the valuation. One guest transition can span any finite Path. -/
theorem opcode_observation_iff {Q : Type} {r : Residual R I E} {test : Q → Expr R .bool}
    (code : Code) (site : Fin code.words.size) (lc : LanguageContracts Mode)
    {tm cm admits spec}
    (eqm : Equanimity r test (fun _ : Unit => Port.wordStep (api := api) code site)
      lc tm cm admits spec) (q x s guard y)
    (ha : admits () x) (hs : (eqm.occurrence ()).boundary.enter x s) :
    repack (guardedRun r test) (eqm.occurrence ()).boundary q x s guard y ↔
      spec () q x guard y ∧ ∀ v, Eval.evalBool v guard = true →
        (x v).2.cursor = some site ∧ lc.transitions code site (x v).1 (x v).2 (y v) :=
  observation_iff eqm () q x s guard y ha hs

/-- A request at the projected binary entry uses UTEM's actual loader and
    input contract. Entry into its declared role remains part of repack. -/
def atProjectedEntry {K Q : Type} (host : Adapter Binary HE H)
    (projection : ProjectionSpec Fixed HE E H R I)
    (projector : FirstProjector (extractionSpec projection)) (binary : Binary) (fixed : Fixed)
    {test : Q → Expr R .bool} {port : K → Port api} {lc tm cm admits spec}
    (eqm : Equanimity (projectHost host projection projector binary fixed)
      test port lc tm cm admits spec) (k : K) (q : Q)
    (x : (stageFamily port tm cm I).Input k) (guard : Expr I .bool)
    (y : (stageFamily port tm cm I).Output k) : Prop :=
  repack (guardedRun (projectHost host projection projector binary fixed) test)
    (eqm.occurrence k).boundary q x ([], projectedEntry host projection projector binary fixed)
    guard y

/-- The wire carries the same valuation, original guest state and post-decode
    world into the step. FusedLaw also specifies rejection, traps and event order. -/
abbrev DecodeThenStepLaw {Stx : Type} {V : Type}
    (admits : (DecodeInput Stx × GuestState) → World Stx → Prop)
    (decode : V → (DecodeInput Stx × GuestState) → World Stx →
      Frame (World Stx) (Event api) Instruction Diagnostic → Prop)
    (step : V → (Instruction × GuestState) → World Stx →
      Frame (World Stx) (Event api) GuestState Diagnostic → Prop)
    (interpret : V → (DecodeInput Stx × GuestState) → World Stx →
      Frame (World Stx) (Event api) GuestState Diagnostic → Prop) :=
  FusedLaw admits decode (fun input op => (op, input.2)) step interpret

/-- A decomposed and a fused compiler share an observable interface even
    when the intermediate syntax only exists as a semantic witness. -/
abbrev CompileLaw {V Stx : Type} {n : Nat}
    (admits : (Source × Target) → World Stx → Prop)
    (parse : V → (Source × Target) → World Stx →
      Frame (World Stx) (Event api) Stx Diagnostic → Prop)
    (asProgram : Source → Stx → Program Stx n)
    (encode : V → (Program Stx n × Target) → World Stx →
      Frame (World Stx) (Event api) (Artifact Stx) Diagnostic → Prop)
    (compile : V → (Source × Target) → World Stx →
      Frame (World Stx) (Event api) (Artifact Stx) Diagnostic → Prop) :=
  FusedLaw admits parse (fun input stx => (asProgram input.1 stx, input.2)) encode compile

end Mupu
