import Lake

open Lake DSL

package equanimity

require utemReborn from git
  "https://github.com/heartpunk/utem.git" @ "de5c82caae9393542b77da61c4c2fb52a12a303c"

@[default_target]
lean_lib EquanimityDesign where
  srcDir := "design"
  roots := #[`Equanimity, `Domains, `Ports, `StageExecution, `FetchDecodeStep, `LayerOneSketch]
  -- The caller supplies the interpretation of underspecified floating-point results.
  leanOptions := #[⟨`weak.linter.concreteInstances, false⟩]
