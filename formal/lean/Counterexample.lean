import Theorems

namespace Promotion.Examples

/-- Independent inventory from the four kernel packs at 6789840. -/
def evidence : Obligation := ⟨"evidence-binding-index", "evidence-binding"⟩

def mandatory : List Obligation := [
  ⟨"candidate-identity-verify", "candidate-identity"⟩,
  ⟨"validation-plan-admission", "validation-plan"⟩,
  ⟨"scope-boundary-classify", "scope-boundary"⟩,
  ⟨"validation-plan-validation", "validation-plan"⟩,
  ⟨"candidate-tree-stability", "candidate-identity"⟩,
  evidence,
  ⟨"validation-plan-finalization", "validation-plan"⟩]

/-- Distinct opaque test digests. Neither is a claim about hashing a serialized plan. -/
def fullDigest := "sha256:1111111111111111111111111111111111111111111111111111111111111111"
def partialDigest := "sha256:2222222222222222222222222222222222222222222222222222222222222222"

def full : Plan :=
  ⟨"6789840f703c2aea2e0de6a7e83c1257359da08c", mandatory.map Obligation.check⟩

def incomplete : Plan :=
  { full with checks := full.checks.filter (fun c => c.checkId != evidence.checkId) }

def passing (checks : List PlanCheck) (d : String) : Inputs :=
  checks.map fun c => .valid ⟨c.checkId, c.packId, c.effect, d, full.candidateId, .pass⟩

theorem complete_promotes :
    WellFormedPlan full ∧ PlanComplete mandatory full ∧
    (reduce full fullDigest (passing full.checks fullDigest)).disposition = .promotable := by
  unfold WellFormedPlan PlanComplete
  decide

/-- With the complete plan, six passes cannot discharge seven obligations. -/
theorem missing_blocks :
    (reduce full fullDigest (passing incomplete.checks fullDigest)).disposition = .blocked ∧
    (reduce full fullDigest (passing incomplete.checks fullDigest)).blockingReasons =
      [.missingRequiredResult] := by
  decide

/-- Removing the obligation as well as its result makes the reduced plan promotable. -/
theorem dropped_promotes :
    WellFormedPlan incomplete ∧ ¬ PlanComplete mandatory incomplete ∧
    incomplete.checks.length = 6 ∧ evidence ∈ mandatory ∧
    atId (passing incomplete.checks partialDigest) evidence.checkId = [] ∧
    (reduce incomplete partialDigest (passing incomplete.checks partialDigest)).disposition =
      .promotable := by
  unfold WellFormedPlan PlanComplete
  decide

end Promotion.Examples
