import Std

namespace Promotion

inductive Effect where
  | blocking | advisory
  deriving DecidableEq

inductive ResultConsumer where
  | dispositionReducer | evidenceOnly
  deriving DecidableEq

inductive Outcome where
  | pass | fired | infraFailure | skipped
  deriving DecidableEq

inductive Disposition where
  | promotable | blocked
  deriving DecidableEq

inductive BlockingReason where
  | bindingMismatch | duplicateResult | missingRequiredResult
  | checkFired | infrastructureFailure | checkSkipped
  deriving DecidableEq

structure PlanCheck where
  checkId : String
  packId : String
  effect : Effect
  resultConsumer : ResultConsumer
  deriving DecidableEq

structure Plan where
  candidateId : String
  checks : List PlanCheck

structure CheckResult where
  checkId : String
  packId : String
  effect : Effect
  planDigest : String
  candidateId : String
  outcome : Outcome
  deriving DecidableEq

/-- The input boundary is the verdict of validateValue("check-result@1", ...). -/
inductive SuppliedResult where
  | malformed
  | valid (result : CheckResult)
  deriving DecidableEq

structure Obligation where
  checkId : String
  packId : String
  deriving DecidableEq

structure Reduction where
  disposition : Disposition
  blockingReasons : List BlockingReason

abbrev Inputs := List SuppliedResult

/-- JavaScript constructs a Map from the checks, so the last declaration wins. -/
def owner (p : Plan) (k : String) : Option PlanCheck :=
  p.checks.reverse.find? (fun c => c.checkId == k)

def binds (p : Plan) (d : String) (r : CheckResult) : Bool :=
  match owner p r.checkId with
  | none => false
  | some c => r.packId == c.packId && r.effect == c.effect &&
              r.planDigest == d && r.candidateId == p.candidateId

abbrev Index := String → Option CheckResult

def insertResult (seen : Index) (r : CheckResult) : Index :=
  fun k => if k = r.checkId then some r else seen k

structure Scan where
  get : Index
  errors : List BlockingReason

def Scan.reject (s : Scan) (reason : BlockingReason) : Scan :=
  { s with errors := reason :: s.errors }

/-- Lines 33–61. Only accepted results reserve a key. Continue after errors. -/
def scan (p : Plan) (d : String) (seen : Index) : Inputs → Scan
  | [] => ⟨seen, []⟩
  | .malformed :: xs => (scan p d seen xs).reject .bindingMismatch
  | .valid r :: xs =>
    if (seen r.checkId).isSome then (scan p d seen xs).reject .duplicateResult
    else if binds p d r then scan p d (insertResult seen r) xs
    else (scan p d seen xs).reject .bindingMismatch

/-- Lines 65–96. Evidence-only routing takes priority even on an ill-wired plan. -/
def consume (get : Index) (c : PlanCheck) : Option BlockingReason :=
  match c.resultConsumer, c.effect with
  | .evidenceOnly, _ | _, .advisory => none
  | .dispositionReducer, .blocking =>
    match (get c.checkId).map CheckResult.outcome with
    | none => some .missingRequiredResult
    | some .pass => none
    | some .fired => some .checkFired
    | some .infraFailure => some .infrastructureFailure
    | some .skipped => some .checkSkipped

/-- Only the emptiness of the reason collection affects the decision. -/
def reduce (p : Plan) (d : String) (xs : Inputs) : Reduction :=
  let s := scan p d (fun _ => none) xs
  let reasons := s.errors ++ p.checks.filterMap (consume s.get)
  ⟨if reasons.isEmpty then .promotable else .blocked, reasons⟩

end Promotion
