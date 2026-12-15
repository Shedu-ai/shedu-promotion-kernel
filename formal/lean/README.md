# Promotion Kernel disposition proofs

A promotion covers every mandatory obligation **if the supplied plan contains
each one exactly once, in its correct pack, as a blocking check routed to the
reducer**. The counterexample below shows why that condition matters.

This project verifies an executable Lean 4 model of the decision in
[`src/reducer.mjs`](../../src/reducer.mjs) at commit
`6789840f703c2aea2e0de6a7e83c1257359da08c` (`6789840`), Git blob
`1aa43a2a82ee70cd33f2649ff7f03af6f2628f97`. The correspondence to JavaScript
was reviewed by hand. Lean checks the model and its proofs.

## Reproduce locally

With Elan on your PATH, run from the repository root. The toolchain file
pins Lean 4.37.0. Lake uses only the bundled standard library. Once the
toolchain is available, verification runs locally without credentials or
hosted services.

```sh
git rev-parse 6789840:src/reducer.mjs
cd formal/lean
lake build
lake env lean Verify.lean
```

The default build includes [Verify.lean](Verify.lean). The last command
reprints the dependencies of all six headline theorems and three example
proofs even when Lake reuses its cache. Each report must contain only a
subset of `propext`, `Classical.choice` and `Quot.sound`. Warnings fail the
build. The examples use kernel-checked `decide`.

## What Lean proves

[Reducer.lean](Reducer.lean) implements two passes. In lines 33–61 of the
JavaScript, the last declaration for each check ID determines binding.
`owner` models that lookup. `scan` rejects malformed results, then checks
for duplicate accepted IDs before testing binding. Only an accepted result
reserves its ID. In lines 65–96, `consume` visits checks in plan order.
`reduce` promotes exactly when the combined list of blocking reasons is empty.

[Theorems.lean](Theorems.lean) specifies the properties over the original
input list. A singleton list requires one occurrence, so identical copies
still count as duplicates. A *required* check has both `BLOCKING` effect and
`DISPOSITION_REDUCER` consumer.

| Theorem | Guarantee |
| --- | --- |
| L1 · `result_binding` | Promotion implies every input is valid and bound to the selected check ID, pack ID, effect, supplied plan digest and candidate ID. Result IDs are unique. |
| L2 · `promotable_iff` | Promotion holds exactly when L1's input conditions hold and every required ID has exactly one passing result. |
| L3 · `promotion_covers_mandatory` | Given `PlanComplete` for an independent list of obligations, promotion yields exactly one bound blocking pass for each specified check and pack. |
| L4 · `advisory_independence` | For a fixed plan and digest, two clean collections agreeing on required IDs have equal dispositions. Valid advisory and evidence-only outcomes may change or disappear. |
| L5 · `fail_closed` | Any malformed, unbound or duplicate input blocks. Missing required results and required `FIRED`, `INFRA_FAILURE` or `SKIPPED` outcomes also block. |
| L6 · `disposition_permutation_invariant` | Permuting any input list preserves the decision, including for invalid collections. |

L2 describes the actual lookup and routing rules even for ill-formed plans.
L3 requires exact coverage only for the specified obligations. Neither needs
a global well-formedness assumption. `WellFormedPlan` checks ID uniqueness
and blocking routing in the examples. It cannot establish completeness.

## Counterexample test

[Counterexample.lean](Counterexample.lean) records the seven check/pack
pairs from [candidate-identity](../../packs/candidate-identity.json),
[scope-boundary](../../packs/scope-boundary.json),
[validation-plan](../../packs/validation-plan.json) and
[evidence-binding](../../packs/evidence-binding.json). The independent
inventory stays fixed. The omitted check is `evidence-binding-index`.
Results use the digest assigned to their own plan. The two digest strings
are distinct synthetic inputs.

| Checked example | Planned | Passes | Decision |
| --- | ---: | ---: | --- |
| `complete_promotes` | 7 | 7 | PROMOTABLE |
| `missing_blocks` | 7 | 6 | BLOCKED with only MISSING_REQUIRED_RESULT |
| `dropped_promotes` | 6 | 6 | PROMOTABLE |

The last example proves that a well-formed plan can be incomplete and
promote with no result for a mandatory obligation. This refutes unconditional
mandatory coverage. It makes no claim that the default compiler emits that plan.

## Audit findings at 6789840

**A. Omitted obligations.** The reducer visits only supplied checks.
[compilePlan](../../src/compiler.mjs#L50-L58) defaults to the four mandatory
packs. Direct callers can supply another list, as the
[reducer fixture](../../test/reducer.test.mjs#L24-L30) does with an empty list.
The CLI and evaluation paths use the defaults. L3 leaves plan construction
and the authority of the independent inventory to the caller.

**B. Routing conflict — future JS hardening, outside this sprint.**
[Lines 67–71](../../src/reducer.mjs#L67-L71) handle `EVIDENCE_ONLY` first.
A blocking check with that consumer can have a missing or failing result
without blocking. [Pack validation](../../src/contracts.mjs#L279-L285)
rejects this combination. The [compiled-plan check](../../src/contracts.mjs#L304-L319)
does not repeat the guard. A future change could reject this conflict at
the compiled-plan or reducer boundary.

**C. Duplicate plan IDs — future JS hardening, outside this sprint.**
[Line 33](../../src/reducer.mjs#L33) retains the last declaration for binding,
while the second pass visits all declarations. One result can serve multiple
entries. Compilation and compiled-plan validation reject duplicate IDs.
Direct reducer calls could enforce the same constraint.

**D. Advisory independence is conditional.** Invalid, misbound or duplicate
advisory and evidence-only inputs can block during the first pass. L4 permits
changes only between clean collections.

**E. Binding and freshness.** Stale means a different candidate ID or supplied
plan digest. The reducer compares strings. It does not recompute the digest,
check elapsed time, authenticate a result or inspect artifact contents.
A passing result can have an empty evidence array.

**F. Diagnostic order.** With a valid result followed by a stale one for the
same ID, the second result triggers `DUPLICATE_RESULT`. Reversing them yields
`RESULT_BINDING_MISMATCH` because a rejected result never reserves an ID.
Both orders block. L6 covers the disposition only.

## Proof boundary

The model takes the `check-result@1` validation verdict as input. It abstracts
JSON parsing, schema and reason-code validation, timestamps and artifact
references. The reason list retains primary blocking causes for the decision.
It omits additional payload codes, sorting, deduplication, problem messages,
retained result arrays and the JavaScript disposition brand.

No theorem verifies JavaScript execution or equivalence, compiler correctness,
digest or signature computation, receipt verification, evidence authenticity,
validator execution, sandboxing, hosted authentication, passphrase verification,
hosted lifecycle behavior or LLM accuracy.
