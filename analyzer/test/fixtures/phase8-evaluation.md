# Phase 8.1 unfamiliar-case evaluation

The separately authored cases model an inventory service and exercise one
non-vulnerable operation per production rule. Each case runs in its own
one-file scan. No fixture is executed. The cases were authored within the
same development process. The dataset has no independently authored or
external benchmark cases.

The manifest was frozen before the first new-case scan at SHA-256
`1f0c61d3a045ba4369e90e41071ca4fa6c5faba32480850cf890e33f732457e8`.
It records the source, rule, expected outcome, scope and reasoning per case.
Run `node analyzer/test/phase8Evaluation.js` from the repository root to
reproduce the generated initial record. Only findings for the target rule
can affect the classification. A scan without a target finding must have
COMPLETE coverage to count as a true negative.

All twenty cases were true negatives with COMPLETE coverage. There were
no unrelated findings. Per rule, the confusion matrix is one TN and
zero TP, FP and FN. Precision, recall and F1 are undefined per rule and
pooled because the corresponding denominators are zero. There were zero
unsupported or inconclusive cases in this dataset.

This is a safe-case evaluation. The remaining unfamiliar vulnerable
cases, additional negative cases and unsupported patterns are unevaluated.
The historical suites still exercise positive cases for all twenty rules.
The [post-hardening replay](phase8-post-hardening-results.json) matches
the initial record for every case after the redaction, input limits and
containment corrections. No detection correction followed the evaluation.

## Final evaluation

The frozen positive manifest has SHA-256
`13c4e4607768c48d713c79e93a8cabb4a233aaca637bc745a5fd179486430c78`.
Its prediction for case 09 placed the finding on line 5. The actual
credential finding is on line 4, the configuration declaration. The
original location prediction remains in the manifest.

Run `node analyzer/test/phase8Evaluation.js combined` for the
[initial combined record](phase8-combined-initial-results.json).
It contains 17 TP, 20 TN, three FN and zero FP. Precision is 100%,
recall 85%, and F1 91.89%. Three cases were incorrectly presumed to
be in scope when frozen. PostgreSQL provenance requires a Client or Pool
instance, VM calls are extraction-only, and a generic catalog response
is outside the randomness rule's recognized security contexts.
Those misses remain in the aggregate with their original labels.

The separately frozen supplement has SHA-256
`571a38f8dc0d4ef6bf825939950928e69d945be39f01c44776d1180e2f97ddc7`.
Run `node analyzer/test/phase8Evaluation.js final` for the
[43-case record](phase8-combined-final-results.json). The supplement
adds a PostgreSQL Pool query, a Function constructor, and a security
cookie generated from weak randomness. This verifies one supported
positive and one safe case per rule. The full aggregate is 20 TP,
20 TN, three FN and zero FP. Precision is 100%, recall 86.96%,
and F1 93.02%. There were no incomplete scans. The record includes
per-rule results. No analyzer detection change was made between runs.

The three supplements were written after the initial scope review.
Both sets are same-development cases. They provide no estimate of
independent or real-world accuracy. The full analyzer suite passed
327 tests. Publication still requires the shared runtime contracts.
