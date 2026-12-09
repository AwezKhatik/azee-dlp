# Classification accuracy tests

Current repeatable coverage is in `backend/tests` and `ocr/tests`.
The synthetic assessment tools are `scripts/verify-accuracy.py`,
`scripts/verify-context-ocr.py`, `scripts/verify-idm.py` and
`scripts/verify-universal-ocr.py`. The enterprise baseline log records the
environment-dependent skips. Synthetic cases verify selected behavior.
Deployment accuracy requires representative data.

For Phase 4, separate document families between development and evaluation.
Measure exact, renamed, modified, copied-paragraph, short-excerpt, scanned,
image-heavy and unrelated cases. Record true and false matches, incomplete
extractions and latency separately by format and method. Keep OCR character
errors separate from EDM matching errors. Score text passage matching against
the configured threshold and report missing coverage explicitly.

For Phase 5, compare current deployed rules, the existing Naive Bayes evaluator,
and a TF-IDF logistic regression candidate on the same held-out document
families. Track added detections, additional false alerts, latency and memory.
Use shadow results until the deployment has enough evidence to justify a
production decision. The expanded benchmarks remain pending.
