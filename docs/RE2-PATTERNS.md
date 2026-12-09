# Custom pattern matching with RE2

Custom policy expressions use Google's RE2 through the official `google-re2`
Python binding. Built-in detectors retain the bounded `regex` engine because
some use lookaround for candidate validation. Payment-card checksum validation
remains separate from pattern recognition.

## Configure and test

In Policies, add a custom regular expression with a descriptive name. Expressions
match without regard to letter case by default. Use Test policy with matching
and non-matching samples before enabling enforcement. A match contributes to the
policy's existing any/all conditions; the first matching policy by ascending
priority determines the action.

Example employee identifier: `\bEMP-[0-9]{6}\b` matches `EMP-123456`.
Example project code: `\bPROJECT-(ORION|NOVA)\b` matches `project-orion`.
Neither example proves that an identifier is a real enterprise record.

RE2 does not support lookahead, lookbehind or backreferences. Rewrite a rule
using supported syntax rather than expecting the server to fall back to a
backtracking engine. Existing stored incompatible custom expressions need review
and rewriting; inspection errors must not be interpreted as a clean result.
Syntax reference: https://github.com/google/re2/wiki/Syntax

RE2 provides linear-time matching for a fixed pattern. This does not remove the
application's content-size, policy-count, memory, result-count and evaluation
limits. It also does not add OCR, structured EDM, fuzzy document matching or new
traffic interception points.

## Dependency and deployment

The backend dependency lock pins the official binding. Run the normal project
setup to install it, rebuild the dashboard, and restart the server. There is no
need to rebuild endpoint connectors for server-side custom pattern evaluation.
Missing native bindings are a deployment error; custom inspection must never
silently switch engines.

RE2 and its Python binding are third-party BSD-licensed components; preserve
their distributed license notices in redistributable packages.

## Verification — 24 October 2026

- Installed official `google-re2==1.1.20251105` Windows CPython 3.13 AMD64 wheel.
- Backend and agent suite: 91 passed, 1 skipped. After reducing compilation
  allowance to 1 MiB: 34 focused tests passed. After removing the redundant
  application cache: 7 focused pattern tests passed. Only the binding cache remains.
- Independent review: 34 focused tests passed, including incompatible historical
  policy rollback, API validation, redaction, case-insensitive matching and a
  million-character pathological input in a subprocess with a timeout.
- Dashboard: 16 tests passed; production build succeeded.
- `pip check` reports an existing unrelated mismatch: agent metadata requires
  cryptography below 49, while the backend/environment uses 50.0.2. This change
  does not modify that requirement; packaging reconciliation remains outstanding.
- Fresh container deployment, browser interaction and sustained concurrent-load
  testing were not performed for this change.
