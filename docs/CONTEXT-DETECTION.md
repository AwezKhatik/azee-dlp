# Context-aware pattern classification

This feature adds context checks and validators to custom RE2 expressions.
Discovery and managed inspection use the same server policy evaluation; this
does not add new monitored locations or traffic interception.

## Example: account number discovery

Create an audit policy named Account number discovery. Add a custom pattern:

| Setting | Value |
|---|---|
| Name | Account number |
| Expression | `\b[0-9]{9}\b` |
| Context keywords | `account number` |
| Context distance | 40 characters |
| Validator | None |
| Minimum matches | 1 |

Test `Account number: 123456789`: it should match. Test `Tracking number:
123456789`: it should not match this custom rule. Put more than 40 characters
between the context phrase and number: that candidate should not qualify.
Other configured detectors/policies may still match the same document.

Context keywords are literal, case-insensitive whole terms/phrases, not regex.
Any one configured keyword is sufficient. The distance measures characters
between a complete keyword/phrase and the candidate, before or after it, in the
extracted text. A zero distance requires adjacency. No keyword requirement is
applied when the list is empty. Extraction layout, line breaks and punctuation
affect the text; a visual page distance is not a character distance.

Validators apply to the entire candidate matched by the expression. Use a
pattern that matches the number itself rather than its label when selecting a
validator. Available validators are None, payment-card Luhn, US SSN format/range,
and IPv4 address. Checksums and format checks do not establish that an account
exists, that an SSN was issued, or that an address is sensitive.

Minimum matches counts qualified occurrences, not unique sensitive values. Only
candidates passing context and validation contribute. Existing policy any/all,
priority, audit/enforce and channel behavior still apply. Use audit mode and
representative positive/negative examples before enforcing a new rule.

## Discovery workflow

Save an enabled policy with discovery included in its channel scope (or leave
channels unrestricted). Run the existing authorized-folder discovery scan.
The server evaluates extracted content and records qualifying custom pattern
names in Discovery classifications. Findings remain masked; raw candidate values
are not added to classification responses. Existing discovery records reflect
their last scan and need rescanning after policy changes.

Scanning remains limited to enrolled roots and supported extraction formats.
OCR, email, database, archive and cloud connectors remain separate future work.
The feature does not claim full structured EDM or learned document categories.

## Acceptance checks

- Existing custom patterns without new settings preserve prior matching behavior.
- Positive and negative context, distance, keyword-boundary and threshold cases.
- Valid/invalid IPv4, SSN and card candidates with masked output.
- API create/test/evaluate and discovery classification use consistent settings.
- Unsupported syntax and exhausted inspection budgets fail inspection rather
  than returning a misleading clean result.

## Verification — 24 October 2026

Backend and agent suite: 121 passed, 1 skipped. Dashboard suite: 18 passed;
production build succeeded. Independent review exercised isolated API policy
creation, testing, endpoint evaluation and discovery reporting, including
redaction, thresholds, context boundaries and invalid settings. Tests use
isolated synthetic data and do not enroll live endpoints or change live policies.

The local server was restarted for these settings. Discovery location coverage
is unchanged; this release improves classification accuracy controls. Sustained
load testing and live browser interaction were not performed for this change.

## Advanced context and dictionary controls

Custom patterns support **Any/All context keywords**, **Before/After/Both direction**, and **Excluded nearby keywords**. Context is literal, case-insensitive whole terms/phrases. All keywords must qualify near the same regex candidate. Exclusions apply before or after that candidate, independently of the positive direction, within the configured distance. Formfeed page/region boundaries remain fenced. Unicode canonical normalization retains original source offsets; regex candidates still use RE2.

Policy dictionary keywords can use substring matching (default, preserving previous behavior) or whole-term/phrase matching. Nearby exclusion terms suppress the affected occurrence rather than disabling all other occurrences. Exclusion distance is configurable from 0 to 1000 characters. Existing policy Match any/Match all controls combinations of detection conditions.

Shared classification edits preserve these controls and propagate/version linked policies. Unlinked custom rules remain independently editable. Masked findings include detection-check metadata describing mode, direction, counts, validation and thresholds without raw matched values. Reusable account-context samples are available in Test policy; their expected result depends on the configured draft.

Tests cover simulation, discovery, gateway decisions and synthetic native/OCR source spans, including negative samples, proximity, canonical Unicode, direction, exclusions and linked-definition updates. Stemming, semantic dictionaries and fuzzy linguistic matching remain outside this deterministic feature.
