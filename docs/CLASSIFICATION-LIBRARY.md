# Built-in classification library

The library provides editable starting definitions and category keyword lists.
It is not a verified identity database, regulatory certification, or a complete
catalog of every identifier/token format. It does not enable new policies on its
own or add new discovery locations.

## Included categories

| Category | Candidate definitions |
|---|---|
| US personal information | Formatted/compact SSN, ITIN, EIN, US phone, email, ZIP, numeric birth date, labeled passport and driver license |
| Payment information | Visa, Mastercard ranges, American Express, Discover, expiration date, labeled CVV/CVC, track 1 and track 2 candidates |
| Financial and banking | US routing, labeled bank account, IBAN, SWIFT/BIC, wire reference, CUSIP, ISIN, loan number, plus existing bank/invoice/transaction definitions |
| Healthcare | NPI, Medicare MBI, labeled medical record/patient/member IDs, ICD-10-CM code, DEA registration number, labeled laboratory results |
| Corporate, HR and legal | Confidential/restricted/proprietary markings, employee/payroll IDs, salary/review terms, privilege/work-product labels, W-2/W-9/1099 references, M&A terms, NDA references |
| Authentication and secrets | AWS/GitHub/GitLab/Slack/Stripe/Google token candidates, key headers, bearer/JWT, password/API-key assignments, Azure SAS signature, database URL, Kubernetes secret field |
| Infrastructure and operations | IPv4, MAC, CVE, AWS ARN, internal hostname, GPS coordinates, VIN |
| India-specific | Aadhaar format, PAN, IFSC, mobile number, GSTIN, UPI ID |

Pasted table escaping is corrected when defining alternation: `A|B` means either
term; `A\|B` matches a literal vertical bar. Patterns use RE2 and ASCII digits
for numeric identifiers. Existing case-insensitive defaults apply.

Version 2 incorporates the attached consolidated starter catalog's 72 requested
IDs (`US-*`, `PCI-*`, `HIPAA-*`, `FIN-*`, `SEC-*`, `CORP-*`, `INF-*`, `IND-*`).
There are 88 definitions total: all 72 requested entries plus 16 retained
additional starters. Existing internal IDs remain available.
Browse categories or search by ID, name and description. Catalog IDs are library
metadata; imported policy settings remain independently editable copies.

| Category | Total definitions | Requested catalog IDs |
|---|---:|---:|
| US personal information | 10 | 10 |
| Payment information | 10 | 9 |
| Healthcare | 10 | 8 |
| Financial and banking | 11 | 8 |
| Authentication and secrets | 17 | 14 |
| Corporate, HR and legal | 17 | 10 |
| Infrastructure and operations | 7 | 7 |
| India-specific | 6 | 6 |

Starter expressions are curated rather than verbatim imports. Phone expressions
include boundary/country-prefix safeguards. New secret/URL expressions generally
bound variable components to 255 characters rather than the attachment's
unbounded lengths; candidates exceeding those bounds may not match. Inspect and
test the actual imported expression for your data formats.

## Use the library

1. Open Policies and create or edit an audit policy.
2. In Detection, browse the built-in classification library and select a category.
3. Add a definition. Its regex, context defaults, validator and minimum count
   appear in the policy editor as a linked classification. Manage shared values
   in Classification, or choose Unlink to customize for an independent rule.
4. Test positive and negative samples, then save the policy explicitly.
5. Run authorized discovery again to classify existing files with the new rules.

Some broad definitions require nearby context by default to reduce false
positives. For example, a generic bank-account number alone is not necessarily
banking data. Clear that definition's context keywords if your policy should
match an unlabeled number too, accepting the broader matching behavior.

Adding category dictionary keywords is a separate optional action. These become
ordinary policy keyword conditions. Under Match any, a keyword can trigger the
policy even without a regex match. Under Match all, every configured condition
must match. Category keywords do not automatically become context requirements
on every expression. Add only the words appropriate to your policy.

Policies allow at most 20 custom patterns. Import must preserve existing policy
settings and respect that limit rather than silently dropping definitions.
The library contains more definitions than a single policy can hold: select a
focused subset or use separate policies. Policy priority and first-match
semantics remain unchanged.

## Validation and accuracy

Issuer-specific card-number definitions use the existing Luhn check, SSN definitions use basic
format/range validation, and IPv4 uses address parsing. This does not verify
issuance, ownership, account existence, or sensitivity. Other definitions are
format/context candidates unless a specific validator is explicitly shown.
Date patterns do not validate calendar dates; routing, IBAN, NPI, DEA, Aadhaar
and GSTIN candidates do not gain checksum verification from regex alone.
Track 1/2 expressions recognize a larger formatted record; the whole record is
not a card-number candidate suitable for the current whole-match Luhn validator.
Their descriptions distinguish format matching from PAN checksum validation.
GPS and VIN are format candidates without coordinate-range/VIN-checksum checks.
Healthcare words and identifiers do not automatically establish PHI status.
Token examples do not establish that a credential is active. CVE and MAC
identifiers are often public and should be classified according to your context.

The Classification sidebar page and policy selector use the same authenticated
classification-library API. Administrators can edit definitions and category
dictionaries. Definition saves persist database overrides and update all linked
policy rules in the same transaction, creating policy versions and audit records.
Unlinked custom rules remain independent. Existing rules saved before linking
was introduced are not automatically linked: use Link/update existing rule from
library in the policy editor, then save the policy. Dictionary keywords already
copied into policies remain independent; dictionary edits affect the shared
selector and future imports.

The definition editor shows the linked policy count before save. Concurrent
library edits reject stale saves rather than overwriting the other edit. Linked
rule fields are read-only in policy drafts; Unlink to customize removes the
association. Testing/saving a stale linked definition requires refresh/reimport.
Rollback restores an exact historical policy snapshot; references to older
classification revisions become unlinked copies so later library edits cannot
silently replace the restored historical rule. This unlink is audited.

Normal role checks, masked findings, bounded inspection and evidence rules
continue to apply. Editing a shared definition can change detection behavior in
enabled linked policies immediately; no new monitoring roots are enrolled.

## Quick manual tests

Use a new audit policy with no other conditions when testing an individual
definition. Check the imported context and validator before simulating. These
examples are synthetic, not actual records or credentials.

| Definition | Positive sample | Negative sample |
|---|---|---|
| Employee ID | `EMP-123456` | `EMP-ABCDEF` |
| Email | `person@example.test` | `person at example` |
| Payment card | `4111 1111 1111 1111` | `4111 1111 1111 1112` |

If other conditions or policies are present, their matches may affect the
result. Discovery classifications update on rescan rather than retroactively.

## Initial library verification — 24 October 2026

- Final backend and agent suite: 183 passed, 1 skipped, including 62 catalog/API
  tests and all 40 definitions with synthetic positive samples.
- Dashboard suite: 24 passed; production build succeeded.
- Independent review exercised schema/RE2 compilation, positives for every
  definition, authenticated API access, masked classification and discovery,
  duplicate handling, keyword/pattern caps and context defaults.
- Phone boundary and unseparated country-prefix regressions were added; SWIFT
  defaults require context to avoid ordinary-word matches.
- The local server was restarted. No live policies were created or enabled,
  endpoint enrollment changed, or monitoring scope expanded.
- Browser visual/accessibility and sustained concurrent-load testing were not
  performed for this change.

## Version 2 verification — 24 October 2026

- Full backend and agent suite: 247 passed, 1 skipped.
- Dashboard suite: 26 passed; production build succeeded.
- All 88 definitions compile with RE2 and pass synthetic positive samples;
  all 72 requested IDs have unique coverage. Existing internal IDs are retained.
- Independent review confirmed requested coverage, all-pattern compilation,
  phone-prefix regressions, masked findings, authenticated catalog access,
  discovery evaluation and behavior-aware duplicate handling. Identical regex
  with different validators/context may coexist in a policy.
- No live policies or monitoring scopes were changed. Local server restarted.
- Browser interaction and sustained-load testing were not performed.

## Shared management verification — 24 October 2026

- Added Classification navigation with all-category browsing, category filter,
  ID/name/description search, admin definition editing and dictionary editing.
- Full backend and agent suite: 249 passed, 1 skipped. Dashboard suite: 30 passed;
  production build succeeded.
- Independent review exercised isolated-database persistence, authorization,
  stale-edit rejection, canonical simulation/save, linked-policy propagation,
  policy history/audit and rollback unlink behavior.
- Old independent policies require explicit adoption; no live policy, dictionary
  or classification content was edited as part of deployment.
- PostgreSQL cross-process concurrency, live browser interaction and sustained
  load were not runtime-tested. Common lock ordering was reviewed.
