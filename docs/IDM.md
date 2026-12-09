# Protected documents and indexed document matching

Azee-DLP supports lexical passage matching against administrator-registered documents, alongside existing SHA-256 whole-file matching. It reuses native document extraction and local PaddleOCR, existing prioritized policies, discovery, managed gateway, controlled copying and incidents. It does not add universal browser/email interception or semantic paraphrase classification.

## Use

1. Open **Protected Documents** in the sidebar and choose **Register document**.
2. Enter a descriptive name, classification and optional owner, then select an approved reference file. Supported extraction formats are listed in OCR.md. Incomplete/failed extraction rejects registration. No original file or extracted reference text is retained by this feature.
3. Open a policy and select the reference under **Protected document content**. Start in audit mode. Set **Minimum matching characters** (default120, range80–10000), then use **Test policy** with copied and unrelated synthetic text.
4. Verify discovery/incidents before enabling enforce/block for participating transfers. Policy priority and any/all detection conditions continue to apply. Selecting several references succeeds when at least one selected reference has a qualifying passage; this reference group is one detection condition.
5. Use **Replace file** to register a new content version. Linked policy versions and audit records update automatically. Existing incidents retain the document/version that produced the finding. Metadata edits also create versions. Unlink references from policies before disabling or deleting them. Policy rollback resolves references to their currently available versions; it does not restore an old protected-document index.

In incidents, **Protected document content** shows a masked passage indication, reference name/version/classification, matching normalized character count and number of passages. Source page/slide/frame/confidence is attached when the inspected input extraction supplies it. This does not retain a reference-side page map or original text for highlighting.

## Matching design

Algorithm identifier: `winnow-nfkc-v1-k25-w20`. Text is normalized using Unicode compatibility normalization, case folding and collapsed separators. Source offsets are retained transiently for finding locations. Formfeed boundaries from document extraction prevent matching across unrelated pages/parts/frames.

Overlapping25-character grams feed a64-bit rolling selection hash. Winnowing selects representative positions using a20-gram window; selected complete grams are stored as domain-separated HMAC-SHA256 digests. Rolling hashes are selection aids, not the stored privacy mechanism. Hash-key identifiers detect changed server keys and fail inspection until reindexing; preserve the server key and database together. Private indices/key identifiers never appear in public policy/agent payloads or incident snapshots.

Matching builds a lookup from candidate fingerprints and compares ordered reference positions. Qualifying passages require overlapping matching grams, a stable positional offset, at least four distinct fingerprints, at least eight distinct words and twelve distinct non-space characters, plus the configured minimum length. Edited regions break a passage; sufficiently long retained regions can still match. Matching is passage-based, so adding unrelated text does not dilute a copied excerpt through a whole-file percentage.

Minimum length measures the fingerprint-supported normalized span. Boundary grams can be omitted by Winnowing: a passage exactly at the configured length may not qualify. Use longer test excerpts and choose thresholds from representative audit results. Registration requires at least80 varied characters in one region, but very short references may not provide a qualifying passage at the default120-character threshold.

## Limits and security

- At most100 current references and500,000 current stored fingerprints per deployment.
- Reference uploads use the application upload ceiling (default5MiB); extraction and OCR budgets also apply.
- At most1MiB characters after normalization,100,000 selected fingerprints per document,200,000 candidate-position pairs per matching call and the existing shared1-second policy evaluation deadline. Excess work fails inspection; it is not silently skipped.
- References must contain varied text; highly repetitive/short text is unsuitable. Normalization clusters are bounded to64 code points.
- Administration controls writes. Authenticated read access returns metadata only. Admin mutation, linked policy propagation and deletion are audited; expected versions prevent stale overwrites.
- Revisions retain keyed indices and metadata, increasing database size over time. Conservative reference-history retention is available below; automatic key rotation is not included.

This is lexical matching. Long varied boilerplate shared with a registered document can match unless covered by configured global exclusions. Review test/audit results and adjust the reference scope or minimum length. OCR errors, extraction boundaries and unsupported structures can prevent retained passages from qualifying. Fully paraphrased text, image-only visual designs without readable matching text and arbitrary Office rendering are outside this detector's guarantee. No original material is sent to an external model/service.

## Validation

See `investigations/azee-dlp/document-fingerprinting/` for the plan, independent review, synthetic integration results and benchmark. Reproduce real native PDF/DOCX/image gateway and agent checks with `.venv/Scripts/python.exe scripts/verify-idm.py` from the project directory. It uses provisioned local PaddleOCR, bundled fixture libraries and a temporary database, without changing live policies or roots.

Synthetic success does not establish production recall or false-positive rate. Benchmark lookup latency excludes OCR/extraction and uses a small corpus. Additional production-scale corpus validation is required before relying on blocking for arbitrary documents.

## Accuracy controls and reference retention

Protected Documents now includes administrator-managed **global boilerplate exclusions**. Supply a named passage of at least 80 characters; at most 20 exclusions of up to 50,000 characters each are supported. Only keyed exclusion fingerprints and metadata are stored. Existing names can be retained without supplying their text again. Changes use expected control versions, create immutable control history, version affected policies and append audits.

Excluded passage chains are removed/split from candidate matches so unrelated protected text remains eligible. Exclusions are lexical and depend on extraction/OCR quality; they are global, not per-reference. Masked finding diagnostics show algorithm, threshold, qualifying passages and exclusion matches where applicable. Test a disclaimer-only negative and a real copied-passage positive before enforcement.

Reference retention starts with a dry run and a configurable number of recent versions to keep. Applying it removes only eligible inactive index revisions. Current versions and revisions referenced by policies/history/events/incidents/discovery are preserved. If encrypted evidence exists, retention conservatively preserves all versions rather than guessing its references. Deleted-reference orphan revisions and immutable exclusion-control history are not pruned by this control. This feature therefore does not guarantee a fixed total history size.

