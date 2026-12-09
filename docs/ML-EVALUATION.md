# Local targeted ML evaluation

Open **ML Evaluation** to assemble labeled text examples or upload UTF-8 JSONL. The local server trains an ephemeral multinomial Naive Bayes text model and evaluates it on independent test samples. It returns aggregate metrics only. It does not save a model, deploy one, or change DLP allow/block decisions. Evaluation itself is audited with counts.

Use two labels: `sensitive` for the specific document category under investigation, and `public` for ordinary/negative content. Each record needs `id`, `group`, `label`, `split` (`train` or `test`) and `text`. Optional `filename` supplies extension context for built-in baseline detectors. Excerpts and variations from the same original document must share a source group; a source group cannot appear in both splits. Identical normalized text also cannot cross splits, and contradictory labels for identical text are rejected.

Minimum input is two training and one test example per class. That minimum verifies the workflow, not accuracy. Use many independent real document families, representative ordinary documents, difficult negatives and examples existing rules miss. Keep a separate final holdout after selecting settings. The application cannot detect every near duplicate or mistaken source-group label.

The vocabulary is learned from training samples only, with up to 10,000 terms. The model score is uncalibrated. The threshold can produce an uncertain result; uncertainty reduces reported coverage and counts against sensitive recall. Unknown vocabulary abstains rather than inventing a classification. Precision, recall, false-positive rate, coverage and confusion counts are displayed alongside selected built-in detector results.

The baseline does not evaluate custom regex policies, structured EDM, IDM or all deployment context. If no filename is supplied, extension-dependent classification cannot be measured accurately. These metrics are not a claim that ML improves the complete DLP product. Deploying a classifier would require a separate reviewed model lifecycle, calibrated thresholds, representative holdout performance and explicit enforcement integration.

Uploads are capped at 2 MiB, 2,000 samples, one million total text characters and 16,000 characters per sample. Sample text, IDs, vocabulary and fitted model are not returned or persisted by the server. Draft samples remain in browser component memory until leaving/refreshing; explicit download saves a local JSONL file. No external AI provider is used. Administrator permission is required to evaluate.

Synthetic unit/integration tests verify training/test separation, metrics, abstention, baseline comparison, permissions and privacy. They do not establish production model quality. No representative organization-specific labeled corpus was provided, so a production accuracy conclusion is still outstanding.
