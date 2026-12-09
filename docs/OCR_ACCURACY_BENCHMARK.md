# PaddleOCR Level 3 synthetic accuracy benchmark

Run `scripts/benchmark_ocr_level3.py` from the project directory with the server's
Python environment. It reads the configured OCR runtime in `.local/ocr.json` and
uses the actual worker, local PaddleOCR model, document extractors and payment
card policy evaluator. The fixture Python needs Pillow, python-docx, python-pptx
and ReportLab. Use `--fixture-python` when they live outside the default bundled
runtime. The benchmark generates samples in a temporary directory and reports
aggregate metrics and per-case status as JSON. It uses no real documents and
does not change the runtime settings, download models or save a policy.

```powershell
.\.venv\Scripts\python.exe .\scripts\benchmark_ocr_level3.py
```

The baseline covers PNG, JPEG, BMP and WebP, later TIFF/GIF frames, scanned and
mixed PDFs, and embedded pictures in DOCX/PPTX. Five synthetic challenges cover
low contrast, low resolution, blur and 90°/180° rotation. Negative controls are
ordinary text and a payment-like number with an invalid checksum. A corrupt PDF
is a separate failure control and is excluded from the accuracy denominators.

Four image cases run again through opt-in preprocessing. The fixture generator
applies grayscale autocontrast, threefold upscaling to the low-resolution image,
and sharpening to the blur case. The same configured worker evaluates both sets
of bytes. The installed model directory has the English model, and the benchmark
does not evaluate alternative language or accelerator profiles.

## Metrics and gates

- Recall measures detected positives divided by expected positives. Precision
  measures true positives divided by all positive detections. False-positive
  rate measures detected negatives divided by all expected negatives.
- Target character and word error rates measure edit distance divided by the
  annotated reference length, after case and whitespace normalization. For
  mixed documents, choose the closest OCR segment or joined OCR text. These
  target-region scores characterize the known sensitive line and can omit
  unrelated extraction errors elsewhere in a document.
- Baseline gates require at least 95% recall on the ten standard positives,
  zero false positives on the two baseline negatives, and correct page/frame/
  slide provenance on annotated formats. A corrupt PDF must yield an incomplete
  inspection and block under the benchmark's fail-closed policy.
- The prepared variant must match or improve paired recall and produce no false
  positives on its paired negative. A passing variant is a regression check.
  Adoption requires measured accuracy improvement on a representative holdout.
- Per-case time measures worker extraction, including startup for the first
  sample. Prepared samples run after baseline warmup. Preparation time and
  end-to-end API or endpoint time are outside these timings.

## Recorded Windows run

All six gates passed on November 6, 2026 with the configured English PaddleOCR
worker. The machine-readable result is `.local/ocr-level3-benchmark.json`.

| Run | True positives | False negatives | True negatives | False positives | Exact target lines | Target CER / WER | Median extraction | Maximum extraction |
| --- | ---: | ---: | ---: | ---: | ---: | --- | ---: | ---: |
| Baseline, 18 cases | 15 | 0 | 2 | 0 | 17/17 | 0% / 0% | 0.741 s | 8.342 s |
| Standard baseline subset | 10 | 0 | 1 | 0 | 11/11 | 0% / 0% | 0.891 s | 8.342 s |
| Paired baseline subset | 3 | 0 | 1 | 0 | 4/4 | 0% / 0% | 0.637 s | 0.756 s |
| Paired preprocessing | 3 | 0 | 1 | 0 | 4/4 | 0% / 0% | 0.653 s | 0.728 s |

The annotated second TIFF and GIF frames, first scanned PDF page, second mixed
PDF page and second slide were correctly attributed. The PPTX produced a correct
finding but remained partial with `office_part_unsupported`. The corrupt PDF
produced `content_unscannable` and was blocked as incomplete. The first PNG
included worker startup and took 8.342 seconds. The slowest subsequent baseline
case was the mixed PDF at 2.404 seconds.

The four preprocessing variants produced the same recognition and policy
outcomes as their baseline pairs. Their single-run timing differences provide no
reliable performance advantage. The benchmark does not justify changing the
default preprocessing. Recall and false-positive rate describe only these
synthetic fixtures, including two negative controls. A representative holdout
with more negatives, language and capture variation is needed for deployment
accuracy estimates. This source runtime benchmark does not exercise a packaged
agent or an independent Windows PC.
## Expanded corpus and final run

The final run added a scanned table with a synthetic payment identifier in a
data cell. OCR read the entire identifier, and the existing payment-card
classifier detected it. This fixture exercises text in a table cell. Complex
row reconstruction and cross-column EDM extraction need separate validation.

| Run | Positive detections | False positives | Exact targets | Target CER / WER | Median extraction | Cold extraction |
| --- | --- | --- | --- | --- | --- | --- |
| Expanded baseline, 19 cases | 16/16 | 0/2 | 18/18 | 0% / 0% | 0.810 s | 8.651 s |
| Paired baseline, 4 cases | 3/3 | 0/1 | 4/4 | 0% / 0% | 0.677 s | Warm |
| Paired preprocessing, 4 cases | 3/3 | 0/1 | 4/4 | 0% / 0% | 0.688 s | Warm |

All six gates passed again. Two of 19 inspections were incomplete (10.5%).
One was the deliberate corrupt PDF and one was the PPTX with an unsupported
Office part. There were zero OCR runtime failures. The warm maximum was
2.506 seconds. Final machine-readable
metrics are in `.local/ocr-level3-benchmark-final.json`.

## Packaged Windows release candidate

The expanded deterministic corpus ran against the packaged PaddleOCR 3.7.0
interpreter and worker on the development host using two configured CPU threads.
It contains 55 baseline files and four paired preprocessing controls. It is a
synthetic engineering corpus. The six original benchmark gates passed. The
expanded cases exposed three misses and therefore do not establish Level 3
accuracy for every layout.

| Detector | Detected / expected | False positives / negative controls | Incomplete |
| --- | ---: | ---: | ---: |
| Payment card | 16/16 | 0/2 | 2 |
| SSN | 3/3 | 0/3 | 1 |
| Employee pattern | 2/3 | 0/3 | 2 |
| Passport-like pattern | 3/3 | 0/3 | 2 |
| Whole-term keyword | 3/3 | 0/3 | 1 |
| Structured EDM | 2/4 | 0/8 | 1 |

| Format | Detected / expected | False positives / negative controls | Incomplete |
| --- | ---: | ---: | ---: |
| PNG | 12/14 | 0/5 | 0 |
| JPEG | 6/6 | 0/0 | 0 |
| BMP | 1/1 | 0/0 | 0 |
| WebP | 1/1 | 0/0 | 0 |
| TIFF | 1/1 | 0/5 | 0 |
| GIF | 1/1 | 0/1 | 0 |
| PDF | 2/2 | 0/5 | 2 |
| DOCX | 3/4 | 0/2 | 1 |
| PPTX | 2/2 | 0/4 | 6 |

Overall recall was 90.63% (29/32) with three false negatives and zero false
positives across 22 negatives. The deliberate corrupt PDF is excluded from
those denominators. Character error rate was 1.25%, word error rate was 0.97%,
and 53 of 54 annotated targets were exact. Nine of 55 files were incomplete,
including the corrupt PDF. There were zero OCR runtime failures. The
low-confidence DOCX employee case blocked through incomplete-inspection
handling. Both separate-column matching EDM tables completed OCR and were
allowed without matching. Recognized cells still need reliable row association.
Wrong digits, cross-record combinations and split identifiers did not match.
No fuzzy matching or digit replacement was introduced.

Cold start plus first extraction took 12.871 s and warm median extraction was
0.854 s. Valid PDFs took 2.10 to 3.98 s. The process used 146.125 CPU seconds
across measured baseline cases, averaging 1.85 logical cores during extraction.
Maximum sampled post-extraction worker-tree working set was 375.66 MiB. This
sample is distinct from peak memory during inference and excludes gateway and
agent processes. The earlier 19-file run recorded 8.615 s cold and 0.732 s
overall median with different run conditions. These timings do not establish a
regression or speedup. Fleet concurrency, peak memory under sustained load and
transfer latency percentiles remain unqualified. Machine-readable per-case
metrics are in .local/ocr-release-expanded-packaged.json.

A separate packaged workload smoke test inspected a six-page repeated-image
PDF from a cold worker in 13.470 s. The sampled peak worker-tree working set
during the request was 409.5 MiB. The overlapping request returned
ocr_worker_busy. A 16 MiB plus one byte input returned ocr_input_limit, and a
one-second cold deadline returned ocr_timeout. The next scan completed after
restoring the normal deadline. This run did not isolate the cache speedup or
measure sustained throughput and transfer latency percentiles. Evidence is
in .local/ocr-release-workload.log.
