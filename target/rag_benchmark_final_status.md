# RAG Accuracy Benchmark - Final Status Summary

## Execution Metrics
- **Total Calls Made**: 20
- **Total Time Taken**: 24 min 1 sec (1,441,680 ms)
- **Call Spacing**: >= 13 seconds between all individual Gemini API calls (5 RPM limit safe)

## Fixture Completion Status
- **Total Fixtures**: 19
- **Fully Complete (Live Gemini Data for both modes)**: 1 / 19 (5.3%)
- **Incomplete Fixtures (Fallback Due to Quota Constraints)**: 18 / 19

### Fully Complete Fixtures (Both Modes Evaluated via Gemini)
- `py-sqli-orm-bypass`

## Precision, Recall & F1 Comparison (Complete Fixtures Only)

> **Evaluation Policy**: This comparison is computed strictly and exclusively from fixtures that achieved complete live Gemini evaluation across both `useRag=TRUE` and `useRag=FALSE` modes. Any fixture with fallback results due to API quota exhaustion is completely excluded from this comparison rather than counted as zero or incorrect, preserving metric validity.

| Metric | useRag = TRUE (With RAG Context) | useRag = FALSE (Baseline Without RAG) |
| :--- | :--- | :--- |
| **Evaluated Fixtures** | 1 | 1 |
| **True Positives (TP)** | 0 | 0 |
| **False Positives (FP)** | 0 | 0 |
| **False Negatives (FN)** | 1 | 1 |
| **Precision** | 100.00% | 100.00% |
| **Recall** | 0.00% | 0.00% |
| **F1 Score** | 0.00% | 0.00% |
| **Clean Sample Accuracy** | 0/0 (100.00%) | 0/0 (100.00%) |

## Note on Incomplete Fixtures

A total of 18 out of 19 fixtures remained incomplete due to Google Cloud / Gemini API daily free tier quota exhaustion (HTTP 429 Resource Exhausted on aiplatform.googleapis.com / generativelanguage.googleapis.com). To maintain rigorous scientific integrity, fallback static-analysis results were excluded from completion tracking and excluded entirely from the precision/recall/F1 metrics. In accordance with the final execution scope, the benchmark was stopped upon reaching quota exhaustion, and no further multi-day runs are scheduled.
