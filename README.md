# 🛡️ AI Security Scanner

A static regex and AI-assisted security vulnerability auditing platform. Developers can paste single code snippets across **8 programming languages**, drag-and-drop multiple source files, or upload `.zip` archives to receive security audits.

The scanner analyzes code for vulnerabilities, calculates risk scores (0–100), categorizes issues by CWE and severity level, explains potential exploit vectors, renders interactive **Side-by-Side Before/After Code Diffs**, tracks local scan history, and generates client-side Markdown (.md) & PDF (.pdf) audit reports.

### 🌐 Live Demo
- **Frontend (Vercel)**: https://code-scanner-tawny.vercel.app/
- **Backend (Render)**: Deployed separately from `backend/Dockerfile` (`VITE_API_URL`). Free-tier cold starts may take `30–50s` on first request; if `GEMINI_API_KEY` is unset or Gemini calls fail/hit rate limits, scans automatically return results from `StaticAnalysisFallbackService` (4-CWE static regex analyzer). If the hosted backend is unreachable, live scans cannot execute.

---

## RAG Grounding in Action

**With RAG enabled** — findings are grounded in the CWE/OWASP knowledge base with clickable source citations:

![RAG enabled — finding with citation](docs/screenshots/rag-on.png)

Clicking a citation badge navigates to the authoritative source:

![MITRE CWE-89 definition page](docs/screenshots/citation-source.png)

**With RAG disabled** — the same vulnerability is still detected, but with no grounded citation trail:

![RAG disabled — no citation](docs/screenshots/rag-off.png)

---

## 📸 Architecture & System Workflow

```text
  ┌────────────────────────────────────────────────────────┐
  │                 React / TypeScript UI                  │
  │  • Single Snippet / Drag-and-Drop / ZIP Decompression  │
  │  • Multi-Language Demo Engine & Smart Dropdown Swap    │
  │  • Smooth Non-Flickering Audit Shell & Score Gauge     │
  └───────────────────────────┬────────────────────────────┘
                              │
                              ▼  HTTP POST /api/scan or /api/scan-batch
  ┌────────────────────────────────────────────────────────┐
  │             Spring Boot 3 / Java 21 Backend            │
  │  • In-Memory Caffeine Cache (SHA-256 Keyed, TTL 3600s) │
  │  • WebFlux WebClient Non-Blocking Gemini Integration   │
  │  • RAG Knowledge Base Service (25 CWE/OWASP Entries)   │
  └───────────────────────────┬────────────────────────────┘
                              │
             ┌────────────────┴────────────────┐
             ▼                                 ▼
┌───────────────────────────────┐   ┌───────────────────────────────┐
│     Primary AI Engine         │   │   Static Rule Fallback Engine │
│  Google Gemini API (JSON Schema│   │ Multi-Language Regex Scanner │
│  gemini-3.6-flash + RAG Context│   │ (CWE-89, 78, 798, 327 Rules)  │
└───────────────────────────────┘   └───────────────────────────────┘
```

---

## 🧠 How the System Works & Scoring Logic

### 1. Request Lifecycle & Dual-Engine Routing
1. **Payload Normalization & Hashing**: The backend receives source code and language context and computes a SHA-256 hash over `<language>:<trimmed_code>:rag=<useRag>` as a lookup key for an in-memory Caffeine cache (`com.github.ben-manes.caffeine`, max `1000` entries, default TTL `3600s` via `CACHE_TTL_SECONDS`).
2. **Dual-Engine Execution**:
   - **Primary Engine (Gemini AI + optional RAG)**: If `GEMINI_API_KEY` is configured (and not `"your_key_here"`), the backend optionally retrieves top-4 references from the CWE/OWASP knowledge base (`use_rag = true`, default) and prompts Gemini (`gemini-3.6-flash`, falling back to `gemini-flash-latest`) via Spring WebFlux `WebClient`, requesting JSON output.
   - **Fallback Engine (Rule-Based Analyzer)**: The backend routes to `StaticAnalysisFallbackService` whenever:
     1. `GEMINI_API_KEY` is missing, empty, or `"your_key_here"` (cached as `"fallback"`), **or**
     2. `GeminiScannerService.analyzeCodeWithGemini(...)` throws any exception (e.g., HTTP 401/403/404/429, network timeout, empty candidates, or JSON parse failure). In this error-triggered case, `ScanResponse.error` is populated with a fallback notice and the degraded response is **not** cached.
     The static fallback evaluates regex rules across all 8 languages for 4 categories:
     - **SQL Injection (`CWE-89`)**
     - **Command Injection (`CWE-78`)**
     - **Hardcoded Sensitive Credentials (`CWE-798`)**
     - **Weak / Broken Cryptography (`CWE-327`)**
     When `use_rag = true`, fallback findings are enriched with matching CWE reference metadata (`sources`) from `KnowledgeBaseService`.

---

### 2. Security Score & Risk Level Calculation

The overall Security Score is an integer from **0 to 100** (where `100` represents perfectly secure code and `0` indicates severe compromise).

#### A. Single Snippet Scoring Formula (Static Fallback Engine)
- **Base Score**: Starts at `100`.
- **Deduction Per Finding**: Each unique vulnerability category deducts **22 points**:
  $$\text{Score} = \max\left(10, 100 - (\text{Count of Unique Vulnerability Categories} \times 22)\right)$$
- **Example Calculation**:
  A demo snippet containing SQL Injection, Command Injection, Hardcoded Secrets, and MD5 Hashing has 4 unique vulnerability categories:
  $$\text{Score} = 100 - (4 \times 22) = 12 \quad (\text{CRITICAL Risk})$$

#### B. Gemini AI Scoring Logic
The AI model evaluates vulnerability severity, exploitability, and attack surface to assign a score from 0–100 based on standard CVSS impact metrics.

#### C. Batch Scan Score Aggregation
For multi-file or `.zip` archive scans, individual file scores are combined into an overall weighted average based on Lines of Code (LOC):
$$\text{Overall Score} = \operatorname{round}\left( \frac{\sum (\text{File Score}_i \times \text{LOC}_i)}{\sum \text{LOC}_i} \right)$$
The overall **Risk Level** adopts the highest (worst-case) severity level present across all files in the batch:
$$\text{Risk Level} = \max(\text{File Risk Levels}) \quad \text{where } \text{CRITICAL} > \text{HIGH} > \text{MEDIUM} > \text{LOW} > \text{SECURE}$$

#### D. Risk Level & UI Threshold Mapping
- **Backend Fallback `risk_level`**: `StaticAnalysisFallbackService` assigns `risk_level` from the **highest-severity finding present** (`critical > high > medium > low > secure`), independent of the numeric score (for example, a single `CWE-89` finding produces `score = 78` and `risk_level = "critical"`).
- **Frontend UI Theme & Headings (`ScanResults.tsx`)**:

| Score Range | Gauge Color Theme | Summary Heading |
| :--- | :--- | :--- |
| **85 – 100** | Emerald (`#34D399`) | `Security Status Excellent` |
| **60 – 84** | Amber (`#FBBF24`) | `Vulnerabilities Identified` |
| **50 – 59** | Orange (`#FB923C`) | `Vulnerabilities Identified` |
| **35 – 49** | Orange (`#FB923C`) | `Critical Risk Detected` |
| **0 – 34** | Rose (`#F87171`) | `Critical Risk Detected` |

---

## ✨ Features & Capabilities

### 1. Multi-Language Support & Smart Demo Engine
- **8 Supported Languages**: Full syntax and vulnerability scanning support for **Python**, **JavaScript**, **TypeScript**, **PHP**, **Java**, **Go**, **SQL**, and **Bash**.
- **Idiomatic Vulnerability Demo Snippets**: Pre-loaded demo code templates for all 8 languages, each containing 4 real-world CWE-mappable vulnerability patterns (evaluating to a consistent score of 12 for easy testing).
- **Smart Non-Destructive Demo Swap**: Consolidated **Load Demo** button in the source panel toolbar allows instant 1-click loading across all 8 languages. Changing the language dropdown automatically updates the editor content to that language's demo snippet **only if** the editor currently contains an unmodified demo. If you type or edit custom code, changing the dropdown updates the language detection context while keeping your custom code untouched.

### 2. Smooth & Persistent UI (Zero-Flicker Architecture)
- **Persistent Panel Shell**: The Audit Report panel shell, header bar, and export toolbar remain mounted during scanning, eliminating unmount/remount flickering.
- **Continuous Score Gauge Animation**: A smooth spring/lerp loop animates the score ring smoothly between values (e.g. 65 → 85) without dropping to 0.
- **Live Re-Scanning Banner**: Displays an animated live scanning indicator banner over existing results during re-scans.

### 3. Interactive Findings & Remediation Diffs
- **Side-by-Side Before/After Code Diff**: Visualizes recommended security fixes alongside original code snippets using an interactive **Side-by-Side vs. Unified** diff viewer (`react-diff-viewer-continued`).
- **Interactive Multi-Select Severity Badges**: Filter findings instantly by clicking Critical, High, Medium, or Low count badges.
- **Client-Side PDF & Markdown Export**: Download audit reports as formatted `.md` or `.pdf` files generated client-side (`jsPDF`).

### 4. Multi-File ZIP Extraction & Audit History
- **Client-Side ZIP Extraction**: Drag-and-drop `.zip` archives or multiple files to extract code files (`JSZip`) and execute batch auditing.
- **Per-File Accordion Breakdown**: Displays individual file scores, risk levels, and vulnerability breakdowns for batch scans.
- **LocalStorage Audit History & Analytics**: Persists scan history locally with a Recharts risk trend chart.

---

## ⚠️ System Guardrails & Resource Limits

| Guardrail / Limit | Threshold Value | Enforcement Scope & Description |
| :--- | :--- | :--- |
| **Single File Size Limit** | `1 MB` max per file | Client-side guardrail preventing browser memory exhaustion. |
| **Batch / ZIP Archive Limit** | `10 MB` max total | Maximum aggregate payload size for multi-file selections or compressed `.zip` archives. |
| **Backend Rate Limit** | `10 RPM / IP` (`RATE_LIMIT_PER_MINUTE`) | In-memory per-IP sliding 60s window enforced by `RateLimiterFilter` on `/api/scan` and `/api/scan-batch` (no backend RPD cap). |
| **In-Memory Cache TTL** | `1 Hour` (`3600s`, max `1000` entries) | SHA-256 payload key caches successful Gemini scans and no-key fallback scans in Caffeine. |
| **LocalStorage History Cap** | `20 most recent scans` | Automatically caps stored audit history entries. |
| **History Storage Scope** | `100-char preview + full ScanResponse` | Stores scan metadata, a 100-character `snippet_preview`, and the returned `ScanResponse` JSON (`results`, including `fix_code` and `description`) in `localStorage`. |

---

## ⚠️ Known Issues & Limitations

- **Live Gemini Benchmark Incomplete & Unverified RAG Lift**: On the free-tier `20`-call budget, `RagAccuracyBenchmarkTest` completed only **2 of 19** fixtures across both modes (`py-sqli-orm-bypass`, `java-secrets-rsa`) due to `30s` read timeouts on `gemini-3.6-flash` and `503 Service Unavailable` responses on `gemini-flash-latest` retries (`17` fixtures incomplete; `0` clean fixtures evaluated). Live RAG lift over non-RAG remains unverified.
- **Knowledge Base Embeddings**: `cwe_owasp_knowledge_base.json` stores 25 reference entries (20 CWEs, 5 OWASP Top 10:2021 categories) without precomputed Gemini embeddings, so `KnowledgeBaseService` uses 128-dimensional token-hash pseudo-embeddings (`0.6` weight) combined with lexical keyword scoring (`0.4` weight).
- **Fallback Scope**: `StaticAnalysisFallbackService` uses line-by-line regex rules covering 4 CWE classes (`CWE-89`, `CWE-78`, `CWE-798`, `CWE-327`); multi-line constructs and other CWE classes require the live Gemini engine.

---

## 🛠️ Tech Stack

* **Frontend**: React 18, TypeScript, Tailwind CSS, Vite, `recharts`, `react-diff-viewer-continued`, `jsPDF`, `JSZip`, Lucide Icons
* **Backend**: Java 21, Spring Boot 3.2.3, Maven, WebFlux (WebClient), Caffeine Cache
* **AI Engine**: Google Gemini API (`gemini-3.6-flash`, falling back to `gemini-flash-latest`)
* **RAG Retrieval (`KnowledgeBaseService`)**: 128-dimensional token-hash pseudo-embeddings (`0.6` weight) + lexical keyword scoring (`0.4` weight) across a curated 25-entry CWE / OWASP Top 10:2021 knowledge base (`cwe_owasp_knowledge_base.json`). *(An optional `gemini-embedding-001` query path exists in code, but is inactive because `cwe_owasp_knowledge_base.json` stores no precomputed vectors.)*

### RAG Integration

When `use_rag = true`, retrieved CWE / OWASP entries from `KnowledgeBaseService` are injected into the Gemini prompt as context (`context injection`), and findings can be annotated with matching `sources` (`cwe_id`, `title`, `url`).

#### Live & Offline Benchmark Status

- **Live Gemini Accuracy Benchmark (`RagAccuracyBenchmarkTest`)**: Ran against the live Gemini API with a `20`-call budget (`>= 13s` spacing; `11 min 35 sec`). Completed **2 / 19** fixtures (`py-sqli-orm-bypass`, `java-secrets-rsa`) before `30s` timeouts on `gemini-3.6-flash` and `503` retries on `gemini-flash-latest` exhausted the 20-call budget (`17` incomplete; `0/0` clean fixtures evaluated → `N/A (0/0)`). On those 2 fixtures, both `useRag = TRUE` and `useRag = FALSE` scored `2 TP, 0 FP, 0 FN` (`100.00%` precision, `100.00%` recall, `100.00%` F1); sample size is too small to establish RAG lift.
- **Live Citation Regression (`RagCitationRegressionTest` / `RagBenchmarkTest`)**: **not run** in this audit (requires `GEMINI_API_KEY`; otherwise falls back to `StaticAnalysisFallbackService`).
- **Offline Knowledge Base Retrieval (`KnowledgeBaseService`)**: `Recall@1 = 15/15` (`Recall@4 = 15/15`) across the 15 vulnerable fixtures in `rag_accuracy_fixtures.json` using 128-dim token-hash vectors and lexical scoring.
- **Offline Static Fallback Evaluation (`StaticAnalysisFallbackServiceTest`)**: Verified in this audit across all **19** fixtures in `backend/src/test/resources/rag_accuracy_fixtures.json` (**100.00% precision** `15/15`, **100.00% recall** `15/15`, **4/4** clean fixtures with 0 false positives) and **10** held-out fixtures in `backend/src/test/resources/held_out_fallback_fixtures.json` (**10/10** passing).

---

## 📂 Project Structure

```text
security-scanner/
├── .github/
│   └── workflows/
│       └── ci.yml         # GitHub Actions CI/CD pipeline (JUnit, frontend build, Docker)
├── docs/
│   └── screenshots/       # RAG grounding UI screenshots
├── backend/
│   ├── src/
│   │   ├── main/          # Java 21 Spring Boot source + cwe_owasp_knowledge_base.json
│   │   └── test/          # Offline JUnit 5 tests, @Tag("live") benchmarks, & JSON fixtures
│   ├── pom.xml            # Maven project & dependency declarations
│   └── Dockerfile         # Multi-stage Docker build image definition
└── frontend/
    ├── src/
    │   ├── App.tsx        # Main application layout, scan state & history persistence
    │   ├── index.css      # Core design tokens, typography tiers & Apple motion keyframes
    │   ├── demoSnippets.ts# Multi-language demo code templates & smart snippet detection
    │   ├── api/
    │   │   └── scanner.ts # Typed API client for single & batch scan requests
    │   └── components/
    │       ├── CodeEditor.tsx        # Code editor panel with JSZip extraction & multi-language dropdown
    │       ├── ScanResults.tsx       # Scorecard dashboard, severity filters, per-file breakdown & export
    │       ├── VulnCard.tsx          # Security card with side-by-side ReactDiffViewer
    │       └── ScanHistoryPanel.tsx  # Audit history panel with Recharts trend chart
    ├── package.json       # Node package manager configuration
    ├── vite.config.ts     # Vite builder configuration
    └── tailwind.config.js # Tailwind CSS design system extensions
```

---

## ⚙️ Installation & Local Setup

### Prerequisites
Ensure you have **Java 21 (JDK)**, **Maven 3.9+**, and **Node.js 18+** installed.

### 1. Backend Setup (Java Spring Boot)

1. Navigate to the backend directory:
   ```bash
   cd backend
   ```
2. Build the application with Maven:
   ```bash
   mvn clean package
   ```
3. Run the Spring Boot application:
   ```bash
   java -jar target/backend-java-1.0.0.jar
   ```
   *Backend service runs at `http://localhost:8000`.*


### 2. Frontend Setup

1. Open a new terminal and navigate to the frontend directory:
   ```bash
   cd ../frontend
   ```
2. Install packages:
   ```bash
   npm install
   ```
3. Start the Vite development server:
   ```bash
   npm run dev
   ```
   *Frontend application runs at `http://localhost:5173`.*

---

## 🧪 How to Test the Scanner

### Automated Backend Tests (JUnit 5)

The Java backend uses **JUnit 5 (JUnit Jupiter)** via `spring-boot-starter-test` and `maven-surefire-plugin`:

- **Offline Unit & Fixture Tests** (no API key required):
  - `KnowledgeBaseServiceTest` — verifies CWE/OWASP knowledge base loading (25 entries), cosine similarity calculations (including dimension mismatch handling), and offline context retrieval.
  - `StaticAnalysisFallbackServiceTest` — validates the regex-based static fallback analyzer against all 19 fixtures in `src/test/resources/rag_accuracy_fixtures.json` (checking all expected CWEs and 0 false positives on clean fixtures) and 10 held-out fixtures in `src/test/resources/held_out_fallback_fixtures.json`.
- **Live Gemini API Benchmark & Regression Tests (`@Tag("live")`)** (requires `GEMINI_API_KEY`; `RagAccuracyBenchmarkTest` also checks `GEMINI_BENCHMARK_API_KEY` and paces calls at `>= 13s`):
  - `RagAccuracyBenchmarkTest` — evaluates `CodeScannerService` with `useRag = true` vs. `false` against `rag_accuracy_fixtures.json`.
  - `RagCitationRegressionTest` (and `RagBenchmarkTest`) — exercises `CodeScannerService` on 8 multi-language samples with and without RAG.

Run the offline unit tests from `backend/` (`pom.xml` excludes `@Tag("live")` by default via `surefire.excludedGroups=live`):
```bash
mvn test
```
Or target the offline test classes explicitly:
```bash
mvn test -Dtest=KnowledgeBaseServiceTest,StaticAnalysisFallbackServiceTest
```

Run the live Gemini API tests (requires `GEMINI_API_KEY` and consumes API quota; up to 2400s timeout):
```bash
mvn test -Dsurefire.excludedGroups=none -Dgroups=live
```

### CI/CD Pipeline (GitHub Actions)

Automated checks run via [`.github/workflows/ci.yml`](.github/workflows/ci.yml) on every `push` to `main`, `pull_request` targeting `main`, or manual `workflow_dispatch`:

- **`backend-ci`**: Sets up JDK 21 (Temurin) with Maven caching, runs the offline JUnit 5 suite (`KnowledgeBaseServiceTest`, `StaticAnalysisFallbackServiceTest`), packages the Spring Boot JAR, and uploads Surefire test reports as an artifact.
- **`frontend-ci`**: Sets up Node.js 20 with npm caching, installs dependencies via `npm ci`, runs `npx tsc --noEmit`, and builds the production Vite bundle (`npm run build`).
- **`docker-build`**: Runs on `main` pushes after `backend-ci` and `frontend-ci` pass, verifying that `backend/Dockerfile` builds cleanly with Docker Buildx.

### Manual UI Testing

1. Launch both backend and frontend servers.
2. Select any language from the dropdown (**Python**, **JavaScript**, **TypeScript**, **PHP**, **Java**, **Go**, **SQL**, or **Bash**) or click **"Load Demo"** to see instant smart demo swapping.
3. Click **"Scan Code"** to trigger a security audit.
4. Upload multiple files or a `.zip` archive to test **Batch Audit Mode**.
5. Inspect the score ring gauge, click **"Before / After Code Diff"** to view side-by-side remediation fixes, filter findings by severity badges, check history analytics, and export reports as Markdown or PDF.

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

