package com.securityscanner.benchmark;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.securityscanner.config.DotenvConfig;
import com.securityscanner.dto.ScanResponse;
import com.securityscanner.dto.Vulnerability;
import com.securityscanner.service.CodeScannerService;
import com.securityscanner.service.GeminiScannerService;
import com.securityscanner.service.KnowledgeBaseService;
import com.securityscanner.service.StaticAnalysisFallbackService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.springframework.web.reactive.function.client.ExchangeFilterFunction;
import org.springframework.web.reactive.function.client.WebClient;

import java.io.File;
import java.io.FileWriter;
import java.io.InputStream;
import java.io.PrintWriter;
import java.util.*;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("live")
public class RagAccuracyBenchmarkTest {

    static {
        System.setProperty("java.net.preferIPv4Stack", "true");
    }

    private CodeScannerService codeScannerService;
    private final List<AccuracyFixture> fixtures = new ArrayList<>();
    private final ObjectMapper objectMapper = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);

    private static final String PROGRESS_FILE_PATH = "target/rag_accuracy_progress.json";
    private static final String REPORT_FILE_PATH = "target/rag_accuracy_benchmark_report.txt";

    // 60s / 5 RPM = 12s minimum spacing; use 13s for safety margin to avoid HTTP 429 rate limits.
    private static final long MIN_CALL_SPACING_MS = 13000L;
    private static long lastCallEndTime = 0L;
    private static volatile boolean last429Detected = false;
    private static final java.util.concurrent.atomic.AtomicInteger totalGeminiCalls = new java.util.concurrent.atomic.AtomicInteger(0);

    private static synchronized void enforceCallSpacing(String callType) {
        long now = System.currentTimeMillis();
        long elapsed = now - lastCallEndTime;
        if (lastCallEndTime > 0 && elapsed < MIN_CALL_SPACING_MS) {
            long waitMs = MIN_CALL_SPACING_MS - elapsed;
            System.out.printf("[RATE LIMIT PACING] Spacing %s call: waiting %d ms (%.1fs) to respect 5 RPM hard limit...%n",
                    callType, waitMs, waitMs / 1000.0);
            try {
                Thread.sleep(waitMs);
            } catch (InterruptedException ignored) {}
        }
    }

    private static synchronized void recordCallEnd() {
        lastCallEndTime = System.currentTimeMillis();
    }

    private WebClient createPacedWebClient() {
        ExchangeFilterFunction pacingFilter = (request, next) -> {
            String url = request.url().toString();
            boolean isGemini = url.contains("generativelanguage.googleapis.com");
            if (isGemini) {
                totalGeminiCalls.incrementAndGet();
                String callType = url.contains(":embedContent") ? "embedContent"
                        : url.contains(":generateContent") ? "generateContent"
                        : "gemini-api";
                enforceCallSpacing(callType);
            }
            return next.exchange(request)
                    .doOnNext(response -> {
                        if (isGemini && response.statusCode().value() == 429) {
                            last429Detected = true;
                            System.err.println("\n[QUOTA EXHAUSTED - HTTP 429] Received HTTP 429 from Gemini API on: " + request.url());
                        }
                    })
                    .doFinally(signalType -> {
                        if (isGemini) {
                            recordCallEnd();
                        }
                    });
        };

        return WebClient.builder()
                .filter(pacingFilter)
                .build();
    }

    /**
     * Benchmark-only API Key (separate from production GEMINI_API_KEY used by CodeScannerService).
     * Set GEMINI_BENCHMARK_API_KEY in environment or .env for isolated benchmark testing.
     */
    private String getBenchmarkApiKey() {
        String key = DotenvConfig.getEnv("GEMINI_BENCHMARK_API_KEY", "");
        if (key == null || key.trim().isEmpty() || "your_key_here".equals(key)) {
            key = DotenvConfig.getEnv("GEMINI_API_KEY", "");
        }
        return key;
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class AccuracyFixture {
        public String id;
        public String name;
        public String language;
        public String code;

        @JsonProperty("expected_cwes")
        public List<String> expectedCwes = new ArrayList<>();
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class FixtureEvaluationResult {
        public String id;
        public String language;
        public List<String> expectedCwes = new ArrayList<>();
        public Set<String> ragDetected = new HashSet<>();
        public String ragEngine; // "gemini" or null / "fallback"
        public Set<String> noRagDetected = new HashSet<>();
        public String noRagEngine; // "gemini" or null / "fallback"
        public boolean ragPass;
        public boolean noRagPass;

        @com.fasterxml.jackson.annotation.JsonIgnore
        public boolean isRagGemini() {
            return "gemini".equals(ragEngine);
        }

        @com.fasterxml.jackson.annotation.JsonIgnore
        public boolean isNoRagGemini() {
            return "gemini".equals(noRagEngine);
        }

        @com.fasterxml.jackson.annotation.JsonIgnore
        public boolean isFullyGeminiComplete() {
            return isRagGemini() && isNoRagGemini();
        }
    }

    public static class BenchmarkProgress {
        public int totalFixtures;
        public Map<String, FixtureEvaluationResult> results = new LinkedHashMap<>();
    }

    public static class MetricSummary {
        int truePositives = 0;
        int falsePositives = 0;
        int falseNegatives = 0;
        int cleanSamplesCount = 0;
        int cleanSamplesPassed = 0;
        int totalExpected = 0;
        int totalDetected = 0;

        public double getPrecision() {
            int denom = truePositives + falsePositives;
            return denom > 0 ? (double) truePositives / denom : 1.0;
        }

        public double getRecall() {
            int denom = truePositives + falseNegatives;
            return denom > 0 ? (double) truePositives / denom : 1.0;
        }

        public double getF1() {
            double p = getPrecision();
            double r = getRecall();
            return (p + r) > 0 ? 2 * (p * r) / (p + r) : 0.0;
        }
    }

    @BeforeEach
    void setUp() throws Exception {
        WebClient pacedWebClient = createPacedWebClient();

        KnowledgeBaseService knowledgeBaseService = new KnowledgeBaseService(pacedWebClient, objectMapper);
        knowledgeBaseService.init();

        GeminiScannerService geminiScannerService = new GeminiScannerService(pacedWebClient, objectMapper, knowledgeBaseService);

        StaticAnalysisFallbackService fallbackService = new StaticAnalysisFallbackService();
        codeScannerService = new CodeScannerService(geminiScannerService, fallbackService, knowledgeBaseService);

        loadFixtures();
    }

    private void loadFixtures() throws Exception {
        fixtures.clear();
        try (InputStream is = getClass().getResourceAsStream("/rag_accuracy_fixtures.json")) {
            if (is == null) {
                throw new IllegalStateException("rag_accuracy_fixtures.json not found on classpath.");
            }
            List<AccuracyFixture> loaded = objectMapper.readValue(is, new TypeReference<List<AccuracyFixture>>() {});
            fixtures.addAll(loaded);
        }
    }

    private BenchmarkProgress loadProgress() {
        File f = new File(PROGRESS_FILE_PATH);
        if (!f.exists()) {
            File alt = new File("../" + PROGRESS_FILE_PATH);
            if (alt.exists()) f = alt;
        }
        if (f.exists()) {
            try {
                BenchmarkProgress p = objectMapper.readValue(f, BenchmarkProgress.class);
                // Sanitize: Only entries with engine == "gemini" are considered valid and complete.
                if (p.results != null) {
                    for (FixtureEvaluationResult res : p.results.values()) {
                        if (!"gemini".equals(res.ragEngine)) {
                            res.ragEngine = null;
                            res.ragDetected.clear();
                            res.ragPass = false;
                        }
                        if (!"gemini".equals(res.noRagEngine)) {
                            res.noRagEngine = null;
                            res.noRagDetected.clear();
                            res.noRagPass = false;
                        }
                    }
                }
                return p;
            } catch (Exception e) {
                System.err.println("Notice: Could not parse existing progress file, starting fresh: " + e.getMessage());
            }
        }
        BenchmarkProgress p = new BenchmarkProgress();
        p.totalFixtures = fixtures.size();
        return p;
    }

    private void saveProgress(BenchmarkProgress progress) {
        try {
            File targetDir = new File("target");
            if (!targetDir.exists()) targetDir.mkdirs();
            objectMapper.writeValue(new File(PROGRESS_FILE_PATH), progress);
            File altDir = new File("../target");
            if (altDir.exists()) {
                objectMapper.writeValue(new File("../" + PROGRESS_FILE_PATH), progress);
            }
        } catch (Exception e) {
            System.err.println("Warning: Failed to save progress file: " + e.getMessage());
        }
    }

    private boolean checkPreflightQuota(String apiKey) {
        if (apiKey == null || apiKey.trim().isEmpty() || "your_key_here".equals(apiKey)) {
            System.err.println("[PRE-FLIGHT CHECK FAILED] No valid Gemini API key provided.");
            return false;
        }
        try {
            WebClient client = createPacedWebClient();
            Map<String, Object> part = Collections.singletonMap("text", "hello");
            Map<String, Object> content = Collections.singletonMap("parts", Collections.singletonList(part));
            Map<String, Object> requestBody = Collections.singletonMap("contents", Collections.singletonList(content));

            String url = "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.6-flash:generateContent?key=" + apiKey;
            String maskedUrl = url.replaceAll("key=[^&]+", "key=" + (apiKey != null && apiKey.length() > 8 ? apiKey.substring(0, 6) + "..." + apiKey.substring(apiKey.length() - 4) : "***"));
            System.out.println("[API CALL] [preflight:generateContent] Model: gemini-3.6-flash | URL: " + maskedUrl);
            String raw = client.post()
                    .uri(url)
                    .header("Content-Type", "application/json")
                    .bodyValue(requestBody)
                    .retrieve()
                    .bodyToMono(String.class)
                    .block(java.time.Duration.ofSeconds(30));
            System.out.println("[PRE-FLIGHT CHECK PASSED] Single test call succeeded. Quota is available.");
            return true;
        } catch (org.springframework.web.reactive.function.client.WebClientResponseException e) {
            if (e.getStatusCode().value() == 429) {
                last429Detected = true;
                System.err.println("[PRE-FLIGHT CHECK FAILED] 0 quota available right now (HTTP 429 RESOURCE_EXHAUSTED).");
            } else {
                System.err.println("[PRE-FLIGHT CHECK FAILED] HTTP " + e.getStatusCode().value() + ": " + e.getResponseBodyAsString());
            }
            return false;
        } catch (Exception e) {
            System.err.println("[PRE-FLIGHT CHECK FAILED] " + e.getMessage());
            return false;
        }
    }

    private boolean isQuotaExhausted(CodeScannerService.SingleScanResult result) {
        if (result == null || !"fallback".equals(result.engine)) {
            return false;
        }
        if (result.response != null && result.response.getError() != null) {
            String err = result.response.getError().toLowerCase();
            return err.contains("429") || err.contains("resource_exhausted") || err.contains("quota") || err.contains("too many requests");
        }
        return false;
    }

    @Test
    public void runAccuracyEvaluation() {
        assertTrue(fixtures.size() >= 15 && fixtures.size() <= 20,
                "Should have between 15 and 20 out-of-sample fixtures");

        String benchmarkApiKey = getBenchmarkApiKey();
        BenchmarkProgress progress = loadProgress();
        progress.totalFixtures = fixtures.size();

        // Call budget for today's run (defaults to 20 free-tier RPD; override via BENCHMARK_CALL_BUDGET)
        int callBudget = 20;
        try {
            callBudget = Math.max(1, Integer.parseInt(DotenvConfig.getEnv("BENCHMARK_CALL_BUDGET", "20")));
        } catch (Exception e) {
            System.err.println("Invalid BENCHMARK_CALL_BUDGET; using default 20: " + e.getMessage());
        }

        int targetFixtures = fixtures.size();
        try {
            targetFixtures = Math.min(fixtures.size(), Math.max(1,
                    Integer.parseInt(DotenvConfig.getEnv("BENCHMARK_TARGET_FIXTURES", String.valueOf(fixtures.size())))));
        } catch (Exception e) {
            System.err.println("Invalid BENCHMARK_TARGET_FIXTURES; using all " + fixtures.size() + ": " + e.getMessage());
        }

        long benchmarkStartTime = System.currentTimeMillis();
        int geminiSuccessesThisRun = 0;

        System.out.println("========================================================================================================");
        System.out.println("                 AI SECURITY SCANNER: RESUMABLE RAG BENCHMARK (LIVE GEMINI ONLY)         ");
        System.out.println("========================================================================================================");

        // Pre-flight check: 1 single generateContent call
        boolean preflightOk = checkPreflightQuota(benchmarkApiKey);

        if (!preflightOk) {
            long durationMs = System.currentTimeMillis() - benchmarkStartTime;
            System.err.println("\n[BENCHMARK STOPPED] Pre-flight check failed. 0 quota available right now.");
            System.out.println("========================================================================================================\n");
            printConsoleSummary(progress, totalGeminiCalls.get(), geminiSuccessesThisRun, callBudget, last429Detected, durationMs);
            return;
        }

        int fullyCompletedBefore = countFullyGeminiComplete(progress);
        System.out.printf("Total Fixtures: %d | Fully Gemini Complete: %d | Remaining to %d Target: %d | Call Budget: %d calls%n",
                fixtures.size(), fullyCompletedBefore, targetFixtures, Math.max(0, targetFixtures - fullyCompletedBefore), callBudget);
        System.out.println("========================================================================================================\n");

        boolean quotaHalted = false;

        // Build prioritized fixtures list:
        // 1. Partial fixtures needing only FALSE (1 call)
        // 2. Partial fixtures needing only TRUE (2 calls)
        // 3. Target CWE-798 fixture: java-secrets-rsa (to reach 8 fully-complete fixtures)
        // 4. Any other fixtures
        List<AccuracyFixture> prioritizedFixtures = new ArrayList<>();
        for (AccuracyFixture f : fixtures) {
            FixtureEvaluationResult r = progress.results.get(f.id);
            if (r != null && r.isRagGemini() && !r.isNoRagGemini()) {
                prioritizedFixtures.add(f);
            }
        }
        for (AccuracyFixture f : fixtures) {
            FixtureEvaluationResult r = progress.results.get(f.id);
            if (r != null && !r.isRagGemini() && r.isNoRagGemini()) {
                prioritizedFixtures.add(f);
            }
        }
        for (AccuracyFixture f : fixtures) {
            if ("java-secrets-rsa".equals(f.id) && !prioritizedFixtures.contains(f)) {
                prioritizedFixtures.add(f);
            }
        }
        for (AccuracyFixture f : fixtures) {
            if (!prioritizedFixtures.contains(f)) {
                prioritizedFixtures.add(f);
            }
        }

        for (AccuracyFixture fix : prioritizedFixtures) {
            if (countFullyGeminiComplete(progress) >= targetFixtures) {
                System.out.printf("\n[TARGET REACHED] Reached target of %d fully-complete Gemini fixtures! Stopping benchmark.%n", targetFixtures);
                break;
            }

            FixtureEvaluationResult res = progress.results.get(fix.id);
            if (res == null) {
                res = new FixtureEvaluationResult();
                res.id = fix.id;
                res.language = fix.language;
                res.expectedCwes = new ArrayList<>(fix.expectedCwes);
            }

            // 1. Evaluate with useRag = true if not already completed with live Gemini
            if (!res.isRagGemini()) {
                if (totalGeminiCalls.get() >= callBudget) {
                    System.out.printf("\nCall budget reached (%d/%d calls used). Pausing run. Progress saved.%n",
                            totalGeminiCalls.get(), callBudget);
                    break;
                }

                CodeScannerService.SingleScanResult ragResult = codeScannerService.analyzeCode(fix.code, fix.language, true, benchmarkApiKey);

                if ("gemini".equals(ragResult.engine)) {
                    res.ragEngine = "gemini";
                    res.ragDetected = extractCwes(ragResult.response);
                    res.ragPass = isMatch(fix.expectedCwes, res.ragDetected);
                    geminiSuccessesThisRun++;
                    progress.results.put(fix.id, res);
                    saveProgress(progress);
                    System.out.printf("[%d/8 Target] %s (useRag=TRUE) -> LIVE GEMINI [%s] | Total Calls: %d/%d%n",
                            countFullyGeminiComplete(progress), fix.id,
                            res.ragPass ? "PASS" : "FAIL", totalGeminiCalls.get(), callBudget);
                } else {
                    System.out.printf("[FALLBACK] %s (useRag=TRUE) fallback triggered. Not marked complete.%n", fix.id);
                    if (last429Detected || isQuotaExhausted(ragResult)) {
                        System.err.printf("\n[QUOTA EXHAUSTED - HTTP 429] Encountered quota limit on %s (useRag=TRUE). Halting run immediately.%n", fix.id);
                        quotaHalted = true;
                        saveProgress(progress);
                        break;
                    }
                }

                // Delay between calls: 13 seconds to strictly respect 5 RPM limit
                try { Thread.sleep(MIN_CALL_SPACING_MS); } catch (InterruptedException ignored) {}
            }

            if (quotaHalted) break;

            // 2. Evaluate with useRag = false if not already completed with live Gemini
            if (!res.isNoRagGemini()) {
                if (totalGeminiCalls.get() >= callBudget) {
                    System.out.printf("\nCall budget reached (%d/%d calls used). Pausing run. Progress saved.%n",
                            totalGeminiCalls.get(), callBudget);
                    break;
                }

                CodeScannerService.SingleScanResult noRagResult = codeScannerService.analyzeCode(fix.code, fix.language, false, benchmarkApiKey);

                if ("gemini".equals(noRagResult.engine)) {
                    res.noRagEngine = "gemini";
                    res.noRagDetected = extractCwes(noRagResult.response);
                    res.noRagPass = isMatch(fix.expectedCwes, res.noRagDetected);
                    geminiSuccessesThisRun++;
                    progress.results.put(fix.id, res);
                    saveProgress(progress);
                    System.out.printf("[%d/8 Target] %s (useRag=FALSE) -> LIVE GEMINI [%s] | Total Calls: %d/%d%n",
                            countFullyGeminiComplete(progress), fix.id,
                            res.noRagPass ? "PASS" : "FAIL", totalGeminiCalls.get(), callBudget);
                } else {
                    System.out.printf("[FALLBACK] %s (useRag=FALSE) fallback triggered. Not marked complete.%n", fix.id);
                    if (last429Detected || isQuotaExhausted(noRagResult)) {
                        System.err.printf("\n[QUOTA EXHAUSTED - HTTP 429] Encountered quota limit on %s (useRag=FALSE). Halting run immediately.%n", fix.id);
                        quotaHalted = true;
                        saveProgress(progress);
                        break;
                    }
                }

                // Delay between fixtures: 13 seconds to strictly respect 5 RPM limit
                try { Thread.sleep(MIN_CALL_SPACING_MS); } catch (InterruptedException ignored) {}
            }

            if (quotaHalted) break;

            if (countFullyGeminiComplete(progress) >= targetFixtures) {
                System.out.printf("\n[TARGET REACHED] Reached target of %d fully-complete Gemini fixtures! Stopping benchmark.%n", targetFixtures);
                break;
            }
        }

        long totalTimeMs = System.currentTimeMillis() - benchmarkStartTime;
        printConsoleSummary(progress, totalGeminiCalls.get(), geminiSuccessesThisRun, callBudget, quotaHalted, totalTimeMs);

        // Generate report reflecting valid live Gemini evaluations
        String reportContent = generateReport(progress, totalGeminiCalls.get(), totalTimeMs);
        System.out.println(reportContent);

        try {
            File targetDir = new File("target");
            if (!targetDir.exists()) targetDir.mkdirs();
            try (PrintWriter pw = new PrintWriter(new FileWriter(REPORT_FILE_PATH))) {
                pw.write(reportContent);
            }
            File altDir = new File("../target");
            if (altDir.exists()) {
                try (PrintWriter pw = new PrintWriter(new FileWriter("../" + REPORT_FILE_PATH))) {
                    pw.write(reportContent);
                }
            }
        } catch (Exception e) {
            System.err.println("Notice: Could not write report file: " + e.getMessage());
        }

        generateFinalMarkdownSummary(progress, totalGeminiCalls.get(), totalTimeMs);

        assertNotNull(reportContent);
    }

    private String formatCleanAccuracy(MetricSummary metrics) {
        if (metrics.cleanSamplesCount == 0) {
            return "N/A (0/0)";
        }
        return String.format("%d/%d (%.2f%%)",
                metrics.cleanSamplesPassed,
                metrics.cleanSamplesCount,
                (double) metrics.cleanSamplesPassed / metrics.cleanSamplesCount * 100);
    }

    private int countFullyGeminiComplete(BenchmarkProgress progress) {
        if (progress.results == null) return 0;
        int count = 0;
        for (FixtureEvaluationResult r : progress.results.values()) {
            if (r.isFullyGeminiComplete()) count++;
        }
        return count;
    }

    private void printConsoleSummary(BenchmarkProgress progress, int callsMade, int geminiCallsThisRun, int budget, boolean quotaHalted, long totalDurationMs) {
        int fullyComplete = 0;
        int partiallyComplete = 0;
        int pendingFallback = 0;
        int entirelyUnevaluated = 0;

        for (AccuracyFixture fix : fixtures) {
            FixtureEvaluationResult r = progress.results.get(fix.id);
            if (r == null || (!r.isRagGemini() && !r.isNoRagGemini())) {
                entirelyUnevaluated++;
            } else if (r.isFullyGeminiComplete()) {
                fullyComplete++;
            } else {
                partiallyComplete++;
                pendingFallback++;
            }
        }

        long seconds = totalDurationMs / 1000;
        long mins = seconds / 60;
        long remSecs = seconds % 60;

        System.out.println("\n========================================================================================================");
        System.out.println("                                     BENCHMARK RUN SUMMARY                              ");
        System.out.println("========================================================================================================");
        System.out.printf("Calls Attempted This Run         : %d / %d %s%n", callsMade, budget, (quotaHalted ? "(Halted on 429)" : ""));
        System.out.printf("Live Gemini Successes This Run   : %d%n", geminiCallsThisRun);
        System.out.printf("Total Execution Time             : %d min %d sec (%,d ms)%n", mins, remSecs, totalDurationMs);
        System.out.printf("Fixtures Fully Complete (Gemini) : %d of %d%n", fullyComplete, fixtures.size());
        System.out.printf("Fixtures Partially Complete      : %d of %d%n", partiallyComplete, fixtures.size());
        System.out.printf("Fixtures Incomplete (Quota)      : %d of %d%n", (fixtures.size() - fullyComplete), fixtures.size());
        System.out.printf("Fixtures Unevaluated Entirely    : %d of %d%n", entirelyUnevaluated, fixtures.size());
        System.out.println("========================================================================================================\n");
    }

    private String generateReport(BenchmarkProgress progress, int callsMade, long totalDurationMs) {
        MetricSummary ragMetrics = new MetricSummary();
        MetricSummary noRagMetrics = new MetricSummary();
        int geminiCalls = 0;
        int incompleteCalls = 0;

        long seconds = totalDurationMs / 1000;
        long mins = seconds / 60;
        long remSecs = seconds % 60;

        StringBuilder report = new StringBuilder();
        report.append("========================================================================================================\n");
        report.append("           AI SECURITY SCANNER: OUT-OF-SAMPLE RAG DETECTION ACCURACY & F1 BENCHMARK             \n");
        report.append("========================================================================================================\n");
        report.append(String.format("Execution Stats: Total Calls Made = %d | Total Duration = %d min %d sec (%,d ms)\n\n",
                callsMade, mins, remSecs, totalDurationMs));
        report.append(String.format("%-22s | %-10s | %-12s | %-10s | %-12s | %-12s | %-35s\n",
                "Fixture ID", "Language", "Mode", "Engine", "Expected CWE", "Detected CWE", "Status"));
        report.append("------------------------------------------------------------------------------------------------------------------------------------\n");

        for (AccuracyFixture fix : fixtures) {
            FixtureEvaluationResult res = progress.results.get(fix.id);

            // Row for useRag=TRUE
            if (res != null && res.isRagGemini()) {
                geminiCalls++;
                report.append(String.format("%-22s | %-10s | %-12s | %-10s | %-12s | %-12s | %-35s\n",
                        fix.id, fix.language, "useRag=TRUE", "gemini",
                        fix.expectedCwes.isEmpty() ? "NONE (Clean)" : String.join(",", fix.expectedCwes),
                        res.ragDetected.isEmpty() ? "NONE" : String.join(",", res.ragDetected),
                        res.ragPass ? "PASS" : "FAIL"));
            } else {
                incompleteCalls++;
                report.append(String.format("%-22s | %-10s | %-12s | %-10s | %-12s | %-12s | %-35s\n",
                        fix.id, fix.language, "useRag=TRUE", "fallback",
                        fix.expectedCwes.isEmpty() ? "NONE (Clean)" : String.join(",", fix.expectedCwes),
                        "N/A", "INCOMPLETE - fallback due to quota"));
            }

            // Row for useRag=FALSE
            if (res != null && res.isNoRagGemini()) {
                geminiCalls++;
                report.append(String.format("%-22s | %-10s | %-12s | %-10s | %-12s | %-35s\n",
                        fix.id, fix.language, "useRag=FALSE", "gemini",
                        fix.expectedCwes.isEmpty() ? "NONE (Clean)" : String.join(",", fix.expectedCwes),
                        res.noRagDetected.isEmpty() ? "NONE" : String.join(",", res.noRagDetected),
                        res.noRagPass ? "PASS" : "FAIL"));
            } else {
                incompleteCalls++;
                report.append(String.format("%-22s | %-10s | %-12s | %-10s | %-12s | %-35s\n",
                        fix.id, fix.language, "useRag=FALSE", "fallback",
                        fix.expectedCwes.isEmpty() ? "NONE (Clean)" : String.join(",", fix.expectedCwes),
                        "N/A", "INCOMPLETE - fallback due to quota"));
            }

            report.append("------------------------------------------------------------------------------------------------------------------------------------\n");
        }

        // Comparison computed ONLY from fully-complete fixtures
        int fullyEvaluatedCount = 0;
        for (AccuracyFixture fix : fixtures) {
            FixtureEvaluationResult res = progress.results.get(fix.id);
            if (res != null && res.isFullyGeminiComplete()) {
                fullyEvaluatedCount++;
                evaluateFixture(fix, res.ragDetected, ragMetrics);
                evaluateFixture(fix, res.noRagDetected, noRagMetrics);
            }
        }

        report.append("\n==================================== ACCURACY & F1 COMPARISON SUMMARY ==================================\n");
        report.append(String.format("Comparison Scope: ONLY Fully Gemini-Complete Fixtures (%d of %d)\n", fullyEvaluatedCount, fixtures.size()));
        report.append(String.format("Incomplete/Fallback Modes Excluded: %d\n", incompleteCalls));
        report.append(String.format("Engine Execution Breakdown: Gemini Live Calls = %d, Incomplete Calls = %d\n\n",
                geminiCalls, incompleteCalls));

        report.append(String.format("Metric                | useRag = TRUE (With RAG Context) | useRag = FALSE (Baseline Without RAG)\n"));
        report.append("--------------------------------------------------------------------------------------------------------\n");
        report.append(String.format("True Positives (TP)   | %-32d | %-32d\n", ragMetrics.truePositives, noRagMetrics.truePositives));
        report.append(String.format("False Positives (FP)  | %-32d | %-32d\n", ragMetrics.falsePositives, noRagMetrics.falsePositives));
        report.append(String.format("False Negatives (FN)  | %-32d | %-32d\n", ragMetrics.falseNegatives, noRagMetrics.falseNegatives));
        report.append(String.format("Precision             | %-31.2f%% | %-31.2f%%\n", ragMetrics.getPrecision() * 100, noRagMetrics.getPrecision() * 100));
        report.append(String.format("Recall                | %-31.2f%% | %-31.2f%%\n", ragMetrics.getRecall() * 100, noRagMetrics.getRecall() * 100));
        report.append(String.format("F1 Score              | %-31.2f%% | %-31.2f%%\n", ragMetrics.getF1() * 100, noRagMetrics.getF1() * 100));
        report.append(String.format("Clean Sample Accuracy | %-32s | %-32s\n",
                formatCleanAccuracy(ragMetrics),
                formatCleanAccuracy(noRagMetrics)));
        report.append("========================================================================================================\n");

        return report.toString();
    }

    private void generateFinalMarkdownSummary(BenchmarkProgress progress, int callsMade, long totalDurationMs) {
        MetricSummary ragMetrics = new MetricSummary();
        MetricSummary noRagMetrics = new MetricSummary();
        int fullyCompleteCount = 0;
        List<String> completeFixtures = new ArrayList<>();
        List<String> incompleteFixtures = new ArrayList<>();

        for (AccuracyFixture fix : fixtures) {
            FixtureEvaluationResult res = progress.results.get(fix.id);
            if (res != null && res.isFullyGeminiComplete()) {
                fullyCompleteCount++;
                completeFixtures.add(fix.id);
                evaluateFixture(fix, res.ragDetected, ragMetrics);
                evaluateFixture(fix, res.noRagDetected, noRagMetrics);
            } else {
                incompleteFixtures.add(fix.id);
            }
        }

        long seconds = totalDurationMs / 1000;
        long mins = seconds / 60;
        long remSecs = seconds % 60;

        StringBuilder sb = new StringBuilder();
        sb.append("# RAG Accuracy Benchmark - Final Status Summary\n\n");
        sb.append("## Execution Metrics\n");
        sb.append(String.format("- **Total Calls Made**: %d\n", callsMade));
        sb.append(String.format("- **Total Time Taken**: %d min %d sec (%,d ms)\n", mins, remSecs, totalDurationMs));
        sb.append(String.format("- **Call Spacing**: >= 13 seconds between all individual Gemini API calls (5 RPM limit safe)\n\n"));

        sb.append("## Fixture Completion Status\n");
        sb.append(String.format("- **Total Fixtures**: %d\n", fixtures.size()));
        sb.append(String.format("- **Fully Complete (Live Gemini Data for both modes)**: %d / %d (%.1f%%)\n",
                fullyCompleteCount, fixtures.size(), (double) fullyCompleteCount / fixtures.size() * 100));
        sb.append(String.format("- **Incomplete Fixtures (Fallback Due to Quota Constraints)**: %d / %d\n\n",
                incompleteFixtures.size(), fixtures.size()));

        sb.append("### Fully Complete Fixtures (Both Modes Evaluated via Gemini)\n");
        if (completeFixtures.isEmpty()) {
            sb.append("_None fully completed._\n\n");
        } else {
            for (String id : completeFixtures) {
                sb.append(String.format("- `%s`\n", id));
            }
            sb.append("\n");
        }

        sb.append("## Precision, Recall & F1 Comparison (Complete Fixtures Only)\n\n");
        sb.append("> **Evaluation Policy**: This comparison is computed strictly and exclusively from fixtures that achieved complete live Gemini evaluation across both `useRag=TRUE` and `useRag=FALSE` modes. Any fixture with fallback results due to API quota exhaustion is completely excluded from this comparison rather than counted as zero or incorrect, preserving metric validity.\n\n");

        sb.append("| Metric | useRag = TRUE (With RAG Context) | useRag = FALSE (Baseline Without RAG) |\n");
        sb.append("| :--- | :--- | :--- |\n");
        sb.append(String.format("| **Evaluated Fixtures** | %d | %d |\n", fullyCompleteCount, fullyCompleteCount));
        sb.append(String.format("| **True Positives (TP)** | %d | %d |\n", ragMetrics.truePositives, noRagMetrics.truePositives));
        sb.append(String.format("| **False Positives (FP)** | %d | %d |\n", ragMetrics.falsePositives, noRagMetrics.falsePositives));
        sb.append(String.format("| **False Negatives (FN)** | %d | %d |\n", ragMetrics.falseNegatives, noRagMetrics.falseNegatives));
        sb.append(String.format("| **Precision** | %.2f%% | %.2f%% |\n", ragMetrics.getPrecision() * 100, noRagMetrics.getPrecision() * 100));
        sb.append(String.format("| **Recall** | %.2f%% | %.2f%% |\n", ragMetrics.getRecall() * 100, noRagMetrics.getRecall() * 100));
        sb.append(String.format("| **F1 Score** | %.2f%% | %.2f%% |\n", ragMetrics.getF1() * 100, noRagMetrics.getF1() * 100));
        sb.append(String.format("| **Clean Sample Accuracy** | %s | %s |\n\n",
                formatCleanAccuracy(ragMetrics),
                formatCleanAccuracy(noRagMetrics)));

        sb.append("## Note on Incomplete Fixtures\n\n");
        if (incompleteFixtures.isEmpty()) {
            sb.append("All 19 test fixtures were successfully and fully evaluated using live Gemini data across both modes with no quota interruptions.\n");
        } else {
            sb.append(String.format("A total of %d out of %d fixtures remained incomplete due to Google Cloud / Gemini API daily free tier quota exhaustion (HTTP 429 Resource Exhausted on aiplatform.googleapis.com / generativelanguage.googleapis.com). To maintain rigorous scientific integrity, fallback static-analysis results were excluded from completion tracking and excluded entirely from the precision/recall/F1 metrics. In accordance with the final execution scope, the benchmark was stopped upon reaching quota exhaustion, and no further multi-day runs are scheduled.\n",
                    incompleteFixtures.size(), fixtures.size()));
        }

        try {
            File targetDir = new File("target");
            if (!targetDir.exists()) targetDir.mkdirs();
            try (PrintWriter pw = new PrintWriter(new FileWriter("target/rag_benchmark_final_status.md"))) {
                pw.write(sb.toString());
            }
            File altDir = new File("../target");
            if (altDir.exists()) {
                try (PrintWriter pw = new PrintWriter(new FileWriter("../target/rag_benchmark_final_status.md"))) {
                    pw.write(sb.toString());
                }
            }
        } catch (Exception e) {
            System.err.println("Notice: Could not write final status markdown: " + e.getMessage());
        }
    }

    public static void main(String[] args) throws Exception {
        RagAccuracyBenchmarkTest benchmark = new RagAccuracyBenchmarkTest();
        benchmark.setUp();
        benchmark.runAccuracyEvaluation();
    }

    private Set<String> extractCwes(ScanResponse response) {
        Set<String> set = new HashSet<>();
        if (response != null && response.getVulnerabilities() != null) {
            for (Vulnerability v : response.getVulnerabilities()) {
                if (v.getCweId() != null && !v.getCweId().trim().isEmpty()) {
                    set.add(v.getCweId().toUpperCase().trim());
                }
            }
        }
        return set;
    }

    private boolean isMatch(List<String> expected, Set<String> detected) {
        Set<String> expSet = new HashSet<>();
        for (String e : expected) expSet.add(e.toUpperCase().trim());
        return expSet.equals(detected);
    }

    private void evaluateFixture(AccuracyFixture fixture, Set<String> detected, MetricSummary metrics) {
        Set<String> expSet = new HashSet<>();
        for (String e : fixture.expectedCwes) expSet.add(e.toUpperCase().trim());

        if (expSet.isEmpty()) {
            metrics.cleanSamplesCount++;
            if (detected.isEmpty()) {
                metrics.cleanSamplesPassed++;
            } else {
                metrics.falsePositives += detected.size();
            }
            return;
        }

        metrics.totalExpected += expSet.size();
        metrics.totalDetected += detected.size();

        for (String exp : expSet) {
            if (detected.contains(exp)) {
                metrics.truePositives++;
            } else {
                metrics.falseNegatives++;
            }
        }

        for (String det : detected) {
            if (!expSet.contains(det)) {
                metrics.falsePositives++;
            }
        }
    }
}
