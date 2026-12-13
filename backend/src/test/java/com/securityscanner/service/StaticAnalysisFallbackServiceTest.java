package com.securityscanner.service;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityscanner.dto.ScanResponse;
import com.securityscanner.dto.Vulnerability;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

class StaticAnalysisFallbackServiceTest {

    private StaticAnalysisFallbackService fallbackService;

    @BeforeEach
    void setUp() {
        fallbackService = new StaticAnalysisFallbackService();
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    static class Fixture {
        public String id;
        public String name;
        public String language;
        public String code;

        @JsonProperty("expected_cwes")
        public List<String> expectedCwes = new ArrayList<>();
    }

    private List<Fixture> loadFixtures(String resourcePath) throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        try (InputStream is = getClass().getResourceAsStream(resourcePath)) {
            assertNotNull(is, resourcePath + " must be present on classpath");
            return mapper.readValue(is, new TypeReference<List<Fixture>>() {});
        }
    }

    private Set<String> extractDetectedCwes(ScanResponse response) {
        return response.getVulnerabilities().stream()
                .map(Vulnerability::getCweId)
                .filter(cwe -> cwe != null && !cwe.trim().isEmpty())
                .map(cwe -> cwe.toUpperCase().trim())
                .collect(Collectors.toSet());
    }

    @Test
    @DisplayName("Verify all 19 fixtures match expected_cwes with zero false positives on clean fixtures")
    void testAll19RagAccuracyFixtures() throws Exception {
        List<Fixture> fixtures = loadFixtures("/rag_accuracy_fixtures.json");
        assertEquals(19, fixtures.size(), "Should have exactly 19 fixtures in rag_accuracy_fixtures.json");

        for (Fixture fixture : fixtures) {
            ScanResponse response = fallbackService.analyzeCode(fixture.code, fixture.language);
            Set<String> expected = fixture.expectedCwes.stream()
                    .map(cwe -> cwe.toUpperCase().trim())
                    .collect(Collectors.toSet());
            Set<String> detected = extractDetectedCwes(response);

            assertEquals(expected, detected,
                    "Fixture " + fixture.id + " (" + fixture.name + ") expected " + expected + " but detected " + detected);
            if (expected.isEmpty()) {
                assertEquals(0, response.getVulnerabilities().size(),
                        "Clean fixture " + fixture.id + " should have zero total vulnerabilities");
            }
        }
    }

    @Test
    @DisplayName("Verify held-out fallback fixtures generalize without false positives")
    void testHeldOutFallbackFixtures() throws Exception {
        List<Fixture> fixtures = loadFixtures("/held_out_fallback_fixtures.json");
        assertTrue(fixtures.size() >= 8, "Should have held-out fixtures");

        for (Fixture fixture : fixtures) {
            ScanResponse response = fallbackService.analyzeCode(fixture.code, fixture.language);
            Set<String> expected = fixture.expectedCwes.stream()
                    .map(cwe -> cwe.toUpperCase().trim())
                    .collect(Collectors.toSet());
            Set<String> detected = extractDetectedCwes(response);

            assertEquals(expected, detected,
                    "Held-out fixture " + fixture.id + " (" + fixture.name + ") expected " + expected + " but detected " + detected);
        }
    }

    @Test
    @DisplayName("Directly verify each of the 4 clean fixtures produces zero CWE-89 findings")
    void testCleanFixturesZeroCwe89() throws Exception {
        List<Fixture> fixtures = loadFixtures("/rag_accuracy_fixtures.json");
        List<String> cleanFixtureIds = Arrays.asList(
                "clean-python-safe",
                "clean-js-safe",
                "clean-java-safe",
                "clean-go-safe"
        );

        for (Fixture fixture : fixtures) {
            if (cleanFixtureIds.contains(fixture.id)) {
                ScanResponse response = fallbackService.analyzeCode(fixture.code, fixture.language);
                long cwe89Count = response.getVulnerabilities().stream()
                        .filter(v -> "CWE-89".equalsIgnoreCase(v.getCweId()))
                        .count();
                assertEquals(0, cwe89Count,
                        "Clean fixture " + fixture.id + " must produce zero CWE-89 findings");
            }
        }
    }

    @Test
    @DisplayName("Directly verify all SQL-injection-vulnerable fixtures produce CWE-89 findings")
    void testSqlVulnerableFixturesDetected() throws Exception {
        List<Fixture> fixtures = loadFixtures("/rag_accuracy_fixtures.json");
        List<String> sqlVulnerableFixtureIds = Arrays.asList(
                "py-sqli-orm-bypass",
                "js-sqli-knex-raw",
                "ts-sqli-typeorm",
                "java-sqli-hibernate",
                "go-sqli-sprintf"
        );

        for (Fixture fixture : fixtures) {
            if (sqlVulnerableFixtureIds.contains(fixture.id)) {
                ScanResponse response = fallbackService.analyzeCode(fixture.code, fixture.language);
                boolean hasCwe89 = response.getVulnerabilities().stream()
                        .anyMatch(v -> "CWE-89".equalsIgnoreCase(v.getCweId()));
                assertTrue(hasCwe89,
                        "Vulnerable fixture " + fixture.id + " (" + fixture.name + ") must be detected as CWE-89");
            }
        }
    }

    @Test
    void testSqlInjectionDetection() {
        String code = "cur.execute(f\"SELECT * FROM users WHERE name = '{username}'\")";
        ScanResponse result = fallbackService.analyzeCode(code, "python");

        assertEquals("critical", result.getRiskLevel());
        assertFalse(result.getVulnerabilities().isEmpty());

        Vulnerability sqlVuln = result.getVulnerabilities().stream()
                .filter(v -> "CWE-89".equals(v.getCweId()))
                .findFirst()
                .orElse(null);

        assertNotNull(sqlVuln);
        assertEquals("Injection Flaws", sqlVuln.getCategory());
        assertEquals("critical", sqlVuln.getSeverity());
        assertEquals("static_fallback", sqlVuln.getSource());
        assertEquals("high", sqlVuln.getConfidence());
    }

    @Test
    void testHardcodedSecretsDetection() {
        String code = "DB_PASS = \"super_secret_admin_123\"";
        ScanResponse result = fallbackService.analyzeCode(code, "python");

        assertFalse(result.getVulnerabilities().isEmpty());
        Vulnerability secretVuln = result.getVulnerabilities().stream()
                .filter(v -> "CWE-798".equals(v.getCweId()))
                .findFirst()
                .orElse(null);

        assertNotNull(secretVuln);
        assertEquals("Hardcoded Secrets", secretVuln.getCategory());
        assertEquals("high", secretVuln.getSeverity());
    }

    @Test
    void testCommandInjectionDetection() {
        String code = "import os\nos.system(\"ping \" + user_input)";
        ScanResponse result = fallbackService.analyzeCode(code, "python");

        assertFalse(result.getVulnerabilities().isEmpty());
        Vulnerability cmdVuln = result.getVulnerabilities().stream()
                .filter(v -> "CWE-78".equals(v.getCweId()))
                .findFirst()
                .orElse(null);

        assertNotNull(cmdVuln);
        assertEquals("Command Injection", cmdVuln.getCategory());
        assertEquals("critical", cmdVuln.getSeverity());
    }

    @Test
    void testWeakHashingDetection() {
        String code = "import hashlib\nhash_val = hashlib.md5(password.encode()).hexdigest()";
        ScanResponse result = fallbackService.analyzeCode(code, "python");

        assertFalse(result.getVulnerabilities().isEmpty());
        Vulnerability hashVuln = result.getVulnerabilities().stream()
                .filter(v -> "CWE-327".equals(v.getCweId()))
                .findFirst()
                .orElse(null);

        assertNotNull(hashVuln);
        assertEquals("Broken Cryptography", hashVuln.getCategory());
        assertEquals("medium", hashVuln.getSeverity());
    }

    @Test
    void testCleanCodeSecurity() {
        String code = "def add(a, b):\n    return a + b";
        ScanResponse result = fallbackService.analyzeCode(code, "python");

        assertEquals(100, result.getScore());
        assertEquals("secure", result.getRiskLevel());
        assertTrue(result.getVulnerabilities().isEmpty());
    }
}
