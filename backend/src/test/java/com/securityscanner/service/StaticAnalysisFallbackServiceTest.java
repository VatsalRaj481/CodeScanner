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
import java.util.List;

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

    private List<Fixture> loadFixtures() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        try (InputStream is = getClass().getResourceAsStream("/rag_accuracy_fixtures.json")) {
            assertNotNull(is, "rag_accuracy_fixtures.json must be present on classpath");
            return mapper.readValue(is, new TypeReference<List<Fixture>>() {});
        }
    }

    @Test
    @DisplayName("Verify all 19 fixtures: clean fixtures produce 0 CWE-89 findings, SQLi fixtures produce CWE-89")
    void testAll19RagAccuracyFixtures() throws Exception {
        List<Fixture> fixtures = loadFixtures();
        assertEquals(19, fixtures.size(), "Should have exactly 19 fixtures in rag_accuracy_fixtures.json");

        List<String> cleanFixtureIds = Arrays.asList(
                "clean-python-safe",
                "clean-js-safe",
                "clean-java-safe",
                "clean-go-safe"
        );

        List<String> sqlVulnerableFixtureIds = Arrays.asList(
                "py-sqli-orm-bypass",
                "js-sqli-knex-raw",
                "ts-sqli-typeorm",
                "java-sqli-hibernate",
                "go-sqli-sprintf"
        );

        for (Fixture fixture : fixtures) {
            ScanResponse response = fallbackService.analyzeCode(fixture.code, fixture.language);
            boolean hasCwe89 = response.getVulnerabilities().stream()
                    .anyMatch(v -> "CWE-89".equalsIgnoreCase(v.getCweId()));

            if (cleanFixtureIds.contains(fixture.id)) {
                assertFalse(hasCwe89,
                        "Clean fixture " + fixture.id + " (" + fixture.name + ") must produce zero CWE-89 findings");
                assertEquals(0, response.getVulnerabilities().size(),
                        "Clean fixture " + fixture.id + " should have zero total vulnerabilities");
            } else if (sqlVulnerableFixtureIds.contains(fixture.id)) {
                assertTrue(hasCwe89,
                        "SQL-injection-vulnerable fixture " + fixture.id + " (" + fixture.name + ") must produce CWE-89 finding");
            } else {
                assertFalse(hasCwe89,
                        "Fixture " + fixture.id + " without SQL injection must not produce CWE-89 finding");
            }
        }
    }

    @Test
    @DisplayName("Directly verify each of the 4 clean fixtures produces zero CWE-89 findings")
    void testCleanFixturesZeroCwe89() throws Exception {
        List<Fixture> fixtures = loadFixtures();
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
        List<Fixture> fixtures = loadFixtures();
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
