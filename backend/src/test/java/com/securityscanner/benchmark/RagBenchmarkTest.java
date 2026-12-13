package com.securityscanner.benchmark;

import org.junit.jupiter.api.Tag;

/**
 * Backward compatibility alias for RagCitationRegressionTest.
 */
@Tag("live")
public class RagBenchmarkTest extends RagCitationRegressionTest {
    public static void main(String[] args) {
        RagCitationRegressionTest.main(args);
    }
}
