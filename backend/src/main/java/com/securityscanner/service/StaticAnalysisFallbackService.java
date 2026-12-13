package com.securityscanner.service;

import com.securityscanner.dto.ScanResponse;
import com.securityscanner.dto.Vulnerability;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.regex.Pattern;

@Service
public class StaticAnalysisFallbackService {

    // Patterns for detecting CWE-89 (SQL Injection) via dynamic query construction.
    // Safe patterns (parameterized queries with ?, $1, prepared statements, ORM query builders) are ignored.
    private static final Pattern SQL_CONCAT_PATTERN = Pattern.compile(
            "(?:\"(?:[^\"\\\\]|\\\\.)*?\\b(SELECT|FROM|WHERE|INSERT|UPDATE|DELETE)\\b(?:[^\"\\\\]|\\\\.)*?\"|'(?:[^'\\\\]|\\\\.)*?\\b(SELECT|FROM|WHERE|INSERT|UPDATE|DELETE)\\b(?:[^'\\\\]|\\\\.)*?')\\s*(?:\\+|(?<!/)\\.(?!/)|\\|\\|)\\s*[^\"'\\s]" +
            "|[^\"'\\s]\\s*(?:\\+|(?<!/)\\.(?!/)|\\|\\|)\\s*(?:\"(?:[^\"\\\\]|\\\\.)*?\\b(SELECT|FROM|WHERE|INSERT|UPDATE|DELETE)\\b(?:[^\"\\\\]|\\\\.)*?\"|'(?:[^'\\\\]|\\\\.)*?\\b(SELECT|FROM|WHERE|INSERT|UPDATE|DELETE)\\b(?:[^'\\\\]|\\\\.)*?')",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern SQL_TEMPLATE_LITERAL_PATTERN = Pattern.compile(
            "`(?:[^`\\\\]|\\\\.)*?\\b(SELECT|FROM|WHERE|INSERT|UPDATE|DELETE)\\b(?:[^`\\\\]|\\\\.)*?\\$\\{[^}]+\\}(?:[^`\\\\]|\\\\.)*?`" +
            "|`(?:[^`\\\\]|\\\\.)*?\\$\\{[^}]+\\}(?:[^`\\\\]|\\\\.)*?\\b(SELECT|FROM|WHERE|INSERT|UPDATE|DELETE)\\b(?:[^`\\\\]|\\\\.)*?`",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern SQL_FSTRING_PATTERN = Pattern.compile(
            "f(?:\"(?:[^\"\\\\]|\\\\.)*?\\b(SELECT|FROM|WHERE|INSERT|UPDATE|DELETE)\\b(?:[^\"\\\\]|\\\\.)*?\\{[^}]+\\}(?:[^\"\\\\]|\\\\.)*?\"" +
            "|'(?:[^'\\\\]|\\\\.)*?\\b(SELECT|FROM|WHERE|INSERT|UPDATE|DELETE)\\b(?:[^'\\\\]|\\\\.)*?\\{[^}]+\\}(?:[^'\\\\]|\\\\.)*?')" +
            "|f(?:\"(?:[^\"\\\\]|\\\\.)*?\\{[^}]+\\}(?:[^\"\\\\]|\\\\.)*?\\b(SELECT|FROM|WHERE|INSERT|UPDATE|DELETE)\\b(?:[^\"\\\\]|\\\\.)*?\"" +
            "|'(?:[^'\\\\]|\\\\.)*?\\{[^}]+\\}(?:[^\"\\\\]|\\\\.)*?\\b(SELECT|FROM|WHERE|INSERT|UPDATE|DELETE)\\b(?:[^'\\\\]|\\\\.)*?')",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern SQL_FORMAT_METHOD_PATTERN = Pattern.compile(
            "(?:\"(?:[^\"\\\\]|\\\\.)*?\\b(SELECT|FROM|WHERE|INSERT|UPDATE|DELETE)\\b(?:[^\"\\\\]|\\\\.)*?\"" +
            "|'(?:[^'\\\\]|\\\\.)*?\\b(SELECT|FROM|WHERE|INSERT|UPDATE|DELETE)\\b(?:[^'\\\\]|\\\\.)*?')\\s*\\.\\s*format\\s*\\(",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern SQL_FORMAT_FUNC_PATTERN = Pattern.compile(
            "(?:fmt\\.Sprintf|String\\.format|sprintf)\\s*\\(\\s*(?:\"(?:[^\"\\\\]|\\\\.)*?\\b(SELECT|FROM|WHERE|INSERT|UPDATE|DELETE)\\b(?:[^\"\\\\]|\\\\.)*?%[sdrv]|'(?:[^'\\\\]|\\\\.)*?\\b(SELECT|FROM|WHERE|INSERT|UPDATE|DELETE)\\b(?:[^'\\\\]|\\\\.)*?%[sdrv])",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern SQL_PERCENT_FORMAT_PATTERN = Pattern.compile(
            "(?:\"(?:[^\"\\\\]|\\\\.)*?\\b(SELECT|FROM|WHERE|INSERT|UPDATE|DELETE)\\b(?:[^\"\\\\]|\\\\.)*?%[sdrv](?:[^\"\\\\]|\\\\.)*?\"" +
            "|'(?:[^'\\\\]|\\\\.)*?\\b(SELECT|FROM|WHERE|INSERT|UPDATE|DELETE)\\b(?:[^'\\\\]|\\\\.)*?%[sdrv](?:[^'\\\\]|\\\\.)*?')\\s*%\\s*[^=]",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern SQL_SHELL_VAR_PATTERN = Pattern.compile(
            "\"(?:[^\"\\\\]|\\\\.)*?\\b(SELECT|FROM|WHERE|INSERT|UPDATE|DELETE)\\b(?:[^\"\\\\]|\\\\.)*?\\$(?:[a-zA-Z_][a-zA-Z0-9_]*|\\{[a-zA-Z_][a-zA-Z0-9_]*\\})(?:[^\"\\\\]|\\\\.)*?\"",
            Pattern.CASE_INSENSITIVE
    );

    // CWE-798: Hardcoded secret/credential assignments (variable/key = "literal") or PEM private keys.
    private static final Pattern HARDCODED_SECRET_ASSIGNMENT_PATTERN = Pattern.compile(
            "(?:['\"]?(?:[a-zA-Z0-9_]*(?:PASS(?:WORD|WD)?|SECRET|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|AUTH_?TOKEN|SIGNING_?KEY)|pass|pwd|passwd)['\"]?)\\s*(?::\\s*[a-zA-Z0-9_<>\\[\\]|]+\\s*=|:=?|=)\\s*(?:\"[^\"\\r\\n]{3,}\"|'[^'\\r\\n]{3,}')",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern PEM_PRIVATE_KEY_PATTERN = Pattern.compile(
            "-----BEGIN\\s+(?:[A-Z0-9]+\\s+)*PRIVATE KEY-----"
    );

    // CWE-78: OS command execution sinks and shell-enabled process invocations.
    private static final Pattern COMMAND_EXEC_SINK_PATTERN = Pattern.compile(
            "\\bos\\.system\\s*\\(" +
            "|\\b(?:child_process\\s*\\.\\s*|Runtime\\s*\\.\\s*getRuntime\\s*\\(\\s*\\)\\s*\\.\\s*)?(?<![.\\w])(?:execSync|execFileSync|exec|spawn|spawnSync)\\s*\\(" +
            "|\\b(?:child_process|Runtime\\s*\\.\\s*getRuntime\\s*\\(\\s*\\))\\s*\\.\\s*(?:execSync|execFileSync|exec|spawn|spawnSync)\\s*\\(" +
            "|\\bshell_exec\\s*\\(|\\bpassthru\\s*\\(|\\bproc_open\\s*\\(|\\bsystem\\s*\\(" +
            "|\\bexec\\.Command\\s*\\(|\\bxp_cmdshell\\b|\\beval\\s*(?:\\(|[\"'`])" +
            "|\\bexec\\s+`" +
            "|\\bsubprocess\\.(?:Popen|run|call|check_output|check_call)\\b.*\\bshell\\s*=\\s*True\\b" +
            "|\\bshell\\s*:\\s*(?:true|['\"][^'\"]*(?:sh|bash|zsh|cmd)[^'\"]*['\"])" +
            "|(?:['\"](?:/bin/)?(?:ba|z|da|k)?sh['\"]\\s*,\\s*['\"]-c['\"]|['\"]cmd(?:\\.exe)?['\"]\\s*,\\s*['\"]/c['\"])",
            Pattern.CASE_INSENSITIVE
    );

    // CWE-327: Weak or broken cryptographic hash and cipher algorithms.
    private static final Pattern WEAK_HASH_PATTERN = Pattern.compile(
            "\\b(?:md5sum|md5|md4|md2|sha-?1)\\b",
            Pattern.CASE_INSENSITIVE
    );

    private static final Pattern WEAK_CIPHER_PATTERN = Pattern.compile(
            "['\"](?:des(?:-(?:ecb|cbc|cfb|ofb))?|des/(?:ecb|cbc|cfb|ofb)[^'\"]*|3des|desede|rc4|arcfour|arc4|rc2|blowfish|aes/ecb[^'\"]*)['\"]",
            Pattern.CASE_INSENSITIVE
    );

    private boolean isSqlInjectionVulnerable(String lineStr) {
        return SQL_CONCAT_PATTERN.matcher(lineStr).find()
                || SQL_TEMPLATE_LITERAL_PATTERN.matcher(lineStr).find()
                || SQL_FSTRING_PATTERN.matcher(lineStr).find()
                || SQL_FORMAT_METHOD_PATTERN.matcher(lineStr).find()
                || SQL_FORMAT_FUNC_PATTERN.matcher(lineStr).find()
                || SQL_PERCENT_FORMAT_PATTERN.matcher(lineStr).find()
                || SQL_SHELL_VAR_PATTERN.matcher(lineStr).find();
    }

    private boolean isHardcodedCredential(String lineStr) {
        return HARDCODED_SECRET_ASSIGNMENT_PATTERN.matcher(lineStr).find()
                || PEM_PRIVATE_KEY_PATTERN.matcher(lineStr).find();
    }

    private boolean isCommandInjectionVulnerable(String lineStr) {
        return COMMAND_EXEC_SINK_PATTERN.matcher(lineStr).find();
    }

    private boolean isWeakCrypto(String lineStr) {
        return WEAK_HASH_PATTERN.matcher(lineStr).find()
                || WEAK_CIPHER_PATTERN.matcher(lineStr).find();
    }

    public ScanResponse analyzeCode(String code, String language) {
        List<Vulnerability> vulns = new ArrayList<>();
        if (code == null) {
            return new ScanResponse(100, "secure", new ArrayList<>());
        }

        String[] lines = code.split("\\r?\\n");

        for (int i = 0; i < lines.length; i++) {
            int idx = i + 1;
            String lineStr = lines[i].trim();

            // 1. Hardcoded Credentials (CWE-798)
            if (isHardcodedCredential(lineStr)) {
                vulns.add(new Vulnerability(
                        "vuln-" + UUID.randomUUID().toString().replace("-", "").substring(0, 6),
                        "high",
                        "Hardcoded Sensitive Credentials",
                        "Hardcoded Secrets",
                        Collections.singletonList(idx),
                        "Hardcoded passwords, API keys, or private secrets detected directly in source code.",
                        "Hardcoded secrets can be extracted easily by attackers with code access or reverse engineering, leading to unauthorized system access.",
                        "import os\nDB_PASS = os.getenv(\"DB_PASS\")\nSECRET = os.getenv(\"SECRET_KEY\")",
                        "Retrieve sensitive credentials dynamically from environment variables or a secure key store.",
                        "CWE-798",
                        null,
                        "static_fallback",
                        "high"
                ));
            }

            // 2. SQL Injection (CWE-89)
            if (isSqlInjectionVulnerable(lineStr)) {
                vulns.add(new Vulnerability(
                        "vuln-" + UUID.randomUUID().toString().replace("-", "").substring(0, 6),
                        "critical",
                        "SQL Injection Vulnerability",
                        "Injection Flaws",
                        Collections.singletonList(idx),
                        "User input is concatenated directly into an SQL query string.",
                        "An attacker can manipulate the input parameter to execute arbitrary SQL commands, access, modify, or delete database contents.",
                        "cur.execute(\"SELECT * FROM users WHERE name = ?\", (username,))",
                        "Use parameterized queries (prepared statements) to separate SQL logic from user data.",
                        "CWE-89",
                        null,
                        "static_fallback",
                        "high"
                ));
            }

            // 3. Command Injection (CWE-78)
            if (isCommandInjectionVulnerable(lineStr)) {
                vulns.add(new Vulnerability(
                        "vuln-" + UUID.randomUUID().toString().replace("-", "").substring(0, 6),
                        "critical",
                        "Command Injection Flaw",
                        "Command Injection",
                        Collections.singletonList(idx),
                        "Unsanitized user input passed directly into shell execution command.",
                        "Allows external actors to execute arbitrary system shell commands with the privilege level of the host application.",
                        "import subprocess\nsubprocess.run([\"ping\", \"-c\", \"1\", user_input], check=True)",
                        "Avoid raw shell invocation; pass command arguments as a strict array list without shell expansion.",
                        "CWE-78",
                        null,
                        "static_fallback",
                        "high"
                ));
            }

            // 4. Weak Cryptography (CWE-327)
            if (isWeakCrypto(lineStr)) {
                vulns.add(new Vulnerability(
                        "vuln-" + UUID.randomUUID().toString().replace("-", "").substring(0, 6),
                        "medium",
                        "Weak or Broken Cryptographic Algorithm",
                        "Broken Cryptography",
                        Collections.singletonList(idx),
                        "Weak or broken cryptographic algorithm (such as MD5, SHA-1, DES, or RC4/ARCFOUR) detected.",
                        "Broken hashes and legacy ciphers are vulnerable to collision, brute-force, or key-recovery attacks.",
                        "import hashlib, secrets\nsalt = secrets.token_bytes(16)\nhash_val = hashlib.pbkdf2_hmac(\"sha256\", password.encode(), salt, 100000)",
                        "Use strong, modern algorithms such as Argon2id/PBKDF2-SHA256 for passwords, SHA-256/SHA-3 for digests, and AES-GCM for encryption.",
                        "CWE-327",
                        null,
                        "static_fallback",
                        "high"
                ));
            }
        }

        // Deduplicate vulns by title
        List<Vulnerability> uniqueVulns = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (Vulnerability v : vulns) {
            if (!seen.contains(v.getTitle())) {
                seen.add(v.getTitle());
                uniqueVulns.add(v);
            }
        }

        int score = 100;
        if (!uniqueVulns.isEmpty()) {
            score = Math.max(10, 100 - (uniqueVulns.size() * 22));
        }

        String riskLevel = "secure";
        boolean hasCritical = uniqueVulns.stream().anyMatch(v -> "critical".equalsIgnoreCase(v.getSeverity()));
        boolean hasHigh = uniqueVulns.stream().anyMatch(v -> "high".equalsIgnoreCase(v.getSeverity()));
        boolean hasMedium = uniqueVulns.stream().anyMatch(v -> "medium".equalsIgnoreCase(v.getSeverity()));
        boolean hasLow = uniqueVulns.stream().anyMatch(v -> "low".equalsIgnoreCase(v.getSeverity()));

        if (hasCritical) {
            riskLevel = "critical";
        } else if (hasHigh) {
            riskLevel = "high";
        } else if (hasMedium) {
            riskLevel = "medium";
        } else if (hasLow) {
            riskLevel = "low";
        }

        return new ScanResponse(score, riskLevel, uniqueVulns);
    }
}
