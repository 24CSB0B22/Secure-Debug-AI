// securityRules.js
// CWE/OWASP-based security rules for C, Java, Python

const SECURITY_RULES = {

  cwe: [
    {
      id: "CWE-120", name: "Buffer Copy Without Checking Size",
      languages: ["c"],
      pattern: /\b(gets|strcpy|strcat|sprintf)\s*\(/i,
      severity: "CRITICAL", owasp: "A03:2021 - Injection",
      safeAlternatives: {
        gets: "fgets(buf, sizeof(buf), stdin)",
        strcpy: "strncpy(dest, src, sizeof(dest)-1)",
        strcat: "strncat(dest, src, sizeof(dest)-strlen(dest)-1)",
        sprintf: "snprintf(buf, sizeof(buf), fmt, ...)"
      }
    },
    {
      id: "CWE-134", name: "Use of Externally-Controlled Format String",
      languages: ["c"],
      pattern: /printf\s*\([^"]/i,
      severity: "HIGH", owasp: "A03:2021 - Injection",
      description: "Never pass user strings as printf format argument"
    },
    {
      id: "CWE-476", name: "NULL Pointer Dereference",
      languages: ["c", "java"],
      pattern: /NullPointerException|null.*deref/i,
      severity: "MEDIUM", owasp: "A05:2021 - Security Misconfiguration",
      description: "Always check for null before dereferencing"
    },
    {
      id: "CWE-369", name: "Divide By Zero",
      languages: ["c", "java", "python"],
      pattern: /ZeroDivisionError|division by zero/i,
      severity: "MEDIUM", owasp: "A05:2021 - Security Misconfiguration",
      description: "Validate divisors before performing division"
    },
    {
      id: "CWE-89", name: "SQL Injection",
      languages: ["java", "python"],
      pattern: /("|\s)(SELECT|INSERT|UPDATE|DELETE)\s.*\+\s*[a-z]/i,
      severity: "CRITICAL", owasp: "A03:2021 - Injection",
      description: "Use parameterized queries / prepared statements"
    }
  ],

  secureCodeChecklist: {
    c: [
      "Use fgets() instead of gets()",
      "Use snprintf() instead of sprintf()",
      "Use strncpy() instead of strcpy()",
      "Always check malloc() return for NULL",
      "Free allocated memory exactly once",
      "Use format specifiers with printf()",
      "Compile with: -Wall -Wextra -Werror",
      "Test with AddressSanitizer: -fsanitize=address"
    ],
    java: [
      "Always check for null before dereferencing",
      "Use Optional<T> for potentially absent values",
      "Validate array indices before access",
      "Use try-catch for runtime exceptions",
      "Use PreparedStatement for database queries",
      "Use Integer.parseInt() with try-catch"
    ],
    python: [
      "Check for zero before division operations",
      "Use try/except blocks for runtime errors",
      "Validate user input before processing",
      "Never use eval() on user input",
      "Use parameterized queries for databases",
      "Check for None before method calls",
      "Use isinstance() for type checking"
    ]
  },

  getRulesForLanguage(language) {
    return this.cwe.filter(r => r.languages.includes(language.toLowerCase()));
  },

  getChecklist(language) {
    return this.secureCodeChecklist[language.toLowerCase()] || [];
  }
};
