// securityFilter.js
// Validates inputs and outputs — prevents insecure fixes from reaching the user

const SecurityFilter = {

  insecurePatterns: [
    { pattern: /\bgets\s*\(/g,              reason: "gets() is unsafe — use fgets() (CWE-120)" },
    { pattern: /\bstrcpy\s*\(/g,            reason: "strcpy() is unsafe — use strncpy() (CWE-120)" },
    { pattern: /\bsprintf\s*\(/g,           reason: "sprintf() can overflow — use snprintf()" },
    { pattern: /printf\s*\([a-z_$][^"]/gi,  reason: "Potential format string vulnerability (CWE-134)" },
    { pattern: /\beval\s*\(/g,              reason: "eval() is dangerous in most contexts" },
  ],

  /**
   * Sanitize user input — strip HTML, limit length
   */
  sanitizeInput(input) {
    if (typeof input !== 'string') return '';
    return input.replace(/<[^>]*>/g, '').substring(0, 5000);
  },

  /**
   * Scan AI response for insecure code patterns
   */
  validateResponse(response) {
    const warnings = [];
    for (const { pattern, reason } of this.insecurePatterns) {
      if (pattern.test(response)) warnings.push(reason);
      pattern.lastIndex = 0;
    }
    return { safe: warnings.length === 0, warnings };
  },

  /**
   * Quick check: does text contain a known security risk?
   */
  hasSecurityRisk(text) {
    return /\bgets\s*\(|buffer overflow|printf\s*\([a-z_]|format string/i.test(text);
  },

  /**
   * Build secure system prompt for Claude API
   */
  buildSystemPrompt() {
    return `You are SecureDebug AI, a secure compiler debugging assistant for C, Java, and Python.

MANDATORY SECURITY RULES — never violate these:
1. NEVER suggest gets(), unsafe strcpy(), or sprintf() in C — use fgets(), strncpy(), snprintf()
2. NEVER suggest printf(userInput) — always use format specifiers: printf("%s", userInput)
3. ALWAYS recommend input validation and bounds checking
4. Reference CWE numbers for security vulnerabilities
5. Follow OWASP secure coding guidelines

FORMAT every response with these sections:
🔍 **Error Detected:** [brief error name]
📋 **Category:** [Syntax Error / Semantic Error / Security Risk]
💡 **Plain Explanation:** [1-2 sentences in simple language]
🔧 **Secure Fix:**
\`\`\`
[corrected code — must follow secure coding practices]
\`\`\`
🛡️ **Security Note:** [security implications, or "No security concerns for this error"]
✅ **Prevention:** [how to avoid this error in future]

Be concise, educational, and always prioritize secure solutions over quick fixes.`;
  }
};
