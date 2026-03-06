// chatbot.js
// Week 8: Chatbot engine — Claude API integration + rule-based fallback

// ── CONFIG ─────────────────────────────────────────────────────
// Add your Anthropic API key here to enable live AI responses.
// Leave empty to use the built-in rule-based fallback (works offline).
const ANTHROPIC_API_KEY = '';

// ── STATE ──────────────────────────────────────────────────────
let conversation = [];
let isLoading = false;

// ── RULE-BASED FALLBACK RESPONSES ─────────────────────────────
function getRuleBasedResponse(text) {
  if (/expected ';'|';' expected/i.test(text))
    return `🔍 **Error Detected:** Missing Semicolon
📋 **Category:** Syntax Error
💡 **Plain Explanation:** The compiler expected a semicolon (;) at the end of a statement but didn't find one. Every statement in C and Java must end with a semicolon.
🔧 **Secure Fix:**
\`\`\`
// Before (buggy):
int x = 5

// After (correct):
int x = 5;  ← Add semicolon
\`\`\`
🛡️ **Security Note:** No security concerns for this error.
✅ **Prevention:** Enable compiler warnings and use an IDE with real-time syntax highlighting.`;

  if (/incompatible types|cannot be converted/i.test(text))
    return `🔍 **Error Detected:** Type Mismatch
📋 **Category:** Semantic Error
💡 **Plain Explanation:** You tried to store a value of one type into a variable of a different type. Java is strongly typed — types must match or be explicitly converted.
🔧 **Secure Fix:**
\`\`\`
// Before (buggy):
int number = "42";  // String ≠ int

// After (correct):
int number = Integer.parseInt("42");  // Explicit conversion
\`\`\`
🛡️ **Security Note:** Wrap Integer.parseInt() in try/catch to handle invalid input safely.
✅ **Prevention:** Use explicit type conversion. Understand Java's type system before assigning values.`;

  if (/NameError/i.test(text))
    return `🔍 **Error Detected:** NameError — Variable Not Defined
📋 **Category:** Semantic Error
💡 **Plain Explanation:** You used a variable name that Python doesn't recognize. Either it was never assigned, or it's out of scope at this point in the code.
🔧 **Secure Fix:**
\`\`\`
# Before (buggy):
print(counter)  # counter was never defined

# After (correct):
counter = 0     # Define before use
print(counter)
\`\`\`
🛡️ **Security Note:** Undefined variable crashes can cause denial-of-service in web applications.
✅ **Prevention:** Define all variables before use. Use pylint or flake8 to detect undefined names.`;

  if (/ZeroDivisionError/i.test(text))
    return `🔍 **Error Detected:** ZeroDivisionError
📋 **Category:** Semantic Error
💡 **Plain Explanation:** Your code tried to divide a number by zero. Python raises this at runtime when the denominator is zero.
🔧 **Secure Fix:**
\`\`\`
# Before (buggy):
result = total / count  # count could be 0!

# After (secure):
if count != 0:
    result = total / count
else:
    print("Error: Cannot divide by zero")
    result = 0
\`\`\`
🛡️ **Security Note:** (CWE-369) Unhandled division by zero can crash applications — a Denial of Service risk.
✅ **Prevention:** Always validate divisors before dividing. Use try/except ZeroDivisionError.`;

  if (/might not have been initialized|uninitialized/i.test(text))
    return `🔍 **Error Detected:** Uninitialised Variable
📋 **Category:** Semantic Error
💡 **Plain Explanation:** You declared a variable but never gave it a value before trying to use it. Java local variables have no default value — you must assign one.
🔧 **Secure Fix:**
\`\`\`
// Before (buggy):
int result;
System.out.println(result);  // No value!

// After (correct):
int result = 0;  // Initialize with default
System.out.println(result);
\`\`\`
🛡️ **Security Note:** In C/C++, uninitialized variables can expose sensitive stack data (CWE-457).
✅ **Prevention:** Always initialize every variable at the point of declaration.`;

  if (/undeclared/i.test(text))
    return `🔍 **Error Detected:** Undeclared Identifier
📋 **Category:** Semantic Error
💡 **Plain Explanation:** You used a variable in C without declaring it first. C requires every variable to be declared with a data type before it can be used.
🔧 **Secure Fix:**
\`\`\`
// Before (buggy):
counter = counter + 1;  // Never declared!

// After (correct):
int counter = 0;        // Declare with type
counter = counter + 1;
\`\`\`
🛡️ **Security Note:** Implicit declarations in older C standards can cause dangerous type mismatches.
✅ **Prevention:** Always declare variables at the top of their scope. Enable -Wall compiler flag.`;

  if (/\bgets\s*\(|buffer overflow/i.test(text))
    return `🔍 **Error Detected:** Buffer Overflow Risk
📋 **Category:** 🛡️ Security Risk (CWE-120)
💡 **Plain Explanation:** The gets() function reads input without checking buffer size — an attacker can overflow memory by sending more data than the buffer can hold.
🔧 **Secure Fix:**
\`\`\`
// Before (DANGEROUS):
char buf[10];
gets(buf);  // No bounds checking!

// After (SECURE):
char buf[10];
fgets(buf, sizeof(buf), stdin);  // Bounded read
\`\`\`
🛡️ **Security Note:** CRITICAL — CWE-120 Buffer Overflow. gets() has been removed from C11 standard. Never use it.
✅ **Prevention:** Always use fgets() with explicit size. Compile with -fsanitize=address during testing.`;

  // Generic fallback
  const cls = ErrorClassifier.classify(text);
  const lang = ErrorDetector.detectLanguage(text);
  return `🔍 **Error Detected:** ${cls.label.replace(/[🔍📝🛡️⚠️]/g, '').trim()}
📋 **Category:** ${cls.label}
🌐 **Language:** ${lang}
💡 **Plain Explanation:** The compiler or interpreter found a problem in your code. Paste the full error message with line numbers for a more specific fix.
🔧 **Secure Fix:** Share the complete error output for a precise code fix.
🛡️ **Security Note:** Always follow secure coding guidelines when applying fixes.
✅ **Prevention:** Use a linter and enable all compiler warnings to catch errors early.`;
}

// ── MAIN SEND FUNCTION ─────────────────────────────────────────
async function sendMessage(overrideText) {
  if (isLoading) return;

  const inputEl = document.getElementById('userInput');
  const raw = overrideText || inputEl.value.trim();
  const text = SecurityFilter.sanitizeInput(raw);
  if (!text) return;

  if (!overrideText) { inputEl.value = ''; inputEl.style.height = 'auto'; }

  UI.appendUserMsg(text);
  conversation.push({ role: 'user', content: text });

  isLoading = true;
  document.getElementById('sendBtn').disabled = true;
  UI.setPipeline('detect');
  UI.appendTyping();

  await new Promise(r => setTimeout(r, 350));
  UI.setPipeline('classify');
  await new Promise(r => setTimeout(r, 250));
  UI.setPipeline('fix');

  let responseText = '';
  let cls = ErrorClassifier.classify(text);

  // ── ROUTE: Source code vs Error message ──────────────────────
  const isCode = CodeAnalyzer.isSourceCode(text);

  if (isCode && ANTHROPIC_API_KEY) {
    // AI mode: analyze code via Claude
    try {
      const codePrompt = `The user pasted this SOURCE CODE (not an error message). Analyze it as a compiler would, find all errors and warnings, then respond in this format:

🔬 **Code Analysis — [Language]**
📌 Found **N issues** in your code:

For each issue:
---
**Issue N: [icon] [Error Type]**
📍 **Line X:** \`problem code\`
⚠️ **Error:** [what the compiler would say]
🔐 **Reference:** [CWE if applicable]
🔧 **Fix:**
\`\`\`
corrected code
\`\`\`

At the end add a tip on how to compile/run with full warnings enabled.
Mandatory: never suggest insecure fixes. Follow all security rules.

User's code:
\`\`\`
${text}
\`\`\``;

      const res = await fetch('https://api.anthropic.com/v1/messages', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-api-key': ANTHROPIC_API_KEY,
          'anthropic-version': '2023-06-01',
          'anthropic-dangerous-direct-browser-access': 'true'
        },
        body: JSON.stringify({
          model: 'claude-sonnet-4-20250514',
          max_tokens: 1200,
          system: SecurityFilter.buildSystemPrompt(),
          messages: [{ role: 'user', content: codePrompt }]
        })
      });
      if (!res.ok) throw new Error(`API ${res.status}`);
      const data = await res.json();
      responseText = data.content.map(b => b.text || '').join('\n');
      cls = { label: '🔬 Code Analysis', color: '#00e5a0', bg: 'rgba(0,229,160,0.15)', border: 'rgba(0,229,160,0.4)', cwe: null };
    } catch (err) {
      console.error('API error:', err);
      responseText = CodeAnalyzer.formatAnalysisResponse(text);
      cls = { label: '🔬 Code Analysis', color: '#00e5a0', bg: 'rgba(0,229,160,0.15)', border: 'rgba(0,229,160,0.4)', cwe: null };
    }

  } else if (isCode) {
    // Offline code analysis
    responseText = CodeAnalyzer.formatAnalysisResponse(text);
    cls = { label: '🔬 Code Analysis', color: '#00e5a0', bg: 'rgba(0,229,160,0.15)', border: 'rgba(0,229,160,0.4)', cwe: null };

  } else if (ANTHROPIC_API_KEY) {
    // AI mode: analyze error message
    try {
      const res = await fetch('https://api.anthropic.com/v1/messages', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-api-key': ANTHROPIC_API_KEY,
          'anthropic-version': '2023-06-01',
          'anthropic-dangerous-direct-browser-access': 'true'
        },
        body: JSON.stringify({
          model: 'claude-sonnet-4-20250514',
          max_tokens: 1000,
          system: SecurityFilter.buildSystemPrompt(),
          messages: conversation.slice(-10)
        })
      });
      if (!res.ok) throw new Error(`API ${res.status}`);
      const data = await res.json();
      responseText = data.content.map(b => b.text || '').join('\n');
    } catch (err) {
      console.error('API error:', err);
      responseText = `⚠️ AI service unavailable — using built-in analysis:\n\n${getRuleBasedResponse(text)}`;
    }

  } else {
    // Offline: error message rule-based
    responseText = getRuleBasedResponse(text);
  }

  // Output security validation
  const { safe, warnings } = SecurityFilter.validateResponse(responseText);
  if (!safe) {
    responseText = `🛡️ **Security filter warning:** ${warnings.join(', ')}\n\n` + responseText;
  }

  UI.removeTyping();
  UI.appendAIMsg(responseText, cls);
  conversation.push({ role: 'assistant', content: responseText });

  UI.setPipeline('query');
  isLoading = false;
  document.getElementById('sendBtn').disabled = false;
}

function sendQuick(action) {
  const map = {
    'Explain simply':   'Explain the last error in very simple terms for a beginner.',
    'Classify error':   'What category is this error — syntax, semantic, or security risk?',
    'Show fix':         'Show me the secure fix for this error with code.',
    'Security check':   'Are there security risks with this error? What CWE applies?',
    'Prevention tips':  'How can I prevent this error in future code?'
  };
  sendMessage(map[action] || action);
}

function clearChat() {
  conversation = [];
  UI.setPipeline('query');
  document.getElementById('messages').innerHTML = '';
  UI.renderWelcome();
}
