// codeAnalyzer.js
// Detects when user pastes SOURCE CODE (not an error message)
// and statically analyzes it to find errors — simulating what a compiler would report

const CodeAnalyzer = {

  /**
   * Detect if the input is source code rather than a compiler error message
   */
  isSourceCode(text) {
    const t = text.trim();

    // Definitely an error message — not code
    if (/traceback \(most recent call last\)/i.test(t)) return false;
    if (/exception in thread/i.test(t)) return false;
    if (/^\s*\d+\.\w+:\d+:\d+:\s*(error|warning)/im.test(t)) return false; // GCC format
    if (/(error|warning):\s+.+(expected|undeclared|cannot|incompatible)/i.test(t)) return false;

    // Strong code indicators
    if (/\bint\s+\w+\s*[=;(,]/.test(t)) return true;           // int x = ...
    if (/\bvoid\s+\w+\s*\(/.test(t)) return true;              // void func(
    if (/\bpublic\s+(static|class|void)\b/.test(t)) return true; // Java
    if (/\bdef\s+\w+\s*\(/.test(t)) return true;               // Python def
    if (/#include\s*</.test(t)) return true;                    // C include
    if (/\bprintf\s*\(/.test(t)) return true;                   // printf(
    if (/\bSystem\.out\.print/.test(t)) return true;            // Java print
    if (/\bimport\s+\w+/.test(t)) return true;                  // Python import
    if (/\bclass\s+\w+/.test(t)) return true;                   // class
    if (/\bfor\s*\(/.test(t)) return true;                      // for loop
    if (/\bwhile\s*\(/.test(t)) return true;                    // while loop
    if (/\bif\s*\(/.test(t)) return true;                       // if statement
    if (/\breturn\s+.+;/.test(t)) return true;                  // return x;

    // Inline code like: int x=3;y=3;
    if (/\b(int|float|double|char|bool|long|short)\s+\w+\s*=/.test(t)) return true;

    return false;
  },

  /**
   * Detect language from source code
   */
  detectCodeLanguage(text) {
    if (/#include|printf|scanf|int main\s*\(|void\s+\w+\s*\(/.test(text)) return 'C';
    if (/public\s+class|System\.out|import\s+java\./.test(text)) return 'Java';
    if (/def\s+\w+\s*\(|import\s+\w+|print\s*\(|elif\b/.test(text)) return 'Python';
    // Fallback: has int/char/float declarations → likely C
    if (/\b(int|char|float|double)\s+\w+/.test(text)) return 'C';
    return 'Unknown';
  },

  /**
   * Analyze source code and return a list of found errors/warnings
   */
  analyzeCode(text) {
    const lang = this.detectCodeLanguage(text);
    const errors = [];

    if (lang === 'C' || lang === 'Unknown') {
      errors.push(...this._analyzeCCode(text));
    }
    if (lang === 'Java') {
      errors.push(...this._analyzeJavaCode(text));
    }
    if (lang === 'Python') {
      errors.push(...this._analyzePythonCode(text));
    }

    return { lang, errors };
  },

  // ── C CODE ANALYSIS ─────────────────────────────────────────
  _analyzeCCode(text) {
    const errors = [];
    const lines = text.split('\n');

    lines.forEach((line, i) => {
      const ln = i + 1;
      const t = line.trim();
      if (!t || t.startsWith('//')) return;

      // Missing semicolon: line ends with ) or identifier but no ;
      // e.g.  int x=3 (no semicolon, next char isn't { or ,)
      if (/^(int|float|double|char|long|short|bool)\s+\w+\s*=\s*[^;{]+$/.test(t) &&
          !t.endsWith('{') && !t.endsWith(',') && !t.endsWith(';')) {
        errors.push({
          line: ln, code: line.trim(),
          type: 'Syntax Error',
          message: `missing semicolon ';' at end of declaration`,
          gcc: `${ln}:${line.length}: error: expected ';' before end of line`,
          fix: t + ';',
          cwe: null
        });
      }

      // Undeclared variable: assignment without type declaration
      // e.g.  y=3;  (no int/float/etc before it)
      const bareAssign = t.match(/^([a-zA-Z_]\w*)\s*=\s*[^=]/);
      if (bareAssign) {
        const varName = bareAssign[1];
        const keywords = ['if','else','while','for','return','printf','scanf','main','int','float','char','double','void','long','short'];
        // Check if this variable was declared somewhere in the full text
        const declared = new RegExp(`\\b(int|float|double|char|long|short)\\s+${varName}\\b`).test(text);
        if (!declared && !keywords.includes(varName)) {
          errors.push({
            line: ln, code: line.trim(),
            type: 'Semantic Error',
            message: `'${varName}' undeclared (first use in this function)`,
            gcc: `${ln}:1: error: '${varName}' undeclared (first use in this function)`,
            fix: `int ${varName} = ${t.split('=')[1].replace(';','').trim()};`,
            cwe: null
          });
        }
      }

      // Division by zero literal
      if (/\/\s*0\b/.test(t)) {
        errors.push({
          line: ln, code: line.trim(),
          type: 'Semantic Error',
          message: `division by zero [-Wdiv-by-zero]`,
          gcc: `${ln}:${t.indexOf('/')+1}: warning: division by zero [-Wdiv-by-zero]`,
          fix: t.replace(/\/\s*0/, '/ divisor  /* ensure divisor != 0 */'),
          cwe: 'CWE-369'
        });
      }

      // Dangerous gets()
      if (/\bgets\s*\(/.test(t)) {
        errors.push({
          line: ln, code: line.trim(),
          type: 'Security Risk',
          message: `'gets' is dangerous and should not be used`,
          gcc: `${ln}:1: warning: 'gets' is dangerous [-W]`,
          fix: t.replace(/\bgets\s*\(([^)]+)\)/, 'fgets($1, sizeof($1), stdin)'),
          cwe: 'CWE-120'
        });
      }

      // printf without format string: printf(var)
      if (/\bprintf\s*\(\s*[a-zA-Z_]\w*\s*\)/.test(t)) {
        errors.push({
          line: ln, code: line.trim(),
          type: 'Security Risk',
          message: `format not a string literal — potential format string vulnerability`,
          gcc: `${ln}:1: warning: format not a string literal and no format arguments`,
          fix: t.replace(/printf\s*\(\s*(\w+)\s*\)/, 'printf("%s", $1)'),
          cwe: 'CWE-134'
        });
      }

      // Null pointer dereference risk: pointer declared but set to NULL then used
      if (/\*\w+\s*=/.test(t) && /NULL/.test(text)) {
        // basic heuristic only
      }
    });

    return errors;
  },

  // ── JAVA CODE ANALYSIS ───────────────────────────────────────
  _analyzeJavaCode(text) {
    const errors = [];
    const lines = text.split('\n');

    lines.forEach((line, i) => {
      const ln = i + 1;
      const t = line.trim();
      if (!t || t.startsWith('//')) return;

      // Missing semicolon in Java
      if (/^(int|float|double|String|boolean|long|char)\s+\w+\s*=\s*[^;{]+$/.test(t)) {
        errors.push({
          line: ln, code: t,
          type: 'Syntax Error',
          message: `';' expected`,
          gcc: `${ln}: error: ';' expected`,
          fix: t + ';',
          cwe: null
        });
      }

      // Type mismatch: int x = "string"
      if (/\bint\s+\w+\s*=\s*"/.test(t)) {
        const varMatch = t.match(/int\s+(\w+)\s*=\s*"([^"]+)"/);
        if (varMatch) {
          errors.push({
            line: ln, code: t,
            type: 'Semantic Error',
            message: `incompatible types: String cannot be converted to int`,
            gcc: `${ln}: error: incompatible types: String cannot be converted to int`,
            fix: `int ${varMatch[1]} = Integer.parseInt("${varMatch[2]}");`,
            cwe: null
          });
        }
      }

      // Division by zero
      if (/\/\s*0\b/.test(t)) {
        errors.push({
          line: ln, code: t,
          type: 'Semantic Error',
          message: `division by zero`,
          gcc: `${ln}: warning: division by zero`,
          fix: t.replace(/\/\s*0/, '/ divisor  // ensure divisor != 0'),
          cwe: 'CWE-369'
        });
      }
    });

    return errors;
  },

  // ── PYTHON CODE ANALYSIS ─────────────────────────────────────
  _analyzePythonCode(text) {
    const errors = [];
    const lines = text.split('\n');
    const definedVars = new Set();

    // First pass: collect defined variable names
    lines.forEach(line => {
      const m = line.match(/^([a-zA-Z_]\w*)\s*=/);
      if (m) definedVars.add(m[1]);
      const im = line.match(/^import\s+(\w+)/);
      if (im) definedVars.add(im[1]);
    });

    lines.forEach((line, i) => {
      const ln = i + 1;
      const t = line.trim();
      if (!t || t.startsWith('#')) return;

      // Division by zero literal
      if (/\/\s*0\b/.test(t)) {
        errors.push({
          line: ln, code: t,
          type: 'Semantic Error',
          message: `ZeroDivisionError: division by zero`,
          gcc: `line ${ln}: ZeroDivisionError: division by zero`,
          fix: t.replace(/\/\s*0/, '/ divisor  # ensure divisor != 0'),
          cwe: 'CWE-369'
        });
      }

      // Assignment with = in condition
      if (/^\s*if\s+\w+\s*=[^=]/.test(t)) {
        errors.push({
          line: ln, code: t,
          type: 'Syntax Error',
          message: `SyntaxError: invalid syntax — use == for comparison, not =`,
          gcc: `line ${ln}: SyntaxError: invalid syntax`,
          fix: t.replace(/=(?!=)/, '=='),
          cwe: null
        });
      }

      // Missing colon in if/for/while/def
      if (/^\s*(if|elif|else|for|while|def|class)\b.*[^:]\s*$/.test(t) && !/^\s*#/.test(t)) {
        errors.push({
          line: ln, code: t,
          type: 'Syntax Error',
          message: `SyntaxError: expected ':' at end of statement`,
          gcc: `line ${ln}: SyntaxError: expected ':'`,
          fix: t.replace(/\s*$/, ':'),
          cwe: null
        });
      }
    });

    return errors;
  },

  /**
   * Format analysis results into a chatbot response string
   */
  formatAnalysisResponse(text) {
    const { lang, errors } = this.analyzeCode(text);

    if (errors.length === 0) {
      return `✅ **No obvious errors detected** in your ${lang} code snippet.\n\n💡 **Note:** This is a static pattern analysis, not a real compiler. For full validation, compile with:\n\`\`\`\n${lang === 'C' ? 'gcc -Wall -Wextra yourfile.c' : lang === 'Java' ? 'javac YourFile.java' : 'python3 yourfile.py'}\n\`\`\``;
    }

    let response = `🔬 **Code Analysis — ${lang}**\n📌 Found **${errors.length} issue${errors.length > 1 ? 's' : ''}** in your code:\n\n`;

    errors.forEach((err, idx) => {
      const icon = err.type === 'Security Risk' ? '🛡️' : err.type === 'Syntax Error' ? '📝' : '🔍';
      response += `---\n**Issue ${idx + 1}: ${icon} ${err.type}**\n`;
      response += `📍 **Line ${err.line}:** \`${err.code}\`\n`;
      response += `⚠️ **Error:** ${err.message}\n`;
      if (err.cwe) response += `🔐 **Reference:** ${err.cwe}\n`;
      response += `🔧 **Fix:**\n\`\`\`\n// Line ${err.line} — corrected:\n${err.fix}\n\`\`\`\n\n`;
    });

    response += `---\n✅ **Tip:** Compile with \`${lang === 'Python' ? 'python3 -m py_compile' : lang === 'Java' ? 'javac -Xlint:all' : 'gcc -Wall -Wextra'}\` to catch all errors.`;
    return response;
  }
};
