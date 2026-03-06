// errorDetector.js
// Week 7: Detects programming language and extracts error info from raw input

const ErrorDetector = {

  /**
   * Detect programming language from error message
   * @param {string} text
   * @returns {string} 'Python' | 'Java' | 'C' | 'Unknown'
   */
  detectLanguage(text) {
    const t = text.toLowerCase();

    if (
      /traceback \(most recent call last\)/.test(t) ||
      /nameerror|zerodivisionerror|indentationerror|typeerror|attributeerror|valueerror/.test(t) ||
      /file ".*\.py"/.test(t)
    ) return 'Python';

    if (
      /exception in thread/.test(t) ||
      /java\.lang\.|at java\./.test(t) ||
      /nullpointerexception/.test(t) ||
      /';' expected/.test(t) ||
      /incompatible types|cannot be converted/.test(t) ||
      /might not have been initialized/.test(t) ||
      /reached end of file while parsing/.test(t)
    ) return 'Java';

    if (
      /expected ';'/.test(t) ||
      /undeclared|was not declared in this scope/.test(t) ||
      /segmentation fault/.test(t) ||
      /control reaches end of non-void/.test(t) ||
      /\.(c|cpp|cc|cxx):\d+:\d+/.test(t) ||       // GCC format: file.cpp:5:8
      /\.(c|cpp|cc|cxx): (error|warning|note)/i.test(text) ||
      /'gets' is dangerous/.test(t) ||
      /wdiv-by-zero|wreturn-type|wunused|wsign-compare/.test(t) ||  // GCC warning flags
      /in function '.*'/.test(t)                   // GCC "In function 'main':"
    ) return 'C';

    return 'Unknown';
  },

  /**
   * Extract structured error information
   * @param {string} input
   * @returns {object}
   */
  extractErrorInfo(input) {
    const language = this.detectLanguage(input);
    const lines = input.split('\n').map(l => l.trim()).filter(Boolean);

    // Extract line number — handles: "line 5", ".cpp:5:8", ".c:5:"
    let lineNumber = null;
    const lineMatch = input.match(/\.(?:c|cpp|cc|cxx):(\d+):\d+/i) ||
                      input.match(/line (\d+)/i) ||
                      input.match(/\.(?:java|py):(\d+)/i);
    if (lineMatch) lineNumber = parseInt(lineMatch[1]);

    // Extract error type
    let errorType = 'Unknown Error';
    const patterns = [
      /^(NameError|TypeError|ValueError|ZeroDivisionError|SyntaxError|IndentationError|AttributeError):/im,
      /^(error|warning|fatal error):\s*(.+)/im,
      /^(Exception in thread .+?)\s/im,
    ];
    for (const p of patterns) {
      const m = input.match(p);
      if (m) { errorType = (m[1] || m[0]).trim(); break; }
    }

    return { raw: input, language, errorType, lineNumber, lines, timestamp: new Date().toISOString() };
  },

  /**
   * Check if input looks like a compiler error
   * @param {string} input
   * @returns {boolean}
   */
  isCompilerError(input) {
    return /error:|warning:|exception|traceback|syntaxerror|nameerror|typeerror|undeclared|not defined/i.test(input);
  }
};