// classifier.js
// Week 7: Classifies compiler errors into Syntax, Semantic, or Security Risk

const ErrorClassifier = {

  classify(text) {
    // Security Risk (highest priority)
    if (/\bgets\s*\(|buffer overflow|format string|printf\s*\([a-z_]/i.test(text)) {
      return {
        label: '🛡️ Security Risk',
        color: '#ef4444',
        bg: 'rgba(239,68,68,0.15)',
        border: 'rgba(239,68,68,0.4)',
        cwe: this.getCWE(text)
      };
    }

    // Semantic Error
    if (/NullPointerException|NameError|ZeroDivisionError|TypeError|incompatible types|undeclared|not defined|uninitialized|might not have been initialized|cannot be converted/i.test(text)) {
      return {
        label: '🔍 Semantic Error',
        color: '#f59e0b',
        bg: 'rgba(245,158,11,0.15)',
        border: 'rgba(245,158,11,0.4)',
        cwe: null
      };
    }

    // Syntax Error
    if (/expected ';'|';' expected|SyntaxError|IndentationError|reached end of file|invalid syntax|unexpected token/i.test(text)) {
      return {
        label: '📝 Syntax Error',
        color: '#3b82f6',
        bg: 'rgba(59,130,246,0.15)',
        border: 'rgba(59,130,246,0.4)',
        cwe: null
      };
    }

    // General
    return {
      label: '⚠️ General Error',
      color: '#8b5cf6',
      bg: 'rgba(139,92,246,0.15)',
      border: 'rgba(139,92,246,0.4)',
      cwe: null
    };
  },

  getCWE(text) {
    if (/gets|strcpy|buffer/i.test(text)) return 'CWE-120';
    if (/format string|printf/i.test(text)) return 'CWE-134';
    if (/null.*deref|nullpointer/i.test(text)) return 'CWE-476';
    if (/division.*zero|zerodivision/i.test(text)) return 'CWE-369';
    return 'CWE-Unknown';
  }
};
