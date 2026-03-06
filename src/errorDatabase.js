// errorDatabase.js
// Week 5: Compiler error dataset + sample scenarios for C, Java, Python

const ERROR_DATABASE = {
  c: {
    syntax: [
      {
        id: "C-SYN-001", name: "Missing Semicolon",
        pattern: /expected ';'|missing ';'/i,
        exampleError: "error: expected ';' before '}' token",
        exampleCode: `int main() {\n  int x = 5\n  return 0;\n}`,
        fixCode: `int main() {\n  int x = 5; // Add semicolon\n  return 0;\n}`,
        explanation: "C requires a semicolon at the end of every statement.",
        securityNote: null,
        prevention: "Enable compiler warnings (-Wall) and use a linter like clang-tidy."
      },
      {
        id: "C-SYN-002", name: "Undeclared Identifier",
        pattern: /undeclared|was not declared in this scope/i,
        exampleError: "error: 'counter' undeclared (first use in this function)",
        exampleCode: `int main() {\n  counter = 0;\n  return 0;\n}`,
        fixCode: `int main() {\n  int counter = 0;\n  return 0;\n}`,
        explanation: "C requires all variables to be declared with a type before use.",
        securityNote: null,
        prevention: "Always declare variables at the top of their scope with explicit types."
      },
      {
        id: "C-SYN-003", name: "Missing Return Statement",
        pattern: /control reaches end of non-void function/i,
        exampleError: "warning: control reaches end of non-void function",
        exampleCode: `int add(int a, int b) {\n  int sum = a + b;\n}`,
        fixCode: `int add(int a, int b) {\n  int sum = a + b;\n  return sum;\n}`,
        explanation: "A function with a non-void return type must return a value.",
        securityNote: "Missing returns can lead to undefined behavior.",
        prevention: "Always include a return statement in every non-void function path."
      }
    ],
    semantic: [
      {
        id: "C-SEM-001", name: "Buffer Overflow Risk",
        pattern: /gets\s*\(|strcpy\s*\(/i,
        exampleError: "warning: 'gets' is dangerous and should not be used",
        exampleCode: `char buf[10];\ngets(buf);`,
        fixCode: `char buf[10];\nfgets(buf, sizeof(buf), stdin); // Safe bounded read`,
        explanation: "gets() does not check buffer bounds, allowing memory overflow attacks.",
        securityNote: "SECURITY RISK (CWE-120): Use fgets() with explicit size limits.",
        prevention: "Never use gets(). Use fgets() or strncpy() with size checks."
      },
      {
        id: "C-SEM-002", name: "Uninitialized Variable",
        pattern: /uninitialized variable|may be used uninitialized/i,
        exampleError: "warning: 'result' may be used uninitialized in this function",
        exampleCode: `int result;\nif (x > 0) result = x;\nprintf(\"%d\", result);`,
        fixCode: `int result = 0;\nif (x > 0) result = x;\nprintf(\"%d\", result);`,
        explanation: "Using a variable before assigning it reads garbage from memory.",
        securityNote: "Uninitialized variables can leak sensitive memory values.",
        prevention: "Always initialize variables at the point of declaration."
      },
      {
        id: "C-SEM-003", name: "Format String Vulnerability",
        pattern: /printf\s*\(\s*[a-zA-Z_]/i,
        exampleError: "warning: format not a string literal and no format arguments",
        exampleCode: `printf(userInput);`,
        fixCode: `printf(\"%s\", userInput); // Always use format specifier`,
        explanation: "Passing user input directly to printf() allows attackers to read/write memory.",
        securityNote: "CRITICAL (CWE-134): Always use format specifiers like %s.",
        prevention: "Never pass user-controlled strings as the format argument to printf()."
      }
    ]
  },

  java: {
    syntax: [
      {
        id: "JAVA-SYN-001", name: "Missing Semicolon",
        pattern: /';' expected/i,
        exampleError: "error: ';' expected\n  int x = 5\n           ^",
        exampleCode: `int x = 5`,
        fixCode: `int x = 5;`,
        explanation: "Java requires a semicolon at the end of every statement.",
        securityNote: null,
        prevention: "Use an IDE like VS Code or IntelliJ that highlights syntax errors in real-time."
      },
      {
        id: "JAVA-SYN-002", name: "Reached End of File",
        pattern: /reached end of file while parsing/i,
        exampleError: "error: reached end of file while parsing",
        exampleCode: `public class Main {\n  public static void main(String[] args) {\n    System.out.println("Hello");\n  }\n// Missing }`,
        fixCode: `public class Main {\n  public static void main(String[] args) {\n    System.out.println("Hello");\n  }\n}`,
        explanation: "The compiler reached end of file expecting more code — usually a missing closing brace.",
        securityNote: null,
        prevention: "Ensure every opening brace has a matching closing brace."
      }
    ],
    semantic: [
      {
        id: "JAVA-SEM-001", name: "NullPointerException",
        pattern: /NullPointerException|cannot be null/i,
        exampleError: "Exception in thread \"main\" java.lang.NullPointerException",
        exampleCode: `String name = null;\nSystem.out.println(name.length());`,
        fixCode: `String name = null;\nif (name != null) {\n  System.out.println(name.length());\n}`,
        explanation: "You called a method on a null object reference.",
        securityNote: "Null dereferences (CWE-476) can cause denial of service if unhandled.",
        prevention: "Always check for null before dereferencing. Use Optional<T> in Java 8+."
      },
      {
        id: "JAVA-SEM-002", name: "Type Mismatch",
        pattern: /incompatible types|cannot convert/i,
        exampleError: "error: incompatible types: String cannot be converted to int",
        exampleCode: `int number = "42";`,
        fixCode: `int number = Integer.parseInt("42");`,
        explanation: "You assigned a value of the wrong type. Java requires types to match or be explicitly converted.",
        securityNote: null,
        prevention: "Use explicit type conversion methods like Integer.parseInt()."
      },
      {
        id: "JAVA-SEM-003", name: "Uninitialized Variable",
        pattern: /variable .* might not have been initialized/i,
        exampleError: "error: variable result might not have been initialized",
        exampleCode: `int result;\nSystem.out.println(result);`,
        fixCode: `int result = 0;\nSystem.out.println(result);`,
        explanation: "Java requires local variables to be initialized before use.",
        securityNote: null,
        prevention: "Always initialize local variables at declaration time."
      }
    ]
  },

  python: {
    syntax: [
      {
        id: "PY-SYN-001", name: "SyntaxError: Invalid Syntax",
        pattern: /SyntaxError: invalid syntax/i,
        exampleError: "SyntaxError: invalid syntax\n  File \"main.py\", line 3\n    if x = 5:",
        exampleCode: `if x = 5:\n  print(x)`,
        fixCode: `if x == 5:\n  print(x)`,
        explanation: "Using = (assignment) instead of == (comparison) in a condition.",
        securityNote: null,
        prevention: "Remember: = assigns, == compares. Use pylint/flake8 linter."
      },
      {
        id: "PY-SYN-002", name: "IndentationError",
        pattern: /IndentationError/i,
        exampleError: "IndentationError: expected an indented block after 'if' statement",
        exampleCode: `if True:\nprint("Hello")`,
        fixCode: `if True:\n    print("Hello") # 4-space indent`,
        explanation: "Python uses indentation to define code blocks. Lines must be consistently indented.",
        securityNote: null,
        prevention: "Use 4 spaces (not tabs) for indentation."
      }
    ],
    semantic: [
      {
        id: "PY-SEM-001", name: "NameError",
        pattern: /NameError: name '.*' is not defined/i,
        exampleError: "NameError: name 'counter' is not defined",
        exampleCode: `print(counter)`,
        fixCode: `counter = 0\nprint(counter)`,
        explanation: "You used a variable name that doesn't exist in the current scope.",
        securityNote: null,
        prevention: "Define all variables before using them."
      },
      {
        id: "PY-SEM-002", name: "ZeroDivisionError",
        pattern: /ZeroDivisionError/i,
        exampleError: "ZeroDivisionError: division by zero",
        exampleCode: `result = 10 / 0`,
        fixCode: `divisor = 0\nif divisor != 0:\n  result = 10 / divisor\nelse:\n  print("Error: Cannot divide by zero")`,
        explanation: "You attempted to divide a number by zero, which is mathematically undefined.",
        securityNote: "Unhandled division by zero can crash applications (DoS, CWE-369).",
        prevention: "Always validate divisors before division. Use try/except ZeroDivisionError."
      },
      {
        id: "PY-SEM-003", name: "TypeError",
        pattern: /TypeError/i,
        exampleError: "TypeError: unsupported operand type(s) for +: 'int' and 'str'",
        exampleCode: `result = 5 + "10"`,
        fixCode: `result = 5 + int("10")\n# OR\nresult = str(5) + "10"`,
        explanation: "You performed an operation on incompatible types.",
        securityNote: null,
        prevention: "Use explicit type conversion: int(), str(), float(). Check types with isinstance()."
      }
    ]
  }
};

const SAMPLE_SCENARIOS = [
  {
    id: "s1", name: "Type Mismatch Error", language: "Java", category: "Semantic", icon: "☕",
    errorMessage: `error: incompatible types: String cannot be converted to int\n  int number = "42";\n               ^`
  },
  {
    id: "s2", name: "Missing Semicolon", language: "C", category: "Syntax", icon: "⚙️",
    errorMessage: `error: expected ';' before '}' token\n  int x = 5\n           ^`
  },
  {
    id: "s3", name: "NameError", language: "Python", category: "Semantic", icon: "🐍",
    errorMessage: `NameError: name 'counter' is not defined\nTraceback (most recent call last):\n  File "main.py", line 3, in <module>\n    print(counter)`
  },
  {
    id: "s4", name: "Uninitialised Variable", language: "Java", category: "Semantic", icon: "☕",
    errorMessage: `error: variable result might not have been initialized\n  System.out.println(result);\n                     ^`
  },
  {
    id: "s5", name: "Division by Zero", language: "Python", category: "Semantic", icon: "🐍",
    errorMessage: `ZeroDivisionError: division by zero\nTraceback (most recent call last):\n  File "calc.py", line 5, in <module>\n    result = total / count`
  },
  {
    id: "s6", name: "Undeclared Identifier", language: "C", category: "Semantic", icon: "⚙️",
    errorMessage: `error: 'counter' undeclared (first use in this function)\n  counter = counter + 1;\n  ^~~~~~~`
  }
];
