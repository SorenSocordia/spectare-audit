/**
 * Code Scorer — Language-Specific Security & Quality Pattern Definitions
 *
 * Z105-A Sprint: Purpose-built vocabulary for source code discrimination.
 *
 * Design principle: every pattern here was chosen because it appears
 * DIFFERENTIALLY in vulnerable/low-quality code vs. mature, well-maintained
 * library code. Patterns that fire equally on both are not included.
 *
 * Three signal types:
 *   securityPatterns  — raise riskScore (vulnerability indicators)
 *   qualityPatterns   — lower riskScore (maturity indicators)
 *   debtPatterns      — raise riskScore moderately (maintainability drag)
 */

export type Severity = 'HIGH' | 'MEDIUM' | 'LOW'

export interface SecurityPattern {
  name: string
  pattern: RegExp
  severity: Severity
  weight: number
  description: string
  primitive: string  // canonical primitive this maps to
}

export interface QualityPattern {
  name: string
  pattern: RegExp
  bonusWeight: number  // amount subtracted from risk score
  description: string
}

export interface DebtPattern {
  name: string
  pattern: RegExp
  weight: number
  description: string
}

export interface LanguagePatternConfig {
  id: string
  displayName: string
  securityPatterns: SecurityPattern[]
  qualityPatterns: QualityPattern[]
  debtPatterns: DebtPattern[]
}

// ── JavaScript / TypeScript ────────────────────────────────────────────────────

const JS_SECURITY: SecurityPattern[] = [
  // Code injection — HIGH
  {
    name: 'eval-call',
    pattern: /\beval\s*\(/g,
    severity: 'HIGH',
    weight: 15,
    description: 'eval() executes arbitrary code; classic injection vector',
    primitive: 'AUTHORIZATION',
  },
  {
    name: 'function-constructor',
    pattern: /new\s+Function\s*\(/g,
    severity: 'HIGH',
    weight: 15,
    description: 'new Function() is equivalent to eval()',
    primitive: 'AUTHORIZATION',
  },
  {
    name: 'innerHTML-assignment',
    pattern: /\.innerHTML\s*=/g,
    severity: 'HIGH',
    weight: 12,
    description: 'Direct innerHTML assignment is a primary XSS vector',
    primitive: 'AUTHORIZATION',
  },
  {
    name: 'document-write',
    pattern: /document\.write\s*\(/g,
    severity: 'HIGH',
    weight: 12,
    description: 'document.write() can introduce XSS via reflected input',
    primitive: 'AUTHORIZATION',
  },
  {
    name: 'dangerous-html-prop',
    pattern: /dangerouslySetInnerHTML/g,
    severity: 'HIGH',
    weight: 12,
    description: 'React escape hatch; requires sanitization of input',
    primitive: 'AUTHORIZATION',
  },
  // Prototype pollution — HIGH
  {
    name: 'proto-assignment',
    pattern: /__proto__\s*=/g,
    severity: 'HIGH',
    weight: 15,
    description: 'Direct __proto__ manipulation enables prototype pollution',
    primitive: 'CONSISTENCY',
  },
  {
    name: 'prototype-pollution-path',
    pattern: /\[['"]__proto__['"]\]|\[['"]constructor['"]\]\s*\[['"]prototype['"]\]/g,
    severity: 'HIGH',
    weight: 15,
    description: 'Bracket notation prototype chain access — pollution vector',
    primitive: 'CONSISTENCY',
  },
  // Child process / shell — HIGH
  {
    name: 'exec-shell',
    pattern: /\bexec\s*\(\s*[^)]*\$\{|child_process\.exec\s*\(/g,
    severity: 'HIGH',
    weight: 15,
    description: 'Shell execution with template literal input — command injection',
    primitive: 'AUTHORIZATION',
  },
  {
    name: 'child-process-shell-true',
    pattern: /shell\s*:\s*true/g,
    severity: 'HIGH',
    weight: 12,
    description: 'child_process with shell:true allows shell metacharacter injection',
    primitive: 'AUTHORIZATION',
  },
  // Path traversal / file ops — HIGH
  {
    name: 'path-traversal-pattern',
    pattern: /\.\.\s*[/\\]|readFile[Ss]ync?\s*\([^)]*req\.|createReadStream\s*\([^)]*req\./g,
    severity: 'HIGH',
    weight: 12,
    description: 'Path containing "../" or request-derived path — traversal risk',
    primitive: 'AUTHORIZATION',
  },
  // SQL injection — HIGH
  {
    name: 'sql-string-concat',
    pattern: /['"`]\s*SELECT|['"`]\s*INSERT|['"`]\s*UPDATE|['"`]\s*DELETE.*\+\s*(?:req|user|input|param)/gi,
    severity: 'HIGH',
    weight: 15,
    description: 'SQL query string concatenation with user-controlled input',
    primitive: 'AUTHORIZATION',
  },
  // Deserialization — HIGH
  {
    name: 'node-serialize',
    pattern: /serialize\.unserialize\s*\(|node-serialize/g,
    severity: 'HIGH',
    weight: 15,
    description: 'node-serialize unserialize() allows arbitrary code execution',
    primitive: 'AUTHORIZATION',
  },
  // Weak crypto / randomness — MEDIUM
  {
    name: 'math-random-security',
    pattern: /Math\.random\s*\(\s*\)/g,
    severity: 'MEDIUM',
    weight: 7,
    description: 'Math.random() is not cryptographically secure',
    primitive: 'CONSERVATION',
  },
  {
    name: 'md5-usage',
    pattern: /\bmd5\s*\(|require\(['"]md5['"]\)|import.*\bmd5\b/g,
    severity: 'MEDIUM',
    weight: 7,
    description: 'MD5 is broken for cryptographic use',
    primitive: 'CONSERVATION',
  },
  {
    name: 'base64-credential-pattern',
    pattern: /btoa\s*\([^)]*(?:password|secret|key|token)/gi,
    severity: 'MEDIUM',
    weight: 7,
    description: 'Base64-encoding credentials is not encryption',
    primitive: 'PRIVACY',
  },
  // Hardcoded secrets — MEDIUM
  {
    name: 'hardcoded-secret',
    pattern: /(?:password|secret|apiKey|api_key|token)\s*[:=]\s*['"][a-zA-Z0-9+/=_\-]{8,}['"]/gi,
    severity: 'MEDIUM',
    weight: 8,
    description: 'Hardcoded credential or secret in source',
    primitive: 'PRIVACY',
  },
  // Insecure HTTP / TLS — MEDIUM
  {
    name: 'reject-unauthorized-false',
    pattern: /rejectUnauthorized\s*:\s*false/g,
    severity: 'MEDIUM',
    weight: 8,
    description: 'Disabling TLS certificate validation',
    primitive: 'CONSISTENCY',
  },
  {
    name: 'http-protocol-sensitive',
    pattern: /http:\/\/(?!localhost|127\.|0\.0\.0\.0)/g,
    severity: 'LOW',
    weight: 3,
    description: 'Plain HTTP URL (non-local) — data in transit is unencrypted',
    primitive: 'PRIVACY',
  },
  // Buffer unsafe — MEDIUM
  {
    name: 'buffer-alloc-unsafe',
    pattern: /Buffer\.allocUnsafe\s*\(/g,
    severity: 'MEDIUM',
    weight: 7,
    description: 'Buffer.allocUnsafe() leaves memory uninitialized (info leak risk)',
    primitive: 'CONSERVATION',
  },
  // Error swallowing — LOW
  {
    name: 'empty-catch',
    pattern: /catch\s*\([^)]*\)\s*\{\s*(?:\/\/[^\n]*)?\s*\}/g,
    severity: 'LOW',
    weight: 3,
    description: 'Empty or comment-only catch block silently swallows errors',
    primitive: 'ACCOUNTABILITY',
  },
  {
    name: 'catch-only-console',
    pattern: /catch\s*\([^)]*\)\s*\{\s*console\.[a-z]+\s*\([^)]*\)\s*\}/g,
    severity: 'LOW',
    weight: 2,
    description: 'Catch block only logs, does not handle or rethrow',
    primitive: 'ACCOUNTABILITY',
  },
  // Timing attack surface — LOW
  {
    name: 'string-equality-secret',
    pattern: /(?:token|password|secret|hash)\s*===\s*|===\s*(?:token|password|secret|hash)/gi,
    severity: 'LOW',
    weight: 3,
    description: 'Direct string equality for secret comparison (timing attack)',
    primitive: 'CONSISTENCY',
  },
]

const JS_QUALITY: QualityPattern[] = [
  {
    name: 'test-framework-import',
    pattern: /(?:describe|it|test)\s*\(\s*['"]|import.*(?:jest|mocha|vitest|@testing-library)|require\(['"](?:jest|mocha|chai|assert)['"]\)/g,
    bonusWeight: 10,
    description: 'Test framework usage — indicates test coverage',
  },
  {
    name: 'typescript-types',
    pattern: /(?::\s*(?:string|number|boolean|void|unknown|never|any)\b|interface\s+\w|type\s+\w+\s*=|<[A-Z]\w*>)/g,
    bonusWeight: 5,
    description: 'TypeScript type annotations — reduces implicit any, improves safety',
  },
  {
    name: 'jsdoc-documentation',
    pattern: /\/\*\*[\s\S]*?\*\//g,
    bonusWeight: 4,
    description: 'JSDoc documentation block',
  },
  {
    name: 'input-validation-library',
    pattern: /(?:zod|yup|joi|ajv|valibot)\.(?:parse|validate|safeParse)|z\.\w+\(\)/g,
    bonusWeight: 8,
    description: 'Schema validation library — structured input validation',
  },
  {
    name: 'crypto-module-proper',
    pattern: /require\(['"](?:crypto|node:crypto)['"]\)|from\s+['"](?:crypto|node:crypto)['"]/g,
    bonusWeight: 3,
    description: 'Node.js built-in crypto module (prefer over Math.random)',
  },
  {
    name: 'eslint-disable-rationale',
    pattern: /eslint-disable(?!-next).*--\s+\w/g,
    bonusWeight: 2,
    description: 'ESLint disable with explanation comment',
  },
]

const JS_DEBT: DebtPattern[] = [
  {
    name: 'todo-fixme-hack',
    pattern: /\/\/\s*(?:TODO|FIXME|HACK|XXX|BUG|WORKAROUND):/gi,
    weight: 2,
    description: 'Unresolved technical debt marker',
  },
  {
    name: 'commented-out-code-block',
    pattern: /\/\/\s*(?:if|for|while|function|const|let|var|return|class)\s+\w/g,
    weight: 2,
    description: 'Commented-out code block',
  },
  {
    name: 'any-type-cast',
    pattern: /\bas\s+any\b|:\s*any(?:\[\])?[,);\s]/g,
    weight: 2,
    description: 'TypeScript "as any" or ": any" — type safety escape hatch',
  },
  {
    name: 'magic-number',
    pattern: /(?<![a-zA-Z_])\b(?:1000|60000|86400|3600|9999|9000|65536|1024|255|127)\b(?![a-zA-Z_])/g,
    weight: 1,
    description: 'Common magic number (undocumented constant)',
  },
]

// ── Python ────────────────────────────────────────────────────────────────────

const PY_SECURITY: SecurityPattern[] = [
  // Code injection — HIGH
  {
    name: 'eval-call',
    pattern: /\beval\s*\(/g,
    severity: 'HIGH',
    weight: 15,
    description: 'eval() executes arbitrary Python code',
    primitive: 'AUTHORIZATION',
  },
  {
    name: 'exec-call',
    pattern: /\bexec\s*\(/g,
    severity: 'HIGH',
    weight: 15,
    description: 'exec() executes arbitrary Python code',
    primitive: 'AUTHORIZATION',
  },
  {
    name: 'compile-call',
    pattern: /\bcompile\s*\([^)]*user|__import__\s*\(/g,
    severity: 'HIGH',
    weight: 12,
    description: 'compile() or __import__() with dynamic input',
    primitive: 'AUTHORIZATION',
  },
  // Deserialization — HIGH
  {
    name: 'pickle-loads',
    pattern: /pickle\.loads?\s*\(|pickle\.Unpickler\s*\(/g,
    severity: 'HIGH',
    weight: 15,
    description: 'pickle.loads() executes arbitrary code during deserialization',
    primitive: 'AUTHORIZATION',
  },
  {
    name: 'marshal-loads',
    pattern: /marshal\.loads?\s*\(/g,
    severity: 'HIGH',
    weight: 15,
    description: 'marshal.loads() is unsafe on untrusted data',
    primitive: 'AUTHORIZATION',
  },
  {
    name: 'yaml-unsafe-load',
    pattern: /yaml\.load\s*\([^)]*(?!\bLoader\s*=\s*yaml\.SafeLoader)/g,
    severity: 'HIGH',
    weight: 12,
    description: 'yaml.load() without SafeLoader executes arbitrary Python',
    primitive: 'AUTHORIZATION',
  },
  // Shell injection — HIGH
  {
    name: 'os-system',
    pattern: /os\.system\s*\(|subprocess\.\w+\s*\([^)]*shell\s*=\s*True/g,
    severity: 'HIGH',
    weight: 15,
    description: 'os.system() or subprocess with shell=True — command injection',
    primitive: 'AUTHORIZATION',
  },
  {
    name: 'popen-shell',
    pattern: /os\.popen\s*\(|subprocess\.(?:getoutput|getstatusoutput)\s*\(/g,
    severity: 'HIGH',
    weight: 12,
    description: 'os.popen() or getoutput() is vulnerable to shell injection',
    primitive: 'AUTHORIZATION',
  },
  // SQL injection — HIGH
  {
    name: 'sql-string-format',
    pattern: /(?:execute|executemany)\s*\(\s*(?:f['"]|['"].*%s.*['"]|['"].*\.format)/g,
    severity: 'HIGH',
    weight: 15,
    description: 'SQL query built with string formatting — injection vector',
    primitive: 'AUTHORIZATION',
  },
  // Path traversal — HIGH
  {
    name: 'path-traversal',
    pattern: /open\s*\([^)]*(?:request|user_input|param|argv)|os\.path\.join\s*\([^)]*request/g,
    severity: 'HIGH',
    weight: 12,
    description: 'File open with user-controlled path — traversal risk',
    primitive: 'AUTHORIZATION',
  },
  // Weak crypto — MEDIUM
  {
    name: 'hashlib-md5-sha1',
    pattern: /hashlib\.(?:md5|sha1)\s*\(/g,
    severity: 'MEDIUM',
    weight: 7,
    description: 'MD5/SHA1 is broken for password hashing or integrity checks',
    primitive: 'CONSERVATION',
  },
  {
    name: 'random-not-secrets',
    pattern: /\brandom\.(?:random|randint|choice|shuffle)\s*\(/g,
    severity: 'MEDIUM',
    weight: 5,
    description: 'random module is not cryptographically secure',
    primitive: 'CONSERVATION',
  },
  // TLS bypass — MEDIUM
  {
    name: 'ssl-verify-false',
    pattern: /verify\s*=\s*False|ssl_verify\s*=\s*False|CERT_NONE/g,
    severity: 'MEDIUM',
    weight: 8,
    description: 'TLS certificate verification disabled',
    primitive: 'CONSISTENCY',
  },
  // Hardcoded secrets — MEDIUM
  {
    name: 'hardcoded-secret',
    pattern: /(?:password|secret|api_key|token|passwd)\s*=\s*['"][a-zA-Z0-9+/=_\-]{8,}['"]/gi,
    severity: 'MEDIUM',
    weight: 8,
    description: 'Hardcoded credential or secret in source',
    primitive: 'PRIVACY',
  },
  // Temp file race — MEDIUM
  {
    name: 'insecure-tempfile',
    pattern: /tempfile\.mktemp\s*\(/g,
    severity: 'MEDIUM',
    weight: 7,
    description: 'tempfile.mktemp() is vulnerable to TOCTOU race conditions',
    primitive: 'ATOMICITY',
  },
  // Error swallowing — LOW
  {
    name: 'bare-except',
    pattern: /except\s*:/g,
    severity: 'LOW',
    weight: 3,
    description: 'Bare except: catches all exceptions including SystemExit',
    primitive: 'ACCOUNTABILITY',
  },
  {
    name: 'except-pass',
    pattern: /except[^:]*:\s*\n\s*pass\b/g,
    severity: 'LOW',
    weight: 3,
    description: 'Exception caught and silently ignored with pass',
    primitive: 'ACCOUNTABILITY',
  },
  // Debug/trace left in — LOW
  {
    name: 'pdb-in-production',
    pattern: /\bpdb\.set_trace\s*\(\s*\)|\bbreakpoint\s*\(\s*\)/g,
    severity: 'LOW',
    weight: 4,
    description: 'Debugger breakpoint left in production code',
    primitive: 'ACCOUNTABILITY',
  },
  // Template injection — HIGH
  {
    name: 'format-map-injection',
    pattern: /\.format_map\s*\(/g,
    severity: 'HIGH',
    weight: 10,
    description: '.format_map() on user-controlled templates enables SSTI / prompt injection',
    primitive: 'AUTHORIZATION',
  },
  {
    name: 'jinja2-from-string',
    pattern: /from_string\s*\(|Environment\s*\(\s*\)/g,
    severity: 'MEDIUM',
    weight: 8,
    description: 'Jinja2 Template.from_string() or bare Environment() — template injection risk',
    primitive: 'AUTHORIZATION',
  },
  // Archive extraction — HIGH (ZipSlip)
  {
    name: 'archive-extractall',
    pattern: /\.extractall\s*\(/g,
    severity: 'HIGH',
    weight: 12,
    description: '.extractall() without path validation enables ZipSlip directory traversal',
    primitive: 'AUTHORIZATION',
  },
  // CSRF bypass — HIGH
  {
    name: 'csrf-exempt-decorator',
    pattern: /@csrf_exempt|csrf_exempt\s*\(/g,
    severity: 'HIGH',
    weight: 10,
    description: '@csrf_exempt removes CSRF protection — any form action is unprotected',
    primitive: 'AUTHORIZATION',
  },
  // Custom pickle deserialization hooks — HIGH
  {
    name: 'pickle-protocol-hook',
    pattern: /def\s+__reduce__\s*\(|def\s+__setstate__\s*\(/g,
    severity: 'HIGH',
    weight: 12,
    description: '__reduce__ / __setstate__ define custom pickle deserialization — RCE if loaded from untrusted data',
    primitive: 'AUTHORIZATION',
  },
  // Django debug mode — MEDIUM
  {
    name: 'django-debug-on',
    pattern: /\bDEBUG\s*=\s*True\b/g,
    severity: 'MEDIUM',
    weight: 5,
    description: 'DEBUG=True exposes full tracebacks, settings, and SQL queries',
    primitive: 'PRIVACY',
  },
]

const PY_QUALITY: QualityPattern[] = [
  {
    name: 'test-function',
    pattern: /def\s+test_\w+\s*\(|import\s+pytest|import\s+unittest/g,
    bonusWeight: 10,
    description: 'Test functions — indicates test coverage',
  },
  {
    name: 'type-hints',
    pattern: /def\s+\w+\s*\([^)]*:\s*(?:str|int|float|bool|list|dict|Optional|Union|Any)\b|->\s*(?:str|int|float|bool|None|list|dict)/g,
    bonusWeight: 5,
    description: 'Type hint annotations — improves static analysis',
  },
  {
    name: 'docstring',
    pattern: /(?:def|class)\s+\w[^:]*:\s*\n\s*"""/g,
    bonusWeight: 4,
    description: 'Docstring documentation on functions/classes',
  },
  {
    name: 'pydantic-validation',
    pattern: /from\s+pydantic|class\s+\w+\s*\(\s*BaseModel\s*\)/g,
    bonusWeight: 8,
    description: 'Pydantic model — structured validation',
  },
  {
    name: 'secrets-module',
    pattern: /import\s+secrets\b|from\s+secrets\s+import/g,
    bonusWeight: 5,
    description: 'secrets module used for cryptographic randomness',
  },
  {
    name: 'parameterized-sql',
    pattern: /execute\s*\(\s*['"][^'"]*%s[^'"]*['"]\s*,\s*(?:\(|\[)/g,
    bonusWeight: 6,
    description: 'Parameterized SQL query (positional args) — injection safe',
  },
  {
    name: 'codegen-exec-with-namespace',
    pattern: /exec\s*\([^,()]+,\s*(?:\w+|\{\})\s*[,)]/g,
    bonusWeight: 8,
    description: 'exec() with explicit namespace dict — code generation pattern, not user-input injection',
  },
]

const PY_DEBT: DebtPattern[] = [
  {
    name: 'todo-fixme',
    pattern: /#\s*(?:TODO|FIXME|HACK|XXX|BUG):/gi,
    weight: 2,
    description: 'Unresolved technical debt marker',
  },
  {
    name: 'print-debug',
    pattern: /\bprint\s*\(\s*(?:['"]debug|['"]DEBUG|['"]test|['"]TODO)/gi,
    weight: 2,
    description: 'Debug print statement',
  },
  {
    name: 'commented-code',
    pattern: /#\s*(?:def|class|import|if|for|while|return)\s+\w/g,
    weight: 2,
    description: 'Commented-out code block',
  },
]

// ── Rust ─────────────────────────────────────────────────────────────────────

const RUST_SECURITY: SecurityPattern[] = [
  // Unsafe blocks — HIGH
  {
    name: 'unsafe-block',
    pattern: /\bunsafe\s*\{/g,
    severity: 'HIGH',
    weight: 12,
    description: 'unsafe{} block — memory safety guarantees suspended',
    primitive: 'CONSISTENCY',
  },
  {
    name: 'transmute',
    pattern: /\btransmute\s*[:<(]/g,
    severity: 'HIGH',
    weight: 15,
    description: 'mem::transmute() reinterprets memory with no type safety',
    primitive: 'CONSISTENCY',
  },
  {
    name: 'from-raw-pointer',
    pattern: /from_raw_parts\s*\(|Box::from_raw\s*\(|Arc::from_raw\s*\(|Rc::from_raw\s*\(/g,
    severity: 'HIGH',
    weight: 12,
    description: 'Raw pointer dereference — use-after-free or double-free risk',
    primitive: 'CONSISTENCY',
  },
  {
    name: 'ptr-raw-ops',
    pattern: /std::ptr::|core::ptr::(?:read|write|copy|drop_in_place)/g,
    severity: 'HIGH',
    weight: 12,
    description: 'Direct raw pointer operations — memory safety risk',
    primitive: 'CONSISTENCY',
  },
  {
    name: 'mem-forget',
    pattern: /std::mem::forget\s*\(|mem::forget\s*\(/g,
    severity: 'MEDIUM',
    weight: 8,
    description: 'mem::forget() prevents Drop, can cause resource leaks',
    primitive: 'CONSERVATION',
  },
  // Command injection — HIGH
  {
    name: 'command-new-arg-from-env',
    pattern: /Command::new\s*\([^)]*env::|\.arg\s*\([^)]*env::/g,
    severity: 'HIGH',
    weight: 12,
    description: 'Command execution with environment-derived arguments',
    primitive: 'AUTHORIZATION',
  },
  // Cryptographic weakness — MEDIUM
  {
    name: 'weak-hash',
    pattern: /\bmd5::|sha1::|Md5::new\(\)|Sha1::new\(\)/g,
    severity: 'MEDIUM',
    weight: 7,
    description: 'MD5/SHA1 is broken for cryptographic use',
    primitive: 'CONSERVATION',
  },
  // Panic-heavy code — MEDIUM
  {
    name: 'unwrap-density',
    pattern: /\.unwrap\s*\(\s*\)/g,
    severity: 'LOW',
    weight: 2,
    description: '.unwrap() panics on None/Err — prefer ? or match',
    primitive: 'LIVENESS',
  },
  {
    name: 'todo-unimplemented-macro',
    pattern: /\btodo!\s*\(\s*\)|\bunimplemented!\s*\(\s*\)/g,
    severity: 'LOW',
    weight: 3,
    description: 'todo!() or unimplemented!() — panics at runtime if reached',
    primitive: 'LIVENESS',
  },
  // SQL — MEDIUM
  {
    name: 'sql-string-concat-rust',
    pattern: /format!\s*\(\s*['"].*(?:SELECT|INSERT|UPDATE|DELETE)/gi,
    severity: 'HIGH',
    weight: 15,
    description: 'SQL query built with format!() — injection risk',
    primitive: 'AUTHORIZATION',
  },
  // Unchecked array access — HIGH (buffer overread/overwrite)
  {
    name: 'get-unchecked',
    pattern: /\.get_unchecked\s*\(|\.get_unchecked_mut\s*\(/g,
    severity: 'HIGH',
    weight: 15,
    description: '.get_unchecked() bypasses bounds checking — out-of-bounds read/write if index is wrong',
    primitive: 'MAGNITUDE',
  },
  // Explicit undefined behavior — HIGH
  {
    name: 'unreachable-unchecked',
    pattern: /unreachable_unchecked\s*\(\s*\)/g,
    severity: 'HIGH',
    weight: 15,
    description: 'unreachable_unchecked() is instant UB if the assumption is ever wrong',
    primitive: 'CONSISTENCY',
  },
  // Wrapping arithmetic — MEDIUM (explicit overflow tolerance)
  {
    name: 'wrapping-arithmetic',
    pattern: /\bwrapping_(?:add|sub|mul)\s*\(/g,
    severity: 'MEDIUM',
    weight: 6,
    description: 'wrapping_* arithmetic intentionally allows integer wrap — potential logic vulnerability',
    primitive: 'MAGNITUDE',
  },
]

const RUST_QUALITY: QualityPattern[] = [
  {
    name: 'test-attribute',
    pattern: /#\[(?:test|cfg\(test\))\]/g,
    bonusWeight: 10,
    description: '#[test] attribute — unit test present',
  },
  {
    name: 'doc-comment',
    pattern: /\/\/\/\s*\w|\/\/!\s*\w/g,
    bonusWeight: 4,
    description: 'Rustdoc documentation comment',
  },
  {
    name: 'result-propagation',
    pattern: /\bResult\s*</g,
    bonusWeight: 4,
    description: 'Result<T, E> usage — proper error handling',
  },
  {
    name: 'question-mark-operator',
    pattern: /\?\s*;/g,
    bonusWeight: 3,
    description: '? operator — idiomatic error propagation',
  },
  {
    name: 'arc-mutex-sync',
    pattern: /Arc\s*::\s*new|Mutex\s*::\s*new|RwLock\s*::\s*new/g,
    bonusWeight: 3,
    description: 'Thread-safe shared state via Arc/Mutex/RwLock',
  },
  {
    name: 'clippy-deny',
    pattern: /#!\[deny\s*\(clippy|#!\[warn\s*\(clippy/g,
    bonusWeight: 3,
    description: 'Clippy lint enforcement',
  },
  {
    name: 'safety-comment',
    pattern: /\/\/\s*SAFETY:/g,
    bonusWeight: 6,
    description: '// SAFETY: comment justifies each unsafe block — follows Rust API Guidelines',
  },
]

const RUST_DEBT: DebtPattern[] = [
  {
    name: 'todo-fixme-comment',
    pattern: /\/\/\s*(?:TODO|FIXME|HACK|XXX|BUG):/gi,
    weight: 2,
    description: 'Unresolved technical debt marker',
  },
  {
    name: 'allow-dead-code',
    pattern: /#\[allow\s*\(\s*dead_code\s*\)\]/g,
    weight: 2,
    description: 'Dead code suppressed rather than removed',
  },
  {
    name: 'allow-unused',
    pattern: /#\[allow\s*\(\s*unused(?:_\w+)?\s*\)\]/g,
    weight: 2,
    description: 'Unused code suppressed with allow attribute',
  },
]

// ── Solidity ─────────────────────────────────────────────────────────────────

const SOL_SECURITY: SecurityPattern[] = [
  // Reentrancy — HIGH
  {
    name: 'call-value-before-state',
    pattern: /\.call\{value:/g,
    severity: 'HIGH',
    weight: 15,
    description: 'Low-level .call{value:} — reentrancy vector if state not updated first',
    primitive: 'ATOMICITY',
  },
  {
    name: 'transfer-send',
    pattern: /\.transfer\s*\(|\.send\s*\(/g,
    severity: 'MEDIUM',
    weight: 6,
    description: '.transfer()/.send() — forward 2300 gas, but patterns changed in EIP-1884',
    primitive: 'ATOMICITY',
  },
  // Dangerous opcodes — HIGH
  {
    name: 'selfdestruct',
    pattern: /\bselfdestruct\s*\(|\bsuicide\s*\(/g,
    severity: 'HIGH',
    weight: 15,
    description: 'selfdestruct() permanently destroys the contract',
    primitive: 'REVERSIBILITY',
  },
  {
    name: 'delegatecall',
    pattern: /\.delegatecall\s*\(/g,
    severity: 'HIGH',
    weight: 15,
    description: 'delegatecall() executes callee code in caller storage context — major attack surface',
    primitive: 'AUTHORIZATION',
  },
  {
    name: 'assembly-block',
    pattern: /\bassembly\s*\{/g,
    severity: 'HIGH',
    weight: 12,
    description: 'Inline assembly bypasses Solidity safety checks',
    primitive: 'CONSISTENCY',
  },
  // Weak randomness — HIGH
  {
    name: 'blockhash-randomness',
    pattern: /blockhash\s*\(|block\.difficulty|block\.prevrandao/g,
    severity: 'HIGH',
    weight: 12,
    description: 'Block-derived randomness is manipulable by miners/validators',
    primitive: 'CONSERVATION',
  },
  {
    name: 'block-timestamp-sensitive',
    pattern: /block\.timestamp/g,
    severity: 'MEDIUM',
    weight: 6,
    description: 'block.timestamp can be manipulated ±15s by validators',
    primitive: 'TIME_ORD',
  },
  // tx.origin — HIGH
  {
    name: 'tx-origin-auth',
    pattern: /tx\.origin/g,
    severity: 'HIGH',
    weight: 15,
    description: 'tx.origin authentication is bypassable via phishing contract',
    primitive: 'AUTHORIZATION',
  },
  // Integer overflow (pre-0.8) — HIGH
  {
    name: 'unchecked-math',
    pattern: /\bunchecked\s*\{/g,
    severity: 'HIGH',
    weight: 12,
    description: 'unchecked{} block disables overflow protection in Solidity 0.8+',
    primitive: 'MAGNITUDE',
  },
  // Floating pragma — MEDIUM
  {
    name: 'floating-pragma',
    pattern: /pragma\s+solidity\s+\^/g,
    severity: 'MEDIUM',
    weight: 5,
    description: 'Floating pragma allows compilation with untested compiler versions',
    primitive: 'CONSISTENCY',
  },
  // Access control — MEDIUM
  {
    name: 'missing-access-control',
    pattern: /function\s+\w+\s*\([^)]*\)\s*(?:public|external)\s*(?!\w*only|\w*require|\w*modifier)/g,
    severity: 'LOW',
    weight: 2,
    description: 'Public/external function without visible access control',
    primitive: 'AUTHORIZATION',
  },
]

const SOL_QUALITY: QualityPattern[] = [
  {
    name: 'natspec-notice',
    pattern: /\/\/\/\s*@notice|\/\/\/\s*@dev|\/\/\/\s*@param/g,
    bonusWeight: 4,
    description: 'NatSpec documentation',
  },
  {
    name: 'access-control-modifier',
    pattern: /\bonlyOwner\b|\bonlyAdmin\b|hasRole\s*\(|require\s*\(\s*msg\.sender\s*==/g,
    bonusWeight: 5,
    description: 'Access control patterns — restricts function callers',
  },
  {
    name: 'reentrancy-guard',
    pattern: /\bReentrancyGuard\b|\bnonReentrant\b/g,
    bonusWeight: 8,
    description: 'OpenZeppelin ReentrancyGuard or nonReentrant modifier',
  },
  {
    name: 'checks-effects-interactions',
    pattern: /\/\/\s*(?:Checks|Effects|Interactions)/gi,
    bonusWeight: 5,
    description: 'CEI pattern documented in comments',
  },
  {
    name: 'forge-test',
    pattern: /import.*forge-std|function\s+test\w+\s*\(\s*\)\s*public/g,
    bonusWeight: 10,
    description: 'Foundry test framework',
  },
  {
    name: 'safemath-or-08',
    pattern: /using\s+SafeMath\s+for|pragma\s+solidity\s+[^;]*0\.8/g,
    bonusWeight: 6,
    description: 'SafeMath or Solidity 0.8+ checked arithmetic',
  },
]

const SOL_DEBT: DebtPattern[] = [
  {
    name: 'todo-audit',
    pattern: /\/\/\s*(?:TODO|FIXME|HACK|AUDIT):/gi,
    weight: 2,
    description: 'Unresolved audit or debt marker',
  },
  {
    name: 'magic-value',
    pattern: /(?<!\w)0x[0-9a-fA-F]{8,}(?!\w)/g,
    weight: 1,
    description: 'Hardcoded address or large hex constant',
  },
]

// ── Go ────────────────────────────────────────────────────────────────────────

const GO_SECURITY: SecurityPattern[] = [
  {
    name: 'exec-command',
    pattern: /exec\.Command\s*\([^)]*\+|exec\.CommandContext\s*\([^)]*\+/g,
    severity: 'HIGH',
    weight: 15,
    description: 'exec.Command with string concatenation — command injection',
    primitive: 'AUTHORIZATION',
  },
  {
    name: 'sql-string-concat-go',
    pattern: /db\.\w+\s*\(\s*(?:fmt\.Sprintf|"[^"]*"\s*\+)/g,
    severity: 'HIGH',
    weight: 15,
    description: 'SQL query built with string concatenation',
    primitive: 'AUTHORIZATION',
  },
  {
    name: 'tls-insecure-skip',
    pattern: /InsecureSkipVerify\s*:\s*true/g,
    severity: 'MEDIUM',
    weight: 8,
    description: 'TLS certificate verification skipped',
    primitive: 'CONSISTENCY',
  },
  {
    name: 'md5-sha1-weak',
    pattern: /crypto\/md5|crypto\/sha1/g,
    severity: 'MEDIUM',
    weight: 7,
    description: 'MD5/SHA1 import — broken for cryptographic use',
    primitive: 'CONSERVATION',
  },
  {
    name: 'math-rand-security',
    pattern: /math\/rand/g,
    severity: 'MEDIUM',
    weight: 5,
    description: 'math/rand is not cryptographically secure',
    primitive: 'CONSERVATION',
  },
  {
    name: 'error-ignored',
    pattern: /_\s*=\s*\w+(?:\.\w+)*\s*\([^)]*\)/g,
    severity: 'LOW',
    weight: 2,
    description: 'Error return value explicitly discarded with _',
    primitive: 'ACCOUNTABILITY',
  },
  {
    name: 'recover-swallow',
    pattern: /recover\s*\(\s*\)\s*!=\s*nil\s*\{\s*\}/g,
    severity: 'LOW',
    weight: 3,
    description: 'Panic recovered but not reported',
    primitive: 'ACCOUNTABILITY',
  },
]

const GO_QUALITY: QualityPattern[] = [
  {
    name: 'test-func',
    pattern: /func\s+Test\w+\s*\(\s*t\s*\*testing\.T\s*\)/g,
    bonusWeight: 10,
    description: 'Go test function',
  },
  {
    name: 'godoc-comment',
    pattern: /\/\/\s+[A-Z]\w+\s+(?:is|returns|creates|handles)/g,
    bonusWeight: 3,
    description: 'Godoc-style documentation comment',
  },
  {
    name: 'error-check',
    pattern: /if\s+err\s*!=\s*nil\s*\{/g,
    bonusWeight: 5,
    description: 'Idiomatic Go error checking pattern',
  },
  {
    name: 'prepared-statement',
    pattern: /\.Prepare\s*\(|\.PrepareContext\s*\(/g,
    bonusWeight: 8,
    description: 'Prepared SQL statement — injection safe',
  },
]

const GO_DEBT: DebtPattern[] = [
  {
    name: 'todo-fixme',
    pattern: /\/\/\s*(?:TODO|FIXME|HACK|XXX):/gi,
    weight: 2,
    description: 'Unresolved technical debt marker',
  },
  {
    name: 'panic-call',
    pattern: /\bpanic\s*\(/g,
    weight: 2,
    description: 'panic() call — only appropriate for truly unrecoverable states',
  },
]

// ── Registry ──────────────────────────────────────────────────────────────────

export const LANGUAGE_PATTERN_REGISTRY: Record<string, LanguagePatternConfig> = {
  javascript: {
    id: 'javascript',
    displayName: 'JavaScript',
    securityPatterns: JS_SECURITY,
    qualityPatterns: JS_QUALITY,
    debtPatterns: JS_DEBT,
  },
  typescript: {
    id: 'typescript',
    displayName: 'TypeScript',
    securityPatterns: JS_SECURITY,  // shares JS patterns
    qualityPatterns: JS_QUALITY,
    debtPatterns: JS_DEBT,
  },
  python: {
    id: 'python',
    displayName: 'Python',
    securityPatterns: PY_SECURITY,
    qualityPatterns: PY_QUALITY,
    debtPatterns: PY_DEBT,
  },
  rust: {
    id: 'rust',
    displayName: 'Rust',
    securityPatterns: RUST_SECURITY,
    qualityPatterns: RUST_QUALITY,
    debtPatterns: RUST_DEBT,
  },
  solidity: {
    id: 'solidity',
    displayName: 'Solidity',
    securityPatterns: SOL_SECURITY,
    qualityPatterns: SOL_QUALITY,
    debtPatterns: SOL_DEBT,
  },
  go: {
    id: 'go',
    displayName: 'Go',
    securityPatterns: GO_SECURITY,
    qualityPatterns: GO_QUALITY,
    debtPatterns: GO_DEBT,
  },
}

// Extension → language key normalization
export const EXTENSION_TO_LANGUAGE: Record<string, string> = {
  '.js': 'javascript',
  '.jsx': 'javascript',
  '.mjs': 'javascript',
  '.cjs': 'javascript',
  '.ts': 'typescript',
  '.tsx': 'typescript',
  '.py': 'python',
  '.rs': 'rust',
  '.sol': 'solidity',
  '.go': 'go',
}

export function getLanguageConfig(language: string): LanguagePatternConfig | null {
  // Try direct lookup first
  const direct = LANGUAGE_PATTERN_REGISTRY[language.toLowerCase()]
  if (direct) return direct
  // Try extension lookup
  const fromExt = EXTENSION_TO_LANGUAGE[language.toLowerCase()]
  if (fromExt) return LANGUAGE_PATTERN_REGISTRY[fromExt] ?? null
  return null
}
