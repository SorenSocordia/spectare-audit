/**
 * CWE Vulnerability Mapping & Remediation Templates
 *
 * Maps security pattern names to CWE (Common Weakness Enumeration) IDs
 * and provides standardized remediation guidance.
 *
 * Z77-2 Code Audit Parity Sprint — 2026-04-03
 */

export interface CWEMapping {
  cweId: string
  cweName: string
  category: string
  remediation: string
  references: string[]
}

/**
 * Maps pattern names from code-scorer-languages.ts to CWE IDs.
 * Pattern names are the canonical keys used in SecurityFinding.name
 */
export const CWE_MAPPINGS: Record<string, CWEMapping> = {
  // ── JavaScript/TypeScript ────────────────────────────────────────────────
  'eval-call': {
    cweId: 'CWE-94',
    cweName: 'Improper Control of Generation of Code',
    category: 'Code Injection',
    remediation: `Remove eval() usage. Alternatives:
  - For JSON parsing: use JSON.parse()
  - For dynamic property access: use bracket notation obj[key]
  - For computed expressions: use a safe expression parser library
  - For dynamic imports: use import() with validated paths`,
    references: [
      'https://cwe.mitre.org/data/definitions/94.html',
      'https://owasp.org/www-community/attacks/Code_Injection',
    ],
  },
  'function-constructor': {
    cweId: 'CWE-94',
    cweName: 'Improper Control of Generation of Code',
    category: 'Code Injection',
    remediation: `Replace new Function() with safer alternatives:
  - For dynamic logic: use a predefined set of safe functions
  - For template evaluation: use a sandboxed template engine
  - For mathematical expressions: use a math expression parser`,
    references: ['https://cwe.mitre.org/data/definitions/94.html'],
  },
  'innerHTML-assignment': {
    cweId: 'CWE-79',
    cweName: 'Cross-site Scripting (XSS)',
    category: 'Injection',
    remediation: `Replace innerHTML with safer DOM methods:
  - For text content: use textContent or innerText
  - For elements: use createElement() + appendChild()
  - If HTML is required: use DOMPurify.sanitize() before assignment
  - In React: avoid dangerouslySetInnerHTML without sanitization`,
    references: [
      'https://cwe.mitre.org/data/definitions/79.html',
      'https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html',
    ],
  },
  'document-write': {
    cweId: 'CWE-79',
    cweName: 'Cross-site Scripting (XSS)',
    category: 'Injection',
    remediation: `Remove document.write() entirely:
  - For dynamic content: use DOM manipulation APIs
  - For loading scripts: use createElement('script')
  - For initial page content: render server-side or use modern frameworks`,
    references: ['https://cwe.mitre.org/data/definitions/79.html'],
  },
  'sql-string-concat': {
    cweId: 'CWE-89',
    cweName: 'SQL Injection',
    category: 'Injection',
    remediation: `Use parameterized queries instead of string concatenation:
  - Node.js/mysql: db.query('SELECT * FROM users WHERE id = ?', [userId])
  - Node.js/pg: client.query('SELECT * FROM users WHERE id = $1', [userId])
  - ORMs: use model methods that auto-parameterize`,
    references: [
      'https://cwe.mitre.org/data/definitions/89.html',
      'https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html',
    ],
  },
  'command-injection': {
    cweId: 'CWE-78',
    cweName: 'OS Command Injection',
    category: 'Injection',
    remediation: `Avoid shell execution with user input:
  - Use execFile() instead of exec() (no shell interpretation)
  - Validate and whitelist allowed commands
  - Use spawn() with explicit argument arrays
  - Consider using library APIs instead of shell commands`,
    references: ['https://cwe.mitre.org/data/definitions/78.html'],
  },
  'path-traversal': {
    cweId: 'CWE-22',
    cweName: 'Path Traversal',
    category: 'File System',
    remediation: `Validate and sanitize file paths:
  - Use path.resolve() and verify result is within allowed directory
  - Reject paths containing '..' or absolute paths from user input
  - Use path.basename() to extract filename only
  - Implement allowlist of permitted directories`,
    references: ['https://cwe.mitre.org/data/definitions/22.html'],
  },
  'hardcoded-secret': {
    cweId: 'CWE-798',
    cweName: 'Use of Hard-coded Credentials',
    category: 'Authentication',
    remediation: `Move secrets to secure storage:
  - Use environment variables (process.env.SECRET)
  - Use a secrets manager (AWS Secrets Manager, HashiCorp Vault)
  - Use .env files excluded from version control
  - For API keys: use server-side proxy to avoid client exposure`,
    references: ['https://cwe.mitre.org/data/definitions/798.html'],
  },
  'weak-crypto': {
    cweId: 'CWE-327',
    cweName: 'Use of a Broken or Risky Cryptographic Algorithm',
    category: 'Cryptography',
    remediation: `Replace weak algorithms with modern alternatives:
  - MD5/SHA1 for hashing: use SHA-256 or SHA-3
  - For passwords: use bcrypt, scrypt, or Argon2
  - DES/3DES: use AES-256-GCM
  - RSA < 2048 bits: use RSA-2048+ or ECDSA`,
    references: ['https://cwe.mitre.org/data/definitions/327.html'],
  },
  'prototype-pollution': {
    cweId: 'CWE-1321',
    cweName: 'Prototype Pollution',
    category: 'Object Manipulation',
    remediation: `Prevent prototype pollution:
  - Validate object keys: reject '__proto__', 'constructor', 'prototype'
  - Use Object.create(null) for plain data objects
  - Freeze prototypes: Object.freeze(Object.prototype)
  - Use Map instead of objects for untrusted keys`,
    references: ['https://cwe.mitre.org/data/definitions/1321.html'],
  },

  // ── Solidity ─────────────────────────────────────────────────────────────
  'call-value-before-state': {
    cweId: 'CWE-841',
    cweName: 'Improper Enforcement of Behavioral Workflow',
    category: 'Reentrancy',
    remediation: `Apply Checks-Effects-Interactions pattern:
  1. Perform all checks (require statements)
  2. Update state variables BEFORE external calls
  3. Make external calls last

  Or use ReentrancyGuard:
  import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
  function withdraw() external nonReentrant { ... }`,
    references: [
      'https://swcregistry.io/docs/SWC-107',
      'https://consensys.github.io/smart-contract-best-practices/attacks/reentrancy/',
    ],
  },
  'transfer-send': {
    cweId: 'CWE-841',
    cweName: 'Improper Enforcement of Behavioral Workflow',
    category: 'Reentrancy',
    remediation: `Consider using call() with reentrancy protection:
  // Instead of: payable(recipient).transfer(amount);
  (bool success, ) = payable(recipient).call{value: amount}("");
  require(success, "Transfer failed");

  Always update state before transfers and use nonReentrant modifier.`,
    references: ['https://swcregistry.io/docs/SWC-134'],
  },
  'selfdestruct': {
    cweId: 'CWE-284',
    cweName: 'Improper Access Control',
    category: 'Destruction',
    remediation: `Avoid selfdestruct or heavily restrict it:
  - Remove if not absolutely necessary
  - If required: add multi-sig requirement
  - Add timelock before execution
  - Emit events before destruction for off-chain tracking

  Note: selfdestruct behavior changes post-Cancun (EIP-6780).`,
    references: ['https://swcregistry.io/docs/SWC-106'],
  },
  'delegatecall': {
    cweId: 'CWE-829',
    cweName: 'Inclusion of Functionality from Untrusted Control Sphere',
    category: 'Proxy Pattern',
    remediation: `Secure delegatecall usage:
  - Only delegatecall to trusted, immutable implementation contracts
  - Use OpenZeppelin's proxy patterns (TransparentProxy, UUPS)
  - Verify implementation address is from trusted factory
  - Never delegatecall to user-provided addresses`,
    references: ['https://swcregistry.io/docs/SWC-112'],
  },
  'assembly-block': {
    cweId: 'CWE-676',
    cweName: 'Use of Potentially Dangerous Function',
    category: 'Low-Level',
    remediation: `Minimize inline assembly usage:
  - Document all assembly blocks with // SAFETY: comments
  - Prefer Solidity's built-in functions when possible
  - Have assembly code audited separately
  - Use Yul optimizer for cleaner assembly`,
    references: ['https://docs.soliditylang.org/en/latest/assembly.html'],
  },
  'blockhash-randomness': {
    cweId: 'CWE-330',
    cweName: 'Use of Insufficiently Random Values',
    category: 'Randomness',
    remediation: `Use secure randomness sources:
  - Chainlink VRF for verifiable randomness
  - Commit-reveal schemes for on-chain randomness
  - Never use block.prevrandao alone for high-value decisions
  - Add additional entropy sources (user input, timestamps, nonces)`,
    references: ['https://swcregistry.io/docs/SWC-120'],
  },
  'block-timestamp-sensitive': {
    cweId: 'CWE-367',
    cweName: 'Time-of-check Time-of-use (TOCTOU) Race Condition',
    category: 'Timing',
    remediation: `Reduce timestamp sensitivity:
  - Allow ±15 second tolerance in time-based logic
  - Use block.number for relative timing when possible
  - Don't use timestamps for randomness
  - For deadlines: use generous buffers`,
    references: ['https://swcregistry.io/docs/SWC-116'],
  },
  'tx-origin-auth': {
    cweId: 'CWE-284',
    cweName: 'Improper Access Control',
    category: 'Authentication',
    remediation: `Replace tx.origin with msg.sender:
  // WRONG: require(tx.origin == owner);
  // RIGHT: require(msg.sender == owner);

  tx.origin can be manipulated by having a user call a malicious contract
  that then calls your contract.`,
    references: ['https://swcregistry.io/docs/SWC-115'],
  },
  'unchecked-math': {
    cweId: 'CWE-190',
    cweName: 'Integer Overflow or Wraparound',
    category: 'Arithmetic',
    remediation: `Use unchecked{} blocks carefully:
  - Only use when overflow is mathematically impossible
  - Document why overflow cannot occur
  - Consider keeping checked math for safety-critical calculations
  - Add explicit bounds checks before unchecked blocks`,
    references: ['https://swcregistry.io/docs/SWC-101'],
  },
  'floating-pragma': {
    cweId: 'CWE-1104',
    cweName: 'Use of Unmaintained Third Party Components',
    category: 'Configuration',
    remediation: `Lock the Solidity version:
  // WRONG: pragma solidity ^0.8.0;
  // RIGHT: pragma solidity 0.8.19;

  Using a specific version ensures consistent compilation
  and prevents untested compiler behavior.`,
    references: ['https://swcregistry.io/docs/SWC-103'],
  },
  'missing-access-control': {
    cweId: 'CWE-284',
    cweName: 'Improper Access Control',
    category: 'Authorization',
    remediation: `Add explicit access control:
  - Use onlyOwner modifier from OpenZeppelin Ownable
  - Implement role-based access with AccessControl
  - Add require statements for permission checks
  - Consider making functions internal if not needed externally`,
    references: ['https://swcregistry.io/docs/SWC-105'],
  },

  // ── Python ───────────────────────────────────────────────────────────────
  'pickle-load': {
    cweId: 'CWE-502',
    cweName: 'Deserialization of Untrusted Data',
    category: 'Deserialization',
    remediation: `Avoid pickle for untrusted data:
  - Use JSON for data interchange
  - If pickle required: use hmac to sign pickled data
  - Consider using safer alternatives like msgpack
  - Never unpickle data from network sources`,
    references: ['https://cwe.mitre.org/data/definitions/502.html'],
  },
  'yaml-load': {
    cweId: 'CWE-502',
    cweName: 'Deserialization of Untrusted Data',
    category: 'Deserialization',
    remediation: `Use safe YAML loading:
  # WRONG: yaml.load(data)
  # RIGHT: yaml.safe_load(data)

  Or use yaml.load(data, Loader=yaml.SafeLoader)`,
    references: ['https://cwe.mitre.org/data/definitions/502.html'],
  },
}

/**
 * Enrich a security finding with CWE data and remediation guidance.
 */
export function enrichWithCWE(patternName: string): CWEMapping | null {
  return CWE_MAPPINGS[patternName] ?? null
}

/**
 * Get all CWE IDs associated with a set of findings.
 */
export function getCWEIds(patternNames: string[]): string[] {
  const ids = new Set<string>()
  for (const name of patternNames) {
    const mapping = CWE_MAPPINGS[name]
    if (mapping) ids.add(mapping.cweId)
  }
  return [...ids].sort()
}
