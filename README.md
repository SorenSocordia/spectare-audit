# Spectare Audit

Structural code analysis with cascade risk scoring. Finds the files that matter most — not just what's risky, but what breaks when the risky thing falls over.

## What it does

- **Import graph analysis** — maps every dependency relationship in your codebase using Tarjan's SCC algorithm
- **Cascade risk scoring** — identifies files where a bug doesn't just affect that file, it cascades through hundreds of dependents
- **Architectural archetypes** — classifies your codebase's health pattern (Gateway Rot, Surface Debt, Clean Foundation, etc.)
- **14 languages** — TypeScript, JavaScript, Python, Rust, Go, Java, C#, C, C++, SQL, Ruby, PHP, Kotlin, Swift
- **Under 2 seconds** — no AI, no API calls, no cloud. Pure structural analysis. Deterministic. Reproducible.

## Why this exists

Static analysis tools tell you "this line has a bug." They don't tell you "this bug is in a file that 312 other files depend on, so fixing it requires understanding the cascade."

Spectare Audit does. The cascade score formula:

```
cascadeScore = fileRiskScore × log(1 + importerCount)
```

A vulnerability in an isolated leaf file is low priority. The same vulnerability in a heavily-imported gateway module is critical. Most tools treat them the same. Spectare doesn't.

## Quick start

```bash
# Clone and install
git clone https://github.com/spectare/spectare-audit.git
cd spectare-audit
npm install

# Analyze a local repo
npx tsx scripts/audit.ts --path /path/to/your/repo

# Analyze a remote repo
npx tsx scripts/audit.ts --repo https://github.com/owner/repo

# JSON output (pipe to file, integrate with CI)
npx tsx scripts/audit.ts --path . --json > report.json

# Force a specific language
npx tsx scripts/audit.ts --path . --language rust
```

## Example output

```
════════════════════════════════════════════════════════════════
  CODE AUDIT REPORT
  my-api · TYPESCRIPT
  Risk: ELEVATED  ·  Archetype: GATEWAY_ROT
════════════════════════════════════════════════════════════════

OVERVIEW
────────────────────────────────────────────────────────────────
  Files analyzed:    847
  AT_RISK files:     23 (3%)
  Test files:        156 (18% of codebase)
  Circular dep clusters: 4

GATEWAY RISK (HIGH-IMPACT AT_RISK FILES)
────────────────────────────────────────────────────────────────
  ► src/middleware/auth.ts
    Score: 89.2  ·  Imported by: 312 files  ·  Cascade impact: 547 files
  ► src/core/database.ts
    Score: 72.1  ·  Imported by: 198 files  ·  Cascade impact: 423 files
  ► src/utils/validation.ts
    Score: 61.8  ·  Imported by: 87 files   ·  Cascade impact: 156 files

HEALTH BY STRUCTURAL DEPTH
────────────────────────────────────────────────────────────────
  Depth 0: [▓▓░░░░░░░░░░░░░░░░░░] 10% AT_RISK (2/20 files)
  Depth 1: [▓▓▓▓░░░░░░░░░░░░░░░░] 18% AT_RISK (8/44 files)
  Depth 2: [▓░░░░░░░░░░░░░░░░░░░]  2% AT_RISK (5/312 files)
  Depth 3: [░░░░░░░░░░░░░░░░░░░░]  0% AT_RISK (0/471 files)

════════════════════════════════════════════════════════════════
```

## Architectural archetypes

Spectare classifies codebases into structural health patterns:

| Archetype | What it means | Priority |
|-----------|--------------|----------|
| **GATEWAY_ROT** | High-risk files are heavily imported. Bugs cascade. | Critical — fix gateway modules first |
| **SURFACE_DEBT** | Risk concentrated at entry points (depth 0-1) | High — surface-level cleanup needed |
| **LEAF_SCATTER** | Risk isolated to leaf files (few importers) | Moderate — low cascade impact |
| **CLEAN_FOUNDATION** | Low-depth files are healthy, risk at edges | Low — good architectural base |
| **ARCHITECTURAL_CORE_FAILURE** | 95%+ files AT_RISK across all depths | Critical — systemic problems |
| **UNTESTABLE** | No test files detected | Critical — no safety net |

## How cascade scoring works

Traditional tools score files in isolation. Spectare scores files in context:

1. **Score** each file for security patterns, code quality, and structural debt
2. **Map** every import/dependency relationship (who imports whom)
3. **Calculate** transitive impact (if file A breaks, files B, C, D... all break)
4. **Rank** by cascade risk: `riskScore × log(1 + importers)`

A file with score 50 and 200 importers is more dangerous than a file with score 90 and 2 importers. Spectare shows you which is which.

## CI/CD integration

```yaml
# GitHub Actions example
- name: Spectare Audit
  run: |
    npx tsx scripts/audit.ts --path . --json > audit.json
    RISK=$(jq -r '.riskLevel' audit.json)
    if [ "$RISK" = "CRITICAL" ] || [ "$RISK" = "HIGH" ]; then
      echo "::error::Spectare audit: $RISK risk level detected"
      exit 1
    fi
```

## Telemetry

Spectare collects **anonymous** usage statistics to improve analysis accuracy. This is **opt-in** and **off by default**.

What's collected (when enabled):
- Risk levels and archetype classifications
- Pattern activation frequencies
- Structural metrics (cascade depths, dependency counts)

What's **never** collected:
- Source code
- File paths or names
- User identifiers
- Repository URLs

Enable: Set `enabled: true` in `~/.spectare/telemetry.json`
Disable per-run: `--no-telemetry`

## Supported languages

| Language | Import detection | Quality patterns | Security patterns |
|----------|:---:|:---:|:---:|
| TypeScript | ✓ | ✓ | ✓ |
| JavaScript | ✓ | ✓ | ✓ |
| Python | ✓ | ✓ | ✓ |
| Rust | ✓ | ✓ | ✓ |
| Go | ✓ | ✓ | ✓ |
| Java | ✓ | ✓ | ✓ |
| C# | ✓ | ✓ | ✓ |
| C/C++ | ✓ | ✓ | ✓ |
| Ruby | ✓ | ✓ | ✓ |
| PHP | ✓ | ✓ | ✓ |
| Kotlin | ✓ | ✓ | ✓ |
| Swift | ✓ | ✓ | ✓ |
| SQL | — | ✓ | ✓ |
| Solidity | ✓ | ✓ | ✓ |

## License

MIT
