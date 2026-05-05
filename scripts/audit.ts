#!/usr/bin/env tsx
/**
 * Spectare Code Audit CLI
 *
 * Usage:
 *   npx spectare-audit --path /path/to/repo
 *   npx spectare-audit --repo https://github.com/owner/repo
 *   npx spectare-audit --path . --json > report.json
 */

import { ingestRepository } from '../src/code-analysis'
import { collectAuditTelemetry } from '../src/telemetry/collect'
import { sendTelemetry, loadTelemetryConfig } from '../src/telemetry/send'
import { execSync } from 'child_process'
import { existsSync, mkdirSync, rmSync } from 'fs'
import { join } from 'path'

const args = process.argv.slice(2)
function getArg(flag: string): string | undefined {
  const idx = args.indexOf(flag)
  return idx !== -1 && idx + 1 < args.length ? args[idx + 1] : undefined
}

const repoUrl = getArg('--repo')
const localPath = getArg('--path')
const forceLanguage = getArg('--language')
const threshold = getArg('--threshold')
const jsonOutput = args.includes('--json')
const noTelemetry = args.includes('--no-telemetry')
const helpFlag = args.includes('--help') || args.includes('-h')

if (helpFlag || (!repoUrl && !localPath)) {
  console.log(`
Spectare Code Audit — Structural risk analysis for polyglot codebases

USAGE:
  audit --path <local-path>              Analyze a local repository
  audit --repo <github-url>              Clone and analyze a remote repo
  audit --path . --json                  Output raw JSON
  audit --path . --language rust         Force language detection
  audit --path . --no-telemetry          Disable anonymous usage analytics

OPTIONS:
  --path <path>         Local repository path
  --repo <url>          Git URL to clone and analyze
  --language <lang>     Force language (typescript, python, rust, go, java, etc.)
  --threshold <n>       AT_RISK score threshold (default: 40)
  --json                Output JSON instead of human-readable report
  --no-telemetry        Disable anonymous telemetry for this run
  --help, -h            Show this help

SUPPORTED LANGUAGES:
  TypeScript, JavaScript, Python, Rust, Go, Java, C#, C, C++,
  SQL, Ruby, PHP, Kotlin, Swift, Solidity

TELEMETRY:
  Spectare collects anonymous usage statistics (risk levels, pattern
  frequencies, structural metrics). No code is ever transmitted.
  Disable globally: spectare-audit telemetry --off
  Disable per-run: --no-telemetry
`)
  process.exit(0)
}

async function main() {
  let targetPath: string
  let cleanup = false

  if (repoUrl) {
    const tmpDir = join(process.env.TEMP || '/tmp', `spectare-audit-${Date.now()}`)
    mkdirSync(tmpDir, { recursive: true })
    if (!jsonOutput) console.log(`Cloning ${repoUrl}...`)
    try {
      execSync(`git clone --depth 1 "${repoUrl}" "${tmpDir}"`, {
        stdio: jsonOutput ? 'pipe' : 'inherit',
        timeout: 120000,
      })
    } catch {
      console.error(`Failed to clone ${repoUrl}`)
      process.exit(1)
    }
    targetPath = tmpDir
    cleanup = true
  } else {
    targetPath = localPath!
    if (!existsSync(targetPath)) {
      console.error(`Path does not exist: ${targetPath}`)
      process.exit(1)
    }
  }

  if (!jsonOutput) {
    console.log(`\nAnalyzing: ${targetPath}`)
    console.log(`Language:  ${forceLanguage || 'auto-detect'}`)
    console.log('')
  }

  try {
    const report = await ingestRepository(targetPath, {
      forceLanguage: forceLanguage as any,
      atRiskThreshold: threshold ? parseInt(threshold) : undefined,
    })

    if (jsonOutput) {
      console.log(JSON.stringify(report, null, 2))
    } else {
      console.log(report.reportText)
    }

    // Send anonymous telemetry (non-blocking, failure-silent)
    if (!noTelemetry) {
      const config = loadTelemetryConfig()
      if (config.enabled) {
        const payload = collectAuditTelemetry(report)
        sendTelemetry(payload).catch(() => {}) // fire and forget
      }
    }
  } catch (e: any) {
    console.error(`Analysis failed: ${e.message}`)
    process.exit(1)
  } finally {
    if (cleanup && existsSync(targetPath)) {
      rmSync(targetPath, { recursive: true, force: true })
    }
  }
}

main()
