/**
 * Code Scorer — Purpose-Built Source File Risk Assessment (Z105-A)
 *
 * Replaces scoreTwoWindow() for source code files.
 *
 * Design contract:
 *   - Clean, well-tested library files should score 0–20 (HEALTHY)
 *   - Complex but clean files should score 20–39 (MODERATE)
 *   - CVE-affected or smell-heavy files should score 40–80+ (AT_RISK)
 *   - Files with confirmed vulnerability patterns should score 50–95 (AT_RISK)
 *
 * No financial-document vocabulary. Every pattern is code-native.
 *
 * Score formula:
 *   raw = securityScore(0–60) + complexityScore(0–20) + debtScore(0–15)
 *         − qualityBonus(0–30)
 *   riskScore = clamp(raw, 0, 100)
 *
 * Z105-A Sprint — 2026-03-30
 */

import * as path from 'path'
import {
  getLanguageConfig,
  EXTENSION_TO_LANGUAGE,
  type SecurityPattern,
  type Severity,
} from './code-scorer-languages'

// ── Public types ──────────────────────────────────────────────────────────────

export interface SecurityFinding {
  name: string
  severity: Severity
  weight: number
  matchCount: number
  description: string
  primitive: string
  /** Up to 3 matched line snippets */
  snippets: string[]
}

export interface CodeFileScore {
  /** 0–100; lower is safer */
  riskScore: number
  /** Source language detected */
  language: string
  /** Score components for transparency */
  breakdown: {
    securityScore: number   // 0–60 (dominant signal)
    complexityScore: number // 0–20 (secondary)
    debtScore: number       // 0–15
    qualityBonus: number    // 0–30 (subtracted)
  }
  /** Individual security pattern findings (sorted HIGH→LOW) */
  securityFindings: SecurityFinding[]
  /** Positive quality signals detected */
  qualityIndicators: string[]
  /** HEALTHY < 20, MODERATE 20–39, AT_RISK ≥ 40 */
  verdict: 'AT_RISK' | 'MODERATE' | 'HEALTHY'
  /** Primitive tags from HIGH/MEDIUM findings (for implication chain) */
  suggestedPrimitives: string[]
}

// ── Language detection ────────────────────────────────────────────────────────

export function detectLanguageFromPath(filePath: string): string {
  const ext = path.extname(filePath).toLowerCase()
  return EXTENSION_TO_LANGUAGE[ext] ?? ext.slice(1) ?? 'unknown'
}

// ── Pattern matching ──────────────────────────────────────────────────────────

/** Count non-overlapping matches and extract up to maxSnippets context lines */
function matchPattern(
  content: string,
  lines: string[],
  pattern: RegExp,
  maxSnippets = 3
): { count: number; snippets: string[] } {
  // Reset lastIndex — all our patterns use /g flag
  pattern.lastIndex = 0
  const snippets: string[] = []
  let count = 0

  let m: RegExpExecArray | null
  while ((m = pattern.exec(content)) !== null) {
    count++
    if (snippets.length < maxSnippets) {
      // Find the line containing this match
      const before = content.slice(0, m.index)
      const lineNum = (before.match(/\n/g) ?? []).length
      const snippet = lines[lineNum]?.trim().slice(0, 100) ?? m[0].slice(0, 100)
      if (snippet && !snippets.includes(snippet)) {
        snippets.push(snippet)
      }
    }
    // Advance at least 1 to prevent infinite loop on zero-width matches
    if (pattern.lastIndex === m.index) pattern.lastIndex++
  }

  return { count, snippets }
}

// ── Security score (0–60) ─────────────────────────────────────────────────────

const SEVERITY_WEIGHT_CAP: Record<Severity, { perMatch: number; cap: number; maxScore: number }> = {
  HIGH:   { perMatch: 15, cap: 3,  maxScore: 45 },
  MEDIUM: { perMatch:  7, cap: 5,  maxScore: 35 },
  LOW:    { perMatch:  3, cap: 10, maxScore: 30 },
}

function computeSecurityScore(
  content: string,
  lines: string[],
  patterns: SecurityPattern[]
): { score: number; findings: SecurityFinding[] } {
  const findings: SecurityFinding[] = []

  for (const pat of patterns) {
    const { count, snippets } = matchPattern(content, lines, pat.pattern)
    if (count === 0) continue

    findings.push({
      name: pat.name,
      severity: pat.severity,
      weight: pat.weight,
      matchCount: count,
      description: pat.description,
      primitive: pat.primitive,
      snippets,
    })
  }

  // Sort: HIGH first, then by match count
  findings.sort((a, b) => {
    const sev = { HIGH: 0, MEDIUM: 1, LOW: 2 }
    return sev[a.severity] - sev[b.severity] || b.matchCount - a.matchCount
  })

  // Accumulate score by severity bucket
  let highScore = 0
  let medScore = 0
  let lowScore = 0

  for (const f of findings) {
    const caps = SEVERITY_WEIGHT_CAP[f.severity]
    const contribution = Math.min(f.matchCount, caps.cap) * caps.perMatch
    if (f.severity === 'HIGH')   highScore += contribution
    else if (f.severity === 'MEDIUM') medScore += contribution
    else lowScore += contribution
  }

  const rawSecurity = (
    Math.min(highScore, SEVERITY_WEIGHT_CAP.HIGH.maxScore) +
    Math.min(medScore, SEVERITY_WEIGHT_CAP.MEDIUM.maxScore) +
    Math.min(lowScore, SEVERITY_WEIGHT_CAP.LOW.maxScore)
  )

  return {
    score: Math.min(rawSecurity, 60),
    findings,
  }
}

// ── Complexity score (0–20) ───────────────────────────────────────────────────

function computeComplexityScore(content: string, lines: string[], language: string): number {
  const lineCount = lines.length

  // Line count contribution
  let score = 0
  if (lineCount > 2000) score += 15
  else if (lineCount > 1000) score += 10
  else if (lineCount > 500) score += 6
  else if (lineCount > 200) score += 3

  // Import count (surface area)
  const importPatterns: Record<string, RegExp> = {
    javascript: /^(?:import|require\s*\()/m,
    typescript: /^(?:import|require\s*\()/m,
    python:     /^(?:import|from\s+\w)/m,
    rust:       /^use\s+/m,
    solidity:   /^import\s+/m,
    go:         /^import\s+/m,
  }
  const importRe = importPatterns[language] ?? /^import/m
  const importCount = (content.match(new RegExp(importRe.source, 'gm')) ?? []).length
  if (importCount > 20) score += 4
  else if (importCount > 10) score += 2

  // Nesting depth proxy — count lines with 3+ levels of { or indent
  const deeplyNestedLines = lines.filter(l => {
    const indentLen = l.match(/^(\s*)/)?.[1]?.length ?? 0
    return indentLen >= 12 || (l.match(/\{/g) ?? []).length >= 3
  }).length
  if (deeplyNestedLines > lineCount * 0.15) score += 3

  return Math.min(score, 20)
}

// ── Debt score (0–15) ─────────────────────────────────────────────────────────

function computeDebtScore(
  content: string,
  lines: string[],
  debtPatterns: { pattern: RegExp; weight: number; name: string }[]
): number {
  let raw = 0
  for (const dp of debtPatterns) {
    const { count } = matchPattern(content, lines, dp.pattern)
    // Debt patterns scale sub-linearly to avoid over-penalizing one noisy signal
    raw += Math.min(count, 8) * dp.weight
  }
  return Math.min(Math.round(raw / 2), 15)
}

// ── Quality bonus (0–30) ─────────────────────────────────────────────────────

function computeQualityBonus(
  content: string,
  lines: string[],
  qualityPatterns: { pattern: RegExp; bonusWeight: number; name: string }[],
  filePath: string
): { bonus: number; indicators: string[] } {
  let bonus = 0
  const indicators: string[] = []

  // Filename bonus: test files get inherent quality credit
  const basename = path.basename(filePath).toLowerCase()
  if (basename.includes('.test.') || basename.includes('.spec.') ||
      basename.includes('_test') || basename.includes('test_')) {
    bonus += 15
    indicators.push('test-file')
  }

  for (const qp of qualityPatterns) {
    const { count } = matchPattern(content, lines, qp.pattern)
    if (count > 0) {
      bonus += qp.bonusWeight
      indicators.push(qp.name)
    }
  }

  return { bonus: Math.min(bonus, 30), indicators }
}

// ── Main entry point ──────────────────────────────────────────────────────────

export function scoreCodeFile(
  content: string,
  filePath: string,
  language?: string
): CodeFileScore {
  const lang = language ?? detectLanguageFromPath(filePath)
  const config = getLanguageConfig(lang)

  // Fast path: unrecognized language — return neutral score
  if (!config) {
    return {
      riskScore: 20,
      language: lang,
      breakdown: { securityScore: 0, complexityScore: 0, debtScore: 0, qualityBonus: 0 },
      securityFindings: [],
      qualityIndicators: ['no-language-config'],
      verdict: 'HEALTHY',
      suggestedPrimitives: [],
    }
  }

  const lines = content.split('\n')

  const { score: securityScore, findings } = computeSecurityScore(content, lines, config.securityPatterns)
  const complexityScore = computeComplexityScore(content, lines, lang)
  const debtScore = computeDebtScore(content, lines, config.debtPatterns)
  const { bonus: qualityBonus, indicators } = computeQualityBonus(content, lines, config.qualityPatterns, filePath)

  const raw = securityScore + complexityScore + debtScore - qualityBonus
  const riskScore = Math.max(0, Math.min(100, Math.round(raw)))

  const verdict: CodeFileScore['verdict'] =
    riskScore >= 40 ? 'AT_RISK'
    : riskScore >= 20 ? 'MODERATE'
    : 'HEALTHY'

  // Collect suggested primitives from HIGH and MEDIUM findings (deduplicated)
  const primitiveSet = new Set<string>()
  for (const f of findings) {
    if (f.severity === 'HIGH' || f.severity === 'MEDIUM') {
      primitiveSet.add(f.primitive)
    }
  }
  // Always include ACCOUNTABILITY if debt is high
  if (debtScore >= 8) primitiveSet.add('ACCOUNTABILITY')
  const suggestedPrimitives = [...primitiveSet].slice(0, 8)

  return {
    riskScore,
    language: lang,
    breakdown: { securityScore, complexityScore, debtScore, qualityBonus },
    securityFindings: findings,
    qualityIndicators: indicators,
    verdict,
    suggestedPrimitives,
  }
}

// ── Batch helper ──────────────────────────────────────────────────────────────

export interface BatchScoredFile {
  filePath: string
  language: string
  score: CodeFileScore
}

export function scoreCodeFiles(
  entries: Array<{ filePath: string; content: string; language?: string }>
): BatchScoredFile[] {
  return entries.map(({ filePath, content, language }) => ({
    filePath,
    language: language ?? detectLanguageFromPath(filePath),
    score: scoreCodeFile(content, filePath, language),
  }))
}
