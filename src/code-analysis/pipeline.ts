/**
 * Code Analysis: End-to-End Pipeline (Z89-E)
 *
 * Connects all code analysis components into a single callable pipeline:
 *   ingestRepository(path) → CodeAuditReport
 *
 * Flow:
 *   1. Collect files from repo (filtered by language plugins)
 *   2. Score each file with code-universal + language-specific domains
 *   3. Build import graph (structural dependency analysis)
 *   4. Run StructuralAggregator (cascade risk, gateway nodes, archetype)
 *   5. Run implication chain across all files (anti-pattern inventory)
 *   6. Generate CodeAuditReport (client-deliverable format)
 *
 * Z89-E Sprint — 2026-03-30
 */

import * as fs from 'fs'
import * as path from 'path'
import { scoreCodeFile, type CodeFileScore } from './code-scorer'
import {
  collectRepoFiles,
  buildImportGraph,
  type ImportGraph,
} from './import-graph'
import {
  analyzeStructure,
  type StructuralAnalysis,
  type FileScoreMap,
} from './structural-aggregator'
import {
  getAllLanguagePlugins,
  detectPlugin,
  type LanguagePlugin,
} from './plugin'

// ── Types ─────────────────────────────────────────────────────────────────────

export interface AntiPatternFinding {
  axiomId: string
  primitive: string
  confidence: 'HIGH' | 'MEDIUM' | 'LOW'
  matchedKeywords: string[]
  evidenceSnippets: string[]
  hitRate: number
  affectedFileCount: number
}

export interface RemediationItem {
  priority: 'CRITICAL' | 'HIGH' | 'MODERATE' | 'LOW'
  category: string
  description: string
  affectedFiles: string[]
  estimatedEffort: 'HOURS' | 'DAYS' | 'WEEKS'
}

export interface CodeAuditReport {
  /** Repository path analyzed */
  repoPath: string
  /** Primary language detected (plugin with most files) */
  primaryLanguage: string
  /** All languages detected */
  languages: string[]
  /** Overall risk level */
  riskLevel: 'CRITICAL' | 'HIGH' | 'ELEVATED' | 'MODERATE' | 'LOW'
  /** Project archetype */
  archetype: string
  /** File counts */
  fileCounts: {
    total: number
    analyzed: number
    atRisk: number
    healthy: number
    testFiles: number
  }
  /** Top AT_RISK files by cascade impact */
  gatewayNodes: Array<{
    filePath: string
    score: number
    inDegree: number
    cascadeScore: number
    transitiveImpact: number
  }>
  /** Structural analysis */
  structuralAnalysis: StructuralAnalysis
  /** Cross-file anti-pattern inventory from implication chain */
  antiPatternInventory: AntiPatternFinding[]
  /** Prioritized remediation items */
  remediationItems: RemediationItem[]
  /** Investigation directives */
  investigationDirectives: string[]
  /** Human-readable report text */
  reportText: string
  /** Timestamp */
  analyzedAt: Date
}

// ── Report generation ─────────────────────────────────────────────────────────

function generateReportText(
  repoPath: string,
  primaryLanguage: string,
  structural: StructuralAnalysis,
  antiPatterns: AntiPatternFinding[],
  fileCounts: CodeAuditReport['fileCounts']
): string {
  const lines: string[] = []
  const bar = '═'.repeat(60)
  const thin = '─'.repeat(60)

  lines.push(bar)
  lines.push(`  CODE AUDIT REPORT`)
  lines.push(`  ${path.basename(repoPath)} · ${primaryLanguage.toUpperCase()}`)
  lines.push(`  Risk: ${structural.synthesizedRisk}  ·  Archetype: ${structural.archetype}`)
  lines.push(bar)
  lines.push('')

  lines.push('OVERVIEW')
  lines.push(thin)
  lines.push(`  Files analyzed:    ${fileCounts.analyzed}`)
  lines.push(`  AT_RISK files:     ${fileCounts.atRisk} (${(structural.overallAtRiskFraction * 100).toFixed(0)}%)`)
  lines.push(`  Test files:        ${fileCounts.testFiles} (${(structural.testFileFraction * 100).toFixed(0)}% of codebase)`)
  lines.push(`  Circular dep clusters: ${structural.circularDepClusters}`)
  lines.push('')

  if (structural.gatewayNodes.length > 0) {
    lines.push('GATEWAY RISK (HIGH-IMPACT AT_RISK FILES)')
    lines.push(thin)
    for (const gw of structural.gatewayNodes.slice(0, 5)) {
      const rel = path.relative(repoPath, gw.filePath)
      lines.push(`  ► ${rel}`)
      lines.push(`    Score: ${gw.score.toFixed(1)}  ·  Imported by: ${gw.inDegree} files  ·  Cascade impact: ${gw.transitiveImpact} files`)
    }
    lines.push('')
  }

  if (structural.healthByLayer.length > 0) {
    lines.push('HEALTH BY STRUCTURAL DEPTH')
    lines.push(thin)
    for (const layer of structural.healthByLayer) {
      const bar2 = '▓'.repeat(Math.round(layer.atRiskFraction * 20)) +
                   '░'.repeat(20 - Math.round(layer.atRiskFraction * 20))
      lines.push(`  Depth ${layer.depth}: [${bar2}] ${(layer.atRiskFraction * 100).toFixed(0)}% AT_RISK (${layer.atRiskCount}/${layer.fileCount} files)`)
    }
    lines.push('')
  }

  if (antiPatterns.length > 0) {
    lines.push('ANTI-PATTERN INVENTORY (TOP FINDINGS)')
    lines.push(thin)
    for (const ap of antiPatterns.slice(0, 8)) {
      lines.push(`  [${ap.confidence}] ${ap.axiomId}`)
      lines.push(`    Primitive: ${ap.primitive}  ·  Hit rate: ${(ap.hitRate * 100).toFixed(0)}%  ·  Files affected: ${ap.affectedFileCount}`)
      if (ap.matchedKeywords.length > 0) {
        lines.push(`    Matched: ${ap.matchedKeywords.slice(0, 3).join(', ')}`)
      }
      if (ap.evidenceSnippets.length > 0) {
        lines.push(`    Evidence: "${ap.evidenceSnippets[0]?.trim().slice(0, 80)}..."`)
      }
    }
    lines.push('')
  }

  lines.push('INVESTIGATION DIRECTIVES')
  lines.push(thin)
  for (const directive of structural.investigationDirectives) {
    lines.push(`  → ${directive}`)
  }
  lines.push('')

  lines.push(bar)
  lines.push(`  Generated: ${new Date().toISOString()}`)
  lines.push(bar)

  return lines.join('\n')
}

// ── Main pipeline ─────────────────────────────────────────────────────────────

export interface IngestOptions {
  /** Override language detection — score only with this plugin */
  forceLanguage?: string
  /** Additional file extensions to include */
  additionalExtensions?: string[]
  /** AT_RISK score threshold (default: 35) */
  atRiskThreshold?: number
  /** Domain hint for scoring (default: derived from plugin.domainKey) */
  domainHint?: string
}

export async function ingestRepository(
  repoPath: string,
  options: IngestOptions = {}
): Promise<CodeAuditReport> {
  const atRiskThreshold = options.atRiskThreshold ?? 40
  const plugins = getAllLanguagePlugins()

  // Collect all supported file extensions
  const allExtensions = options.additionalExtensions
    ? [...new Set([...plugins.flatMap(p => p.fileExtensions), ...options.additionalExtensions])]
    : plugins.flatMap(p => p.fileExtensions)

  const files = collectRepoFiles(repoPath, allExtensions)

  if (files.length === 0) {
    throw new Error(`No analyzable files found in ${repoPath}`)
  }

  // Detect primary language by file count
  const langCounts = new Map<string, number>()
  for (const file of files) {
    const plugin = detectPlugin(file)
    if (plugin) {
      langCounts.set(plugin.id, (langCounts.get(plugin.id) ?? 0) + 1)
    }
  }
  const primaryLanguage = [...langCounts.entries()]
    .sort((a, b) => b[1] - a[1])[0]?.[0] ?? 'unknown'
  const languages = [...langCounts.keys()]

  // Score each file
  const scoredFiles: Array<{ filePath: string; score: CodeFileScore; content: string }> = []
  const fileScoreMaps: FileScoreMap[] = []

  for (const filePath of files) {
    const plugin = options.forceLanguage
      ? plugins.find((p: LanguagePlugin) => p.id === options.forceLanguage)
      : detectPlugin(filePath)

    let content: string
    try {
      content = fs.readFileSync(filePath, 'utf8')
    } catch {
      continue
    }

    const language = plugin?.id ?? detectPlugin(filePath)?.id ?? 'unknown'
    const codeScore = scoreCodeFile(content, filePath, language)

    scoredFiles.push({ filePath, score: codeScore, content })
    fileScoreMaps.push({
      filePath,
      score: codeScore.riskScore,
      verdict: codeScore.riskScore >= atRiskThreshold ? 'AT_RISK' : 'HEALTHY',
    })
  }

  // Build import graph
  const graph: ImportGraph = buildImportGraph(files, repoPath)

  // Update fileScoreMaps with actual graph nodes
  // (some files might not have graph entries if filtered out)
  const filteredScoreMaps = fileScoreMaps.filter(f => graph.nodes.has(f.filePath))

  // Run structural analysis
  const testPatterns = plugins.map((p: LanguagePlugin) => p.testFilePattern)
  const structural = analyzeStructure(graph, filteredScoreMaps, testPatterns)

  // Build anti-pattern inventory from scorer findings
  // (standalone version — uses code-scorer pattern detection instead of full axiom engine)
  const findingCounts = new Map<string, { count: number; keywords: string[]; primitive: string }>()
  for (const sf of scoredFiles) {
    for (const finding of sf.score.securityFindings ?? []) {
      const key = finding.name ?? finding.patternId ?? finding.category ?? 'unknown'
      const existing = findingCounts.get(key) || { count: 0, keywords: [], primitive: finding.primitive ?? 'CONSERVATION' }
      existing.count++
      if (finding.matchedKeywords) {
        for (const kw of finding.matchedKeywords) {
          if (!existing.keywords.includes(kw)) existing.keywords.push(kw)
        }
      }
      findingCounts.set(key, existing)
    }
  }

  const antiPatternInventory: AntiPatternFinding[] = [...findingCounts.entries()]
    .filter(([_, v]) => v.count > 1)
    .sort((a, b) => b[1].count - a[1].count)
    .slice(0, 15)
    .map(([axiomId, v]) => ({
      axiomId,
      primitive: v.primitive,
      confidence: v.count > scoredFiles.length * 0.3 ? 'HIGH' as const
        : v.count > scoredFiles.length * 0.1 ? 'MEDIUM' as const
        : 'LOW' as const,
      matchedKeywords: v.keywords.slice(0, 5),
      evidenceSnippets: [],
      hitRate: scoredFiles.length > 0 ? v.count / scoredFiles.length : 0,
      affectedFileCount: v.count,
    }))

  // Generate remediation items
  const remediationItems: RemediationItem[] = []

  if (structural.gatewayNodes.length > 0) {
    remediationItems.push({
      priority: 'CRITICAL',
      category: 'Gateway Module Remediation',
      description: `${structural.gatewayNodes.length} heavily-imported module(s) carry AT_RISK patterns with cascading impact across ${structural.gatewayNodes.reduce((s, g) => s + g.transitiveImpact, 0)} dependent files.`,
      affectedFiles: structural.gatewayNodes.map(g => path.relative(repoPath, g.filePath)),
      estimatedEffort: structural.gatewayNodes.length <= 2 ? 'DAYS' : 'WEEKS',
    })
  }

  if (structural.testFileFraction < 0.05) {
    remediationItems.push({
      priority: 'CRITICAL',
      category: 'Test Infrastructure',
      description: 'No test files detected. Establishing test infrastructure is prerequisite to safe refactoring.',
      affectedFiles: [],
      estimatedEffort: 'DAYS',
    })
  }

  if (structural.circularDepClusters > 0) {
    remediationItems.push({
      priority: 'HIGH',
      category: 'Circular Dependencies',
      description: `${structural.circularDepClusters} circular dependency cluster(s) increase coupling and make safe refactoring difficult.`,
      affectedFiles: [],
      estimatedEffort: 'DAYS',
    })
  }

  const atRiskCount = filteredScoreMaps.filter(f => f.verdict === 'AT_RISK').length
  const healthyCount = filteredScoreMaps.filter(f => f.verdict === 'HEALTHY').length
  const testFileCount = scoredFiles.filter(f => testPatterns.some(re => re.test(f.filePath))).length

  const fileCounts: CodeAuditReport['fileCounts'] = {
    total: files.length,
    analyzed: scoredFiles.length,
    atRisk: atRiskCount,
    healthy: healthyCount,
    testFiles: testFileCount,
  }

  const reportText = generateReportText(
    repoPath, primaryLanguage, structural, antiPatternInventory, fileCounts
  )

  return {
    repoPath,
    primaryLanguage,
    languages,
    riskLevel: structural.synthesizedRisk,
    archetype: structural.archetype,
    fileCounts,
    gatewayNodes: structural.gatewayNodes.map(g => ({
      filePath: g.filePath,
      score: g.score,
      inDegree: g.inDegree,
      cascadeScore: g.cascadeScore,
      transitiveImpact: g.transitiveImpact,
    })),
    structuralAnalysis: structural,
    antiPatternInventory,
    remediationItems,
    investigationDirectives: structural.investigationDirectives,
    reportText,
    analyzedAt: new Date(),
  }
}
