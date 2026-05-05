/**
 * Code Analysis: Structural Aggregator (Z89-D)
 *
 * Structural sibling of CrossDoc TemporalAggregator.
 * Where TemporalAggregator analyzes documents across TIME,
 * StructuralAggregator analyzes files across STRUCTURAL DEPTH.
 *
 * Key insight: a bad pattern in a heavily-imported module is categorically more
 * dangerous than the same pattern in a leaf file nobody imports. This aggregator
 * maps AT_RISK scores onto the import graph to produce cascade risk analysis.
 *
 * Outputs:
 *   - healthByLayer:  AT_RISK fraction at each structural depth level
 *   - cascadeMap:     per-AT_RISK-file → set of transitively dependent files
 *   - gatewayRisk:    files with both high AT_RISK score AND high in-degree
 *   - archetype:      project-level code health archetype
 *   - synthesizedRisk: overall CRITICAL / HIGH / ELEVATED / MODERATE / LOW
 *
 * Z89-D Sprint — 2026-03-30
 */

import type { ImportGraph } from './import-graph'
import { cascadeRisk } from './import-graph'

// ── Types ─────────────────────────────────────────────────────────────────────

export type CodeHealthArchetype =
  | 'GATEWAY_ROT'           // AT_RISK patterns concentrated in high-inDegree modules
  | 'LEAF_SCATTER'          // AT_RISK patterns scattered across leaves (surface bugs)
  | 'ARCHITECTURAL_CORE_FAILURE' // AT_RISK at all depth levels — systemic
  | 'CLEAN_FOUNDATION'      // HEALTHY core, isolated AT_RISK leaves
  | 'SURFACE_DEBT'          // Mostly HEALTHY, some AT_RISK in peripheral files
  | 'UNTESTABLE'            // No test files detected
  | 'UNKNOWN'               // Insufficient data

export type StructuralRiskLevel = 'CRITICAL' | 'HIGH' | 'ELEVATED' | 'MODERATE' | 'LOW'

export interface ScoredFile {
  filePath: string
  score: number           // raw two-window score
  verdict: 'AT_RISK' | 'HEALTHY' | 'UNKNOWN'
  inDegree: number
  depth: number
  cascadeScore: number    // score × log(1 + inDegree)
  isTestFile: boolean
}

export interface GatewayNode {
  filePath: string
  score: number
  inDegree: number
  cascadeScore: number
  transitiveImpact: number  // count of files that depend on this one (direct + transitive)
  topAntiPatterns: string[] // top AT_RISK vocabulary tokens found
}

export interface HealthByLayer {
  depth: number
  fileCount: number
  atRiskCount: number
  atRiskFraction: number
  meanScore: number
}

export interface StructuralAnalysis {
  archetype: CodeHealthArchetype
  synthesizedRisk: StructuralRiskLevel
  healthByLayer: HealthByLayer[]
  gatewayNodes: GatewayNode[]   // top AT_RISK files by cascade score
  atRiskFiles: ScoredFile[]      // all AT_RISK files, sorted by cascadeScore desc
  healthyFiles: ScoredFile[]     // all HEALTHY files
  testFileFraction: number       // fraction of files that are test files
  circularDepClusters: number    // count of SCC clusters (circular deps)
  overallAtRiskFraction: number
  meanScore: number
  investigationDirectives: string[]
}

// ── Thresholds ────────────────────────────────────────────────────────────────

const AT_RISK_SCORE_THRESHOLD = 35    // score above this → AT_RISK
const GATEWAY_IN_DEGREE_THRESHOLD = 3  // in-degree ≥ this → gateway candidate
const GATEWAY_MIN_CASCADE_SCORE = 50   // cascade score ≥ this → gateway confirmed
const CRITICAL_AT_RISK_FRACTION = 0.5  // >50% AT_RISK → CRITICAL
const HIGH_AT_RISK_FRACTION = 0.3      // >30% AT_RISK → HIGH
const ELEVATED_AT_RISK_FRACTION = 0.15 // >15% AT_RISK → ELEVATED

// Suppress unused-variable lint warnings for threshold constants used only in comparisons
void AT_RISK_SCORE_THRESHOLD

// ── Transitive impact computation ─────────────────────────────────────────────

function computeTransitiveImpact(
  filePath: string,
  graph: ImportGraph
): number {
  const visited = new Set<string>()
  const queue = [filePath]
  while (queue.length > 0) {
    const current = queue.shift()!
    if (visited.has(current)) continue
    visited.add(current)
    const node = graph.nodes.get(current)
    if (node) {
      for (const caller of node.importedBy) {
        if (!visited.has(caller)) queue.push(caller)
      }
    }
  }
  visited.delete(filePath) // don't count self
  return visited.size
}

// ── Archetype classification ──────────────────────────────────────────────────

function classifyArchetype(
  scoredFiles: ScoredFile[],
  healthByLayer: HealthByLayer[],
  gatewayNodes: GatewayNode[],
  testFileFraction: number
): CodeHealthArchetype {
  if (testFileFraction < 0.01) return 'UNTESTABLE'

  const overallFraction = scoredFiles.filter(f => f.verdict === 'AT_RISK').length / Math.max(scoredFiles.length, 1)

  if (overallFraction < 0.05) return 'CLEAN_FOUNDATION'
  if (overallFraction < 0.15 && gatewayNodes.length === 0) return 'SURFACE_DEBT'

  if (gatewayNodes.length >= 2) return 'GATEWAY_ROT'

  // Check if AT_RISK is concentrated at deep layers (architectural) or shallow (leaves)
  const deepLayers = healthByLayer.filter(l => l.depth >= 3)
  const shallowLayers = healthByLayer.filter(l => l.depth < 3)

  const deepAtRisk = deepLayers.reduce((s, l) => s + l.atRiskCount, 0) /
    Math.max(deepLayers.reduce((s, l) => s + l.fileCount, 0), 1)
  const shallowAtRisk = shallowLayers.reduce((s, l) => s + l.atRiskCount, 0) /
    Math.max(shallowLayers.reduce((s, l) => s + l.fileCount, 0), 1)

  if (deepAtRisk > 0.4) return 'ARCHITECTURAL_CORE_FAILURE'
  if (shallowAtRisk > 0.4 && deepAtRisk < 0.15) return 'LEAF_SCATTER'

  return 'ARCHITECTURAL_CORE_FAILURE' // default for high overall fraction
}

// ── Risk synthesis ────────────────────────────────────────────────────────────

function synthesizeRisk(
  atRiskFraction: number,
  gatewayNodes: GatewayNode[],
  archetype: CodeHealthArchetype
): StructuralRiskLevel {
  if (archetype === 'ARCHITECTURAL_CORE_FAILURE' || atRiskFraction >= CRITICAL_AT_RISK_FRACTION) return 'CRITICAL'
  if (gatewayNodes.length >= 2 || atRiskFraction >= HIGH_AT_RISK_FRACTION) return 'HIGH'
  if (gatewayNodes.length >= 1 || atRiskFraction >= ELEVATED_AT_RISK_FRACTION) return 'ELEVATED'
  if (atRiskFraction > 0.05) return 'MODERATE'
  return 'LOW'
}

// ── Investigation directives ──────────────────────────────────────────────────

function generateDirectives(
  archetype: CodeHealthArchetype,
  gatewayNodes: GatewayNode[],
  atRiskFraction: number,
  circularClusters: number
): string[] {
  const directives: string[] = []

  if (gatewayNodes.length > 0) {
    directives.push(
      `PRIORITY: ${gatewayNodes.length} gateway module(s) carry AT_RISK patterns ` +
      `with high cascade impact. Remediate these first: ${gatewayNodes.slice(0, 3).map(g => g.filePath.split('/').pop()).join(', ')}`
    )
  }

  if (circularClusters > 0) {
    directives.push(
      `${circularClusters} circular dependency cluster(s) detected. ` +
      `These increase coupling and make refactoring high-risk.`
    )
  }

  switch (archetype) {
    case 'GATEWAY_ROT':
      directives.push('AT_RISK patterns are in heavily-imported modules — blast radius is maximal. Address gateway nodes before any other work.')
      break
    case 'ARCHITECTURAL_CORE_FAILURE':
      directives.push('AT_RISK patterns exist at all structural depths — this is systemic, not isolated. Requires architectural review, not point fixes.')
      break
    case 'LEAF_SCATTER':
      directives.push('AT_RISK patterns are scattered across peripheral files. Lower urgency but indicates inconsistent discipline standards.')
      break
    case 'UNTESTABLE':
      directives.push('CRITICAL: No test files detected. No safety net exists for any refactoring. Establish test infrastructure before any other changes.')
      break
    case 'CLEAN_FOUNDATION':
      directives.push('Core architecture is healthy. Isolated AT_RISK patterns in peripheral files are addressable incrementally.')
      break
    case 'SURFACE_DEBT':
      directives.push('Mostly healthy codebase with surface-level technical debt. Good candidate for incremental improvement.')
      break
    case 'UNKNOWN':
      directives.push('Insufficient data to classify archetype. Expand file coverage and re-run.')
      break
  }

  if (atRiskFraction > 0.5) {
    directives.push('AT_RISK fraction exceeds 50% — project-wide refactor is likely more cost-effective than targeted fixes.')
  }

  return directives
}

// ── Main: Analyze Structure ───────────────────────────────────────────────────

export interface FileScoreMap {
  filePath: string
  score: number
  verdict: 'AT_RISK' | 'HEALTHY' | 'UNKNOWN'
}

export function analyzeStructure(
  graph: ImportGraph,
  scores: FileScoreMap[],
  testFilePatterns: RegExp[]
): StructuralAnalysis {
  const scoreMap = new Map(scores.map(s => [s.filePath, s]))

  // Build ScoredFile list
  const scoredFiles: ScoredFile[] = []
  for (const [filePath, node] of graph.nodes) {
    const scoreEntry = scoreMap.get(filePath)
    if (!scoreEntry) continue

    const isTestFile = testFilePatterns.some(re => re.test(filePath))
    const cascade = cascadeRisk(scoreEntry.score, node.inDegree)

    scoredFiles.push({
      filePath,
      score: scoreEntry.score,
      verdict: scoreEntry.verdict,
      inDegree: node.inDegree,
      depth: node.depth,
      cascadeScore: cascade,
      isTestFile,
    })
  }

  const atRiskFiles = scoredFiles
    .filter(f => f.verdict === 'AT_RISK' && !f.isTestFile)
    .sort((a, b) => b.cascadeScore - a.cascadeScore)
  const healthyFiles = scoredFiles.filter(f => f.verdict === 'HEALTHY')

  // Health by layer
  const maxDepth = Math.max(...scoredFiles.map(f => f.depth), 0)
  const healthByLayer: HealthByLayer[] = []
  for (let d = 0; d <= maxDepth; d++) {
    const layer = scoredFiles.filter(f => f.depth === d && !f.isTestFile)
    if (layer.length === 0) continue
    const atRisk = layer.filter(f => f.verdict === 'AT_RISK')
    healthByLayer.push({
      depth: d,
      fileCount: layer.length,
      atRiskCount: atRisk.length,
      atRiskFraction: atRisk.length / layer.length,
      meanScore: layer.reduce((s, f) => s + f.score, 0) / layer.length,
    })
  }

  // Gateway nodes: AT_RISK files with high in-degree
  const gatewayNodes: GatewayNode[] = atRiskFiles
    .filter(f => f.inDegree >= GATEWAY_IN_DEGREE_THRESHOLD || f.cascadeScore >= GATEWAY_MIN_CASCADE_SCORE)
    .map(f => ({
      filePath: f.filePath,
      score: f.score,
      inDegree: f.inDegree,
      cascadeScore: f.cascadeScore,
      transitiveImpact: computeTransitiveImpact(f.filePath, graph),
      topAntiPatterns: [],  // populated by pipeline with actual vocabulary hits
    }))
    .sort((a, b) => b.cascadeScore - a.cascadeScore)

  const testFileFraction = scoredFiles.filter(f => f.isTestFile).length /
    Math.max(scoredFiles.length, 1)

  const overallAtRiskFraction = atRiskFiles.length /
    Math.max(scoredFiles.filter(f => !f.isTestFile).length, 1)

  const meanScore = scoredFiles.reduce((s, f) => s + f.score, 0) /
    Math.max(scoredFiles.length, 1)

  const archetype = classifyArchetype(scoredFiles, healthByLayer, gatewayNodes, testFileFraction)
  const synthesizedRisk = synthesizeRisk(overallAtRiskFraction, gatewayNodes, archetype)

  const investigationDirectives = generateDirectives(
    archetype,
    gatewayNodes,
    overallAtRiskFraction,
    graph.sccs.length
  )

  return {
    archetype,
    synthesizedRisk,
    healthByLayer,
    gatewayNodes,
    atRiskFiles,
    healthyFiles,
    testFileFraction,
    circularDepClusters: graph.sccs.length,
    overallAtRiskFraction,
    meanScore,
    investigationDirectives,
  }
}
