/**
 * Spectare Code Audit — Public API
 *
 * Structural code analysis with cascade risk scoring.
 * 14 languages. Import graph. Gateway nodes. Architectural archetypes.
 *
 * Usage:
 *   import { ingestRepository } from 'spectare-audit'
 *   const report = await ingestRepository('/path/to/repo')
 *   console.log(report.reportText)
 */

export { ingestRepository } from './pipeline'
export type { CodeAuditReport, AntiPatternFinding, RemediationItem, IngestOptions } from './pipeline'

export { buildImportGraph, collectRepoFiles, cascadeRisk } from './import-graph'
export type { ImportGraph, FileNode } from './import-graph'

export { analyzeStructure } from './structural-aggregator'
export type {
  StructuralAnalysis,
  CodeHealthArchetype,
  StructuralRiskLevel,
  ScoredFile,
  GatewayNode,
  HealthByLayer,
  FileScoreMap,
} from './structural-aggregator'

export { detectPlugin, getAllLanguagePlugins } from './plugin'
export type { LanguagePlugin } from './plugin'

export { scoreCodeFile, detectLanguageFromPath } from './code-scorer'
export type { CodeFileScore } from './code-scorer'
