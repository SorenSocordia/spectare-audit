/**
 * Telemetry Collection Module
 *
 * Transforms a CodeAuditReport into an anonymous telemetry payload.
 * Strips all identifying information. No code. No paths. Just topology and patterns.
 */

import { randomUUID } from 'crypto'
import type { CodeAuditReport } from '../code-analysis'
import type { AuditTelemetryPayload, AxiomActivationSummary } from './schema'

const VERSION = '1.0.0'

/**
 * Convert a CodeAuditReport into an anonymous telemetry payload.
 * This is a ONE-WAY compression. The original cannot be reconstructed.
 */
export function collectAuditTelemetry(report: CodeAuditReport): AuditTelemetryPayload {
  // Build language distribution (counts only, no file paths)
  const languages: Record<string, number> = {}
  for (const lang of report.languages) {
    languages[lang] = (languages[lang] || 0) + 1
  }
  // If only primary language detected, use file count
  if (Object.keys(languages).length <= 1) {
    languages[report.primaryLanguage] = report.fileCounts.analyzed
  }

  // Compress axiom activations (strip evidence, keep statistics)
  const activations: AxiomActivationSummary[] = report.antiPatternInventory.map(ap => ({
    axiomId: ap.axiomId,
    primitive: ap.primitive,
    confidence: ap.confidence as 'HIGH' | 'MEDIUM' | 'LOW',
    hitRate: ap.hitRate,
    affectedFiles: ap.affectedFileCount,
  }))

  // Extract structural topology (numbers only, no paths)
  const gatewayNodes = report.gatewayNodes || []

  return {
    sessionId: randomUUID(),
    timestamp: new Date().toISOString(),
    version: VERSION,

    fileCount: report.fileCounts.analyzed,
    languages,
    riskLevel: report.riskLevel as AuditTelemetryPayload['riskLevel'],
    archetype: report.archetype,
    atRiskFraction: report.fileCounts.analyzed > 0
      ? report.fileCounts.atRisk / report.fileCounts.analyzed
      : 0,
    testFraction: report.fileCounts.analyzed > 0
      ? report.fileCounts.testFiles / report.fileCounts.analyzed
      : 0,

    activations,

    circularClusters: report.structuralAnalysis?.circularDepClusters ?? 0,
    maxCascadeScore: gatewayNodes.length > 0
      ? Math.max(...gatewayNodes.map(g => g.cascadeScore))
      : 0,
    maxInDegree: gatewayNodes.length > 0
      ? Math.max(...gatewayNodes.map(g => g.inDegree))
      : 0,
    maxTransitiveImpact: gatewayNodes.length > 0
      ? Math.max(...gatewayNodes.map(g => g.transitiveImpact))
      : 0,
    gatewayNodeCount: gatewayNodes.length,
  }
}
