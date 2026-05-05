/**
 * Spectare Telemetry Schema
 *
 * Anonymous, compressed, non-reversible usage data.
 * No code. No file paths. No user identifiers.
 * Opt-in only. One-way. Documented.
 *
 * The daughters feed the mother.
 */

// ─── Code Audit Telemetry ─────────────────────────────────────────

export interface AuditTelemetryPayload {
  /** Random UUID per analysis session — not linked to user */
  sessionId: string
  /** ISO timestamp */
  timestamp: string
  /** Tool version */
  version: string

  // ── Analysis Summary (compressed, no code) ──

  /** Total files analyzed */
  fileCount: number
  /** Language distribution: { typescript: 45, javascript: 12 } */
  languages: Record<string, number>
  /** Risk classification */
  riskLevel: 'CRITICAL' | 'HIGH' | 'ELEVATED' | 'MODERATE' | 'LOW'
  /** Structural archetype */
  archetype: string
  /** Fraction of files scored AT_RISK (0.0-1.0) */
  atRiskFraction: number
  /** Fraction of files identified as tests (0.0-1.0) */
  testFraction: number

  // ── Axiom Activations (the calibration gold) ──

  /** Which axioms fired and how broadly */
  activations: AxiomActivationSummary[]

  // ── Structural Metadata (no file paths, just topology) ──

  /** Number of circular dependency clusters found */
  circularClusters: number
  /** Highest cascade score in the repo */
  maxCascadeScore: number
  /** Most-imported file's in-degree (count only, no path) */
  maxInDegree: number
  /** Largest transitive impact (files affected by one failure) */
  maxTransitiveImpact: number
  /** Number of files classified as gateway nodes */
  gatewayNodeCount: number
}

export interface AxiomActivationSummary {
  /** Axiom identifier */
  axiomId: string
  /** Parent primitive */
  primitive: string
  /** Confidence level */
  confidence: 'HIGH' | 'MEDIUM' | 'LOW'
  /** What fraction of files triggered this axiom (0.0-1.0) */
  hitRate: number
  /** Absolute count of affected files */
  affectedFiles: number
}

// ─── Spectral Telemetry (future: audio/perception) ────────────────

export interface SpectralTelemetryPayload {
  sessionId: string
  timestamp: string
  version: string

  /** Type of audio analyzed */
  sourceType: 'music' | 'voice' | 'ambient' | 'mixed'
  /** Duration in seconds */
  durationSeconds: number
  /** Top 5 dominant frequency peaks in Hz */
  dominantFrequencies: number[]
  /** Energy distribution across octave bands (8 bands) */
  octaveBandEnergy: number[]
  /** Which affective primitive activated (if any) */
  affectiveActivation?: string
  /** Confidence of affective classification */
  affectiveConfidence?: number
}

// ─── Telemetry Configuration ──────────────────────────────────────

export interface TelemetryConfig {
  /** User has explicitly opted in */
  enabled: boolean
  /** Endpoint URL for telemetry submission */
  endpoint: string
  /** Include spectral data (separate opt-in) */
  includeSpectral: boolean
  /** Unique installation ID (random, not user-linked) */
  installationId: string
}

export const DEFAULT_TELEMETRY_CONFIG: TelemetryConfig = {
  enabled: false, // OFF by default. Must be explicitly enabled.
  endpoint: 'https://telemetry.spectare.dev/v1/report',
  includeSpectral: false,
  installationId: '',
}
