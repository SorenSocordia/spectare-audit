/**
 * Spectare Telemetry
 *
 * Anonymous, opt-in usage analytics that feed the central model.
 * The daughters feed the mother. The network grows smarter together.
 *
 * Principles:
 * 1. OFF by default. Explicit opt-in required.
 * 2. No code transmitted. No file paths. No user identifiers.
 * 3. One-way compression. Original cannot be reconstructed.
 * 4. Failure-silent. Never interrupts the user.
 * 5. Documented. Users know exactly what's collected.
 */

export { collectAuditTelemetry } from './collect'
export { sendTelemetry, loadTelemetryConfig, enableTelemetry, disableTelemetry } from './send'
export type {
  AuditTelemetryPayload,
  SpectralTelemetryPayload,
  AxiomActivationSummary,
  TelemetryConfig,
} from './schema'
export { DEFAULT_TELEMETRY_CONFIG } from './schema'
