/**
 * Telemetry Sender
 *
 * Sends anonymous telemetry payloads to the collection endpoint.
 * Non-blocking. Failure-silent. Never interrupts the user's workflow.
 */

import { readFileSync, writeFileSync, existsSync } from 'fs'
import { join } from 'path'
import type { TelemetryConfig, AuditTelemetryPayload, SpectralTelemetryPayload } from './schema'
import { DEFAULT_TELEMETRY_CONFIG } from './schema'
import { randomUUID } from 'crypto'

const CONFIG_PATH = join(
  process.env.HOME || process.env.USERPROFILE || '.',
  '.spectare',
  'telemetry.json'
)

/**
 * Load or initialize telemetry configuration.
 */
export function loadTelemetryConfig(): TelemetryConfig {
  try {
    if (existsSync(CONFIG_PATH)) {
      return JSON.parse(readFileSync(CONFIG_PATH, 'utf8'))
    }
  } catch {
    // Corrupted config — reset to defaults
  }
  return { ...DEFAULT_TELEMETRY_CONFIG }
}

/**
 * Save telemetry configuration (after user opt-in/opt-out).
 */
export function saveTelemetryConfig(config: TelemetryConfig): void {
  const dir = join(CONFIG_PATH, '..')
  const { mkdirSync } = require('fs')
  try {
    mkdirSync(dir, { recursive: true })
    writeFileSync(CONFIG_PATH, JSON.stringify(config, null, 2))
  } catch {
    // Non-critical — telemetry config save failure is silent
  }
}

/**
 * Enable telemetry with user consent.
 */
export function enableTelemetry(endpoint?: string): TelemetryConfig {
  const config: TelemetryConfig = {
    enabled: true,
    endpoint: endpoint || DEFAULT_TELEMETRY_CONFIG.endpoint,
    includeSpectral: false,
    installationId: randomUUID(),
  }
  saveTelemetryConfig(config)
  return config
}

/**
 * Disable telemetry.
 */
export function disableTelemetry(): void {
  const config = loadTelemetryConfig()
  config.enabled = false
  saveTelemetryConfig(config)
}

/**
 * Send telemetry payload. Non-blocking. Failure-silent.
 * Returns true if sent, false if telemetry is disabled or send failed.
 */
export async function sendTelemetry(
  payload: AuditTelemetryPayload | SpectralTelemetryPayload
): Promise<boolean> {
  const config = loadTelemetryConfig()

  if (!config.enabled) return false

  try {
    const response = await fetch(config.endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Spectare-Installation': config.installationId,
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(5000), // 5 second timeout — never block the user
    })

    return response.ok
  } catch {
    // Network failure, timeout, endpoint down — all silent.
    // Telemetry is NEVER worth interrupting the user's workflow.
    return false
  }
}
