/**
 * Pure expiry classification and rendering for certificate reports.
 *
 * @module
 */

/** How urgent a certificate's validity window is. */
export type ExpiryStatus =
  | "ok"
  | "warning"
  | "critical"
  | "expired"
  | "not-yet-valid";

/** Day thresholds, inclusive: at or below the value triggers the level. */
export interface ExpiryThresholds {
  criticalDays: number;
  warningDays: number;
}

/** Defaults: critical at 14 days or fewer, warning at 30 or fewer. */
export const DEFAULT_THRESHOLDS: ExpiryThresholds = {
  criticalDays: 14,
  warningDays: 30,
};

/**
 * Classify a certificate by how close it is to expiry.
 *
 * @param cert Validity facts from a certificate summary.
 * @param thresholds Optional day thresholds.
 * @returns The urgency level.
 */
export function classifyExpiry(
  cert: { daysToExpiry: number; expired: boolean; notYetValid: boolean },
  thresholds: ExpiryThresholds = DEFAULT_THRESHOLDS,
): ExpiryStatus {
  if (cert.expired) return "expired";
  if (cert.notYetValid) return "not-yet-valid";
  if (cert.daysToExpiry <= thresholds.criticalDays) return "critical";
  if (cert.daysToExpiry <= thresholds.warningDays) return "warning";
  return "ok";
}

/** Inputs for rendering one certificate's expiry summary. */
export interface ExpiryView {
  subject: string;
  status: ExpiryStatus;
  daysToExpiry: number;
  notAfter: string;
  spiffeIds: string[];
}

/**
 * Render a short Markdown summary for one certificate.
 *
 * @param v The certificate's expiry view.
 * @returns Markdown text.
 */
export function renderExpiryMarkdown(v: ExpiryView): string {
  const when = v.status === "expired"
    ? `expired ${Math.abs(v.daysToExpiry)} days ago`
    : `${v.daysToExpiry} days remaining`;
  const lines = [
    `# Certificate expiry`,
    ``,
    `- **Subject**: ${v.subject}`,
    `- **Status**: ${v.status}`,
    `- **Validity**: ${when} (not after ${v.notAfter})`,
  ];
  for (const id of v.spiffeIds) lines.push(`- **SPIFFE ID**: ${id}`);
  return lines.join("\n") + "\n";
}
