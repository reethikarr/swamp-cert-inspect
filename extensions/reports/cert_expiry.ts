/**
 * Report how close a just-inspected certificate is to expiry.
 *
 * Runs after a cert-inspect method and reads the certificate data it wrote.
 *
 * @module
 */
import {
  classifyExpiry,
  type ExpiryStatus,
  renderExpiryMarkdown,
} from "../behaviors/_lib/expiry.ts";

interface StoredCert {
  subject: string;
  daysToExpiry: number;
  expired: boolean;
  notYetValid: boolean;
  notAfter: string;
  sans: { uri: string[] };
}

/** Report definition: expiry status for the certificate a method inspected. */
export const report = {
  name: "@reethikarr/cert-expiry",
  description:
    "Classify an inspected certificate as ok, warning, critical, expired or not yet valid",
  scope: "method" as const,
  labels: ["pki", "certificates", "expiry"],
  // deno-lint-ignore no-explicit-any
  execute: async (context: any): Promise<{
    markdown: string;
    json: Record<string, unknown>;
  }> => {
    const handle = context.dataHandles.find(
      (h: { specName: string }) => h.specName === "certificate",
    );
    const raw = handle
      ? await context.dataRepository.getContent(
        context.modelType,
        context.modelId,
        handle.name,
        handle.version,
      )
      : null;
    if (!raw) {
      return {
        markdown: "# Certificate expiry\n\nNo certificate data was produced.\n",
        json: { status: "no-data" },
      };
    }

    const cert = JSON.parse(new TextDecoder().decode(raw)) as StoredCert;
    const status: ExpiryStatus = classifyExpiry(cert);
    return {
      markdown: renderExpiryMarkdown({
        subject: cert.subject,
        status,
        daysToExpiry: cert.daysToExpiry,
        notAfter: cert.notAfter,
        spiffeIds: cert.sans.uri.filter((u) => u.startsWith("spiffe://")),
      }),
      json: {
        status,
        subject: cert.subject,
        daysToExpiry: cert.daysToExpiry,
        notAfter: cert.notAfter,
      },
    };
  },
};
