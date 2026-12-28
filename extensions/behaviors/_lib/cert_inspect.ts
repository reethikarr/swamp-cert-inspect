/**
 * Pure X.509 inspection logic, kept free of swamp APIs so it is easy to test.
 *
 * @module
 */
import "npm:reflect-metadata@0.2.2";
import * as x509 from "npm:@peculiar/x509@3.1.0";

const DAY_MS = 24 * 60 * 60 * 1000;

/** Subject alternative names grouped by type. */
export interface SanSummary {
  dns: string[];
  ip: string[];
  uri: string[];
  email: string[];
}

/** Public facts about one certificate. Never includes private key material. */
export interface CertSummary {
  subject: string;
  issuer: string;
  selfSigned: boolean;
  isCA: boolean;
  serialNumber: string;
  notBefore: string;
  notAfter: string;
  daysToExpiry: number;
  expired: boolean;
  notYetValid: boolean;
  sans: SanSummary;
  sha256Fingerprint: string;
}

function hexColon(buf: ArrayBuffer): string {
  return [...new Uint8Array(buf)]
    .map((b) => b.toString(16).padStart(2, "0").toUpperCase())
    .join(":");
}

/**
 * Parse one PEM certificate and summarise it as of `now`.
 *
 * @param pem PEM text containing a single certificate.
 * @param now Reference time; injected so tests are deterministic.
 * @returns Public facts about the certificate.
 * @throws If the input is not a parseable PEM certificate.
 */
export async function inspectCertificate(
  pem: string,
  now: Date = new Date(),
): Promise<CertSummary> {
  if (!pem.includes("-----BEGIN CERTIFICATE-----")) {
    throw new Error("Input is not a PEM-encoded certificate");
  }
  const cert = new x509.X509Certificate(pem);

  const sans: SanSummary = { dns: [], ip: [], uri: [], email: [] };
  const sanExt = cert.getExtension(x509.SubjectAlternativeNameExtension);
  for (const n of sanExt?.names.items ?? []) {
    if (n.type === "dns") sans.dns.push(n.value);
    else if (n.type === "ip") sans.ip.push(n.value);
    else if (n.type === "url") sans.uri.push(n.value);
    else if (n.type === "email") sans.email.push(n.value);
  }

  const bc = cert.getExtension(x509.BasicConstraintsExtension);
  const daysToExpiry = Math.floor(
    (cert.notAfter.getTime() - now.getTime()) / DAY_MS,
  );

  return {
    subject: cert.subject,
    issuer: cert.issuer,
    selfSigned: cert.subject === cert.issuer,
    isCA: bc?.ca ?? false,
    serialNumber: cert.serialNumber,
    notBefore: cert.notBefore.toISOString(),
    notAfter: cert.notAfter.toISOString(),
    daysToExpiry,
    expired: now.getTime() > cert.notAfter.getTime(),
    notYetValid: now.getTime() < cert.notBefore.getTime(),
    sans,
    sha256Fingerprint: hexColon(await cert.getThumbprint("SHA-256")),
  };
}
