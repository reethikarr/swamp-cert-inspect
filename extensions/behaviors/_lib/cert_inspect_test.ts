/**
 * Tests for the pure certificate inspection logic.
 *
 * Certificates are generated in-test with throwaway keys, so no real PKI
 * material is ever read or stored.
 *
 * @module
 */
import { assertEquals, assertRejects } from "jsr:@std/assert@1";
import "npm:reflect-metadata@0.2.2";
import * as x509 from "npm:@peculiar/x509@3.1.0";
import { inspectCertificate } from "./cert_inspect.ts";

const DAY = 24 * 60 * 60 * 1000;
const ALG = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" };

async function makeCert(opts: {
  cn: string;
  notBefore: Date;
  notAfter: Date;
  isCA?: boolean;
  sans?: { type: "dns" | "ip" | "url" | "email"; value: string }[];
}): Promise<string> {
  const keys = await crypto.subtle.generateKey(ALG, true, ["sign", "verify"]);
  const extensions: x509.Extension[] = [
    new x509.BasicConstraintsExtension(!!opts.isCA, undefined, true),
  ];
  if (opts.sans) {
    extensions.push(new x509.SubjectAlternativeNameExtension(opts.sans));
  }
  const cert = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: "01",
    name: `CN=${opts.cn}`,
    notBefore: opts.notBefore,
    notAfter: opts.notAfter,
    signingAlgorithm: ALG,
    keys,
    extensions,
  });
  return cert.toString("pem");
}

const NOW = new Date("2026-12-09T00:00:00Z");

Deno.test("reports subject, issuer and self-signed status", async () => {
  const pem = await makeCert({
    cn: "test.local",
    notBefore: new Date(NOW.getTime() - DAY),
    notAfter: new Date(NOW.getTime() + 30 * DAY),
  });
  const r = await inspectCertificate(pem, NOW);
  assertEquals(r.subject, "CN=test.local");
  assertEquals(r.issuer, "CN=test.local");
  assertEquals(r.selfSigned, true);
});

Deno.test("computes whole days until expiry", async () => {
  const pem = await makeCert({
    cn: "soon.local",
    notBefore: new Date(NOW.getTime() - DAY),
    notAfter: new Date(NOW.getTime() + 12 * DAY),
  });
  const r = await inspectCertificate(pem, NOW);
  assertEquals(r.daysToExpiry, 12);
  assertEquals(r.expired, false);
});

Deno.test("flags an expired certificate with negative days", async () => {
  const pem = await makeCert({
    cn: "old.local",
    notBefore: new Date(NOW.getTime() - 60 * DAY),
    notAfter: new Date(NOW.getTime() - 3 * DAY),
  });
  const r = await inspectCertificate(pem, NOW);
  assertEquals(r.expired, true);
  assertEquals(r.daysToExpiry, -3);
});

Deno.test("flags a certificate that is not yet valid", async () => {
  const pem = await makeCert({
    cn: "future.local",
    notBefore: new Date(NOW.getTime() + 2 * DAY),
    notAfter: new Date(NOW.getTime() + 90 * DAY),
  });
  const r = await inspectCertificate(pem, NOW);
  assertEquals(r.notYetValid, true);
});

Deno.test("lists subject alternative names by type, including a SPIFFE URI", async () => {
  const spiffe = "spiffe://example.test/group/project/42/union/svc";
  const pem = await makeCert({
    cn: "svid.local",
    notBefore: new Date(NOW.getTime() - DAY),
    notAfter: new Date(NOW.getTime() + DAY),
    sans: [
      { type: "dns", value: "svid.local" },
      { type: "ip", value: "10.0.0.5" },
      { type: "url", value: spiffe },
    ],
  });
  const r = await inspectCertificate(pem, NOW);
  assertEquals(r.sans.dns, ["svid.local"]);
  assertEquals(r.sans.ip, ["10.0.0.5"]);
  assertEquals(r.sans.uri, [spiffe]);
});

Deno.test("identifies a CA certificate", async () => {
  const pem = await makeCert({
    cn: "Test Root CA",
    notBefore: new Date(NOW.getTime() - DAY),
    notAfter: new Date(NOW.getTime() + 365 * DAY),
    isCA: true,
  });
  const r = await inspectCertificate(pem, NOW);
  assertEquals(r.isCA, true);
});

Deno.test("returns a stable SHA-256 fingerprint", async () => {
  const pem = await makeCert({
    cn: "fp.local",
    notBefore: new Date(NOW.getTime() - DAY),
    notAfter: new Date(NOW.getTime() + DAY),
  });
  const a = await inspectCertificate(pem, NOW);
  const b = await inspectCertificate(pem, NOW);
  assertEquals(a.sha256Fingerprint, b.sha256Fingerprint);
  assertEquals(
    /^[0-9A-F]{2}(:[0-9A-F]{2}){31}$/.test(a.sha256Fingerprint),
    true,
  );
});

Deno.test("rejects input that is not a certificate", async () => {
  await assertRejects(
    () => inspectCertificate("not a certificate", NOW),
    Error,
    "PEM",
  );
});
