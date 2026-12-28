/**
 * Tests for the cert-expiry report.
 *
 * @module
 */
import { assertEquals, assertStringIncludes } from "jsr:@std/assert@1";
import { createReportTestContext } from "jsr:@swamp-club/swamp-testing@0.20261208.85";
import { report } from "./cert_expiry.ts";

function contextFor(cert: Record<string, unknown> | null) {
  const content = new TextEncoder().encode(JSON.stringify(cert ?? {}));
  const handle = {
    name: "cert-abc",
    specName: "certificate",
    kind: "resource" as const,
    dataId: "d1",
    version: 1,
    size: content.length,
    tags: { type: "resource", specName: "certificate" },
    metadata: {
      contentType: "application/json",
      lifetime: "infinite" as const,
      garbageCollection: 20,
      streaming: false,
      tags: { type: "resource", specName: "certificate" },
      ownerDefinition: {
        ownerType: "model-method" as const,
        ownerRef: "inspect",
      },
    },
  };
  return createReportTestContext({
    scope: "method",
    modelType: "@reethikarr/cert-inspect",
    modelId: "m1",
    methodName: "inspect",
    executionStatus: "succeeded",
    dataHandles: cert ? [handle] : [],
    dataArtifacts: cert
      ? [{
        modelType: "@reethikarr/cert-inspect",
        modelId: "m1",
        data: {
          name: "cert-abc",
          kind: "resource",
          dataId: "d1",
          version: 1,
          size: content.length,
          contentType: "application/json",
        },
        content,
      }]
      : [],
  }).context;
}

const base = {
  subject: "CN=svc.local",
  expired: false,
  notYetValid: false,
  notAfter: "2027-01-01T00:00:00.000Z",
  sans: {
    dns: [],
    ip: [],
    uri: ["spiffe://example.test/g/p/1/union/svc"],
    email: [],
  },
};

Deno.test("reports a warning for a certificate close to expiry", async () => {
  const result = await report.execute(
    contextFor({ ...base, daysToExpiry: 20 }),
  );
  assertEquals(result.json.status, "warning");
  assertEquals(result.json.daysToExpiry, 20);
  assertStringIncludes(result.markdown, "CN=svc.local");
  assertStringIncludes(
    result.markdown,
    "spiffe://example.test/g/p/1/union/svc",
  );
});

Deno.test("reports ok for a certificate with plenty of time", async () => {
  const result = await report.execute(
    contextFor({ ...base, daysToExpiry: 200 }),
  );
  assertEquals(result.json.status, "ok");
});

Deno.test("reports expired for a lapsed certificate", async () => {
  const result = await report.execute(
    contextFor({ ...base, daysToExpiry: -5, expired: true }),
  );
  assertEquals(result.json.status, "expired");
  assertStringIncludes(result.markdown, "expired 5 days ago");
});

Deno.test("says so when the method produced no certificate data", async () => {
  const result = await report.execute(contextFor(null));
  assertEquals(result.json.status, "no-data");
  assertStringIncludes(result.markdown, "No certificate");
});
