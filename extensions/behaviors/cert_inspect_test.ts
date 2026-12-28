/**
 * Tests for the cert-inspect behavior wrapper.
 *
 * @module
 */
import "npm:reflect-metadata@0.2.2";
import { assertEquals, assertRejects } from "jsr:@std/assert@1";
import { createModelTestContext } from "jsr:@swamp-club/swamp-testing@0.20261208.85";
import * as x509 from "npm:@peculiar/x509@3.1.0";
import { behavior } from "./cert_inspect.ts";

const ALG = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" };

async function throwawayPem(cn: string): Promise<string> {
  const keys = await crypto.subtle.generateKey(ALG, true, ["sign", "verify"]);
  const cert = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: "01",
    name: `CN=${cn}`,
    notBefore: new Date(Date.now() - 86_400_000),
    notAfter: new Date(Date.now() + 10 * 86_400_000),
    signingAlgorithm: ALG,
    keys,
  });
  return cert.toString("pem");
}

Deno.test("inspect writes one certificate resource named by fingerprint", async () => {
  const pem = await throwawayPem("wrapper.local");
  const { context, getWrittenResources } = createModelTestContext({
    globalArgs: {},
    methodName: "inspect",
  });

  await behavior.methods.inspect.execute({ pem }, context);

  const written = getWrittenResources();
  assertEquals(written.length, 1);
  assertEquals(written[0].specName, "certificate");
  assertEquals(/^cert-[0-9a-f]{16}$/.test(written[0].name), true);
  assertEquals(written[0].data.subject, "CN=wrapper.local");
});

Deno.test("inspect fails clearly on non-certificate input and writes nothing", async () => {
  const { context, getWrittenResources } = createModelTestContext({
    globalArgs: {},
    methodName: "inspect",
  });

  await assertRejects(
    () => behavior.methods.inspect.execute({ pem: "garbage" }, context),
    Error,
    "PEM",
  );
  assertEquals(getWrittenResources().length, 0);
});

Deno.test("inspect arguments cap the PEM size", () => {
  const schema = behavior.methods.inspect.arguments;
  assertEquals(schema.safeParse({ pem: "x".repeat(100_001) }).success, false);
  assertEquals(schema.safeParse({ pem: "x".repeat(1000) }).success, true);
});
