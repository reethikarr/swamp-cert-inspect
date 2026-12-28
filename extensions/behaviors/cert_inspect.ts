/**
 * Inspect an X.509 certificate and record its public facts as swamp data.
 *
 * Read-only: it parses PEM text you give it and never touches a CA, a key,
 * or the network.
 *
 * @module
 */
import "npm:reflect-metadata@0.2.2";
import { z } from "npm:zod@4";
import { inspectCertificate } from "./_lib/cert_inspect.ts";

const GlobalArgsSchema = z.object({});

const SanSchema = z.object({
  dns: z.array(z.string()),
  ip: z.array(z.string()),
  uri: z.array(z.string()),
  email: z.array(z.string()),
});

const CertificateSchema = z.object({
  subject: z.string(),
  issuer: z.string(),
  selfSigned: z.boolean(),
  isCA: z.boolean(),
  serialNumber: z.string(),
  notBefore: z.iso.datetime(),
  notAfter: z.iso.datetime(),
  daysToExpiry: z.number().int(),
  expired: z.boolean(),
  notYetValid: z.boolean(),
  sans: SanSchema,
  sha256Fingerprint: z.string(),
});

const InspectArgsSchema = z.object({
  pem: z.string().max(100_000).describe("PEM text of one certificate"),
});

/** Behavior definition for read-only certificate inspection. */
export const behavior = {
  type: "@reethikarr/cert-inspect",
  version: "2026.12.09.1",
  globalArguments: GlobalArgsSchema,
  resources: {
    "certificate": {
      description: "Public facts about one certificate",
      schema: CertificateSchema,
      lifetime: "infinite",
      garbageCollection: 20,
    },
  },
  methods: {
    inspect: {
      description:
        "Parse a PEM certificate: subject, issuer, validity, SANs (including SPIFFE URIs), CA flag, fingerprint",
      arguments: InspectArgsSchema,
      execute: async (
        args: z.infer<typeof InspectArgsSchema>,
        context: {
          writeResource: (
            specName: string,
            name: string,
            data: Record<string, unknown>,
          ) => Promise<{ name: string }>;
        },
      ): Promise<{ dataHandles: { name: string }[] }> => {
        const summary = await inspectCertificate(args.pem);
        const id = summary.sha256Fingerprint.replaceAll(":", "")
          .toLowerCase().slice(0, 16);
        const handle = await context.writeResource(
          "certificate",
          `cert-${id}`,
          summary as unknown as Record<string, unknown>,
        );
        return { dataHandles: [handle] };
      },
    },
  },
};
