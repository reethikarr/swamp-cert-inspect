/**
 * Build the PowerShell command that runs a certificate-issuing script.
 *
 * It issues nothing and touches no CA, key, or network. You run the
 * recorded command yourself on a domain-joined Windows machine. The script
 * URL and template list are global arguments you set in your own
 * definition; nothing organisation-specific ships in this extension.
 *
 * @module
 */
import "npm:reflect-metadata@0.2.2";
import { z } from "npm:zod@4";
import { buildIssueCommand } from "./_lib/cert_command.ts";

const GlobalArgsSchema = z.object({
  scriptUrl: z.string().describe("https URL of the issuing script"),
  templates: z.string().min(1).describe(
    "Comma-separated templates the script accepts",
  ),
  defaultTemplate: z.string().describe(
    "Template used when a request names none",
  ),
});

const CommandSchema = z.object({
  cn: z.string(),
  sans: z.array(z.string()),
  template: z.string(),
  wildcard: z.boolean(),
  command: z.string(),
});

const BuildArgsSchema = z.object({
  cn: z.string().describe("Common name, e.g. app.example.test"),
  template: z.string().optional().describe(
    "CA template. Defaults to the definition's defaultTemplate",
  ),
  sans: z.array(z.string()).optional().describe(
    "Extra SANs (CN is always first)",
  ),
});

/** Behavior definition for building the issue command. */
export const behavior = {
  type: "@reethikarr/cert-request",
  version: "2026.12.23.1",
  globalArguments: GlobalArgsSchema,
  resources: {
    "command": {
      description: "Validated issuing command to run on Windows",
      schema: CommandSchema,
      lifetime: "infinite",
      garbageCollection: 20,
    },
  },
  methods: {
    build_command: {
      description:
        "Validate the request and record the PowerShell command to run on a domain-joined Windows machine",
      arguments: BuildArgsSchema,
      execute: async (
        args: z.infer<typeof BuildArgsSchema>,
        context: {
          globalArgs: z.infer<typeof GlobalArgsSchema>;
          writeResource: (
            specName: string,
            name: string,
            data: Record<string, unknown>,
          ) => Promise<{ name: string }>;
        },
      ): Promise<{ dataHandles: { name: string }[] }> => {
        const out = buildIssueCommand(args, {
          ...context.globalArgs,
          templates: context.globalArgs.templates.split(",").map((t) =>
            t.trim()
          ),
        });
        const handle = await context.writeResource(
          "command",
          args.cn.replace(/[^A-Za-z0-9.-]/g, "_"),
          {
            cn: args.cn,
            sans: args.sans ?? [],
            ...out,
          },
        );
        return { dataHandles: [handle] };
      },
    },
  },
};
