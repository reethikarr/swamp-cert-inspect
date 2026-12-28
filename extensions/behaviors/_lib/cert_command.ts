/**
 * Build a PowerShell one-liner that runs a certificate-issuing script on a
 * domain-joined Windows machine. Pure: it only formats text and never
 * issues anything. The script URL and template list come from config, so
 * no organisation-specific value lives in this file.
 *
 * @module
 */

// Allowlist keeps the value safe inside PowerShell single quotes.
const NAME = /^(\*\.)?[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$/;
const URL_SAFE = /^https:\/\/[A-Za-z0-9.\-_/:%~]+$/;

/** Deployment-specific settings, supplied by the local definition. */
export interface IssueConfig {
  /** https URL of the issuing script. */
  scriptUrl: string;
  /** Templates the script accepts. */
  templates: string[];
  /** Template used when the request names none. */
  defaultTemplate: string;
}

/** Inputs for one command. */
export interface IssueRequest {
  cn: string;
  template?: string;
  sans?: string[];
}

/** The command plus the facts a reviewer wants to see. */
export interface IssueCommand {
  command: string;
  template: string;
  wildcard: boolean;
}

function checkName(label: string, value: string): void {
  if (!NAME.test(value)) {
    throw new Error(
      `Invalid ${label} "${value}": use letters, digits, ".", "-"`,
    );
  }
}

/** Validate the request against the config and return the one-liner. */
export function buildIssueCommand(
  req: IssueRequest,
  config: IssueConfig,
): IssueCommand {
  if (!URL_SAFE.test(config.scriptUrl)) {
    throw new Error(`Invalid scriptUrl: must be https with safe characters`);
  }
  if (!config.templates.includes(config.defaultTemplate)) {
    throw new Error(`defaultTemplate must be one of the configured templates`);
  }
  const template = req.template ?? config.defaultTemplate;
  if (!config.templates.includes(template)) {
    throw new Error(
      `Unsupported template "${template}". Supported: ${
        config.templates.join(", ")
      }`,
    );
  }
  checkName("cn", req.cn);
  const sans = req.sans ?? [];
  sans.forEach((s) => checkName("san", s));

  const wildcard = [req.cn, ...sans].some((n) => n.startsWith("*."));
  let args = ` -cn '${req.cn}'`;
  if (template !== config.defaultTemplate) args += ` -template '${template}'`;
  if (sans.length) args += ` -sans '${sans.join(",")}'`;
  if (wildcard) args += " -confirm";

  return {
    command: `iex "& { $(irm ${config.scriptUrl}) }${args}"`,
    template,
    wildcard,
  };
}
