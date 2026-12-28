/**
 * Tests for the issue-command builder. Uses only example.test values.
 *
 * @module
 */
import { assertEquals, assertThrows } from "jsr:@std/assert@1";
import { buildIssueCommand, type IssueConfig } from "./cert_command.ts";

const CONFIG: IssueConfig = {
  scriptUrl: "https://pki.example.test/issue.ps1",
  templates: ["WebServer", "ShortLife"],
  defaultTemplate: "WebServer",
};
const PREFIX = `iex "& { $(irm https://pki.example.test/issue.ps1) }`;

Deno.test("CN only uses the default template", () => {
  const out = buildIssueCommand({ cn: "app.example.test" }, CONFIG);
  assertEquals(out.command, `${PREFIX} -cn 'app.example.test'"`);
  assertEquals(out.template, "WebServer");
  assertEquals(out.wildcard, false);
});

Deno.test("template and SANs are passed through", () => {
  const out = buildIssueCommand({
    cn: "app.example.test",
    template: "ShortLife",
    sans: ["a.example.test", "10.0.0.5"],
  }, CONFIG);
  assertEquals(
    out.command,
    `${PREFIX} -cn 'app.example.test' -template 'ShortLife' -sans 'a.example.test,10.0.0.5'"`,
  );
});

Deno.test("wildcard CN or SAN adds -confirm", () => {
  assertEquals(
    buildIssueCommand({ cn: "*.example.test" }, CONFIG).command.endsWith(
      `-cn '*.example.test' -confirm"`,
    ),
    true,
  );
  assertEquals(
    buildIssueCommand({ cn: "a.example.test", sans: ["*.x.test"] }, CONFIG)
      .wildcard,
    true,
  );
});

Deno.test("template outside the configured list is rejected", () => {
  assertThrows(
    () => buildIssueCommand({ cn: "a.example.test", template: "Nope" }, CONFIG),
    Error,
    "template",
  );
});

Deno.test("characters that could break PowerShell quoting are rejected", () => {
  for (const cn of ["a'; calc; '", "a b", "a$(x).test", 'a"b', ""]) {
    assertThrows(() => buildIssueCommand({ cn }, CONFIG), Error);
  }
  assertThrows(() =>
    buildIssueCommand({ cn: "a.test", sans: ["ok.test", "b'c"] }, CONFIG)
  );
});

Deno.test("script URL must be https and free of quote-breaking characters", () => {
  for (
    const scriptUrl of [
      "http://pki.example.test/x.ps1",
      "https://pki.example.test/x.ps1) }; calc; #",
      "https://pki.example.test/a b.ps1",
    ]
  ) {
    assertThrows(
      () => buildIssueCommand({ cn: "a.test" }, { ...CONFIG, scriptUrl }),
      Error,
      "scriptUrl",
    );
  }
});

Deno.test("default template must be in the configured list", () => {
  assertThrows(
    () =>
      buildIssueCommand({ cn: "a.test" }, { ...CONFIG, defaultTemplate: "X" }),
    Error,
    "defaultTemplate",
  );
});
