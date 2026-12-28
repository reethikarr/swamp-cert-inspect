/**
 * Tests for the cert-request behavior wrapper. Uses only example.test values.
 *
 * @module
 */
import "npm:reflect-metadata@0.2.2";
import { assertEquals, assertRejects } from "jsr:@std/assert@1";
import { createModelTestContext } from "jsr:@swamp-club/swamp-testing@0.20261208.85";
import { behavior } from "./cert_request.ts";

const globalArgs = {
  scriptUrl: "https://pki.example.test/issue.ps1",
  templates: "WebServer, ShortLife",
  defaultTemplate: "WebServer",
};

Deno.test("build_command writes one command resource named by CN", async () => {
  const { context, getWrittenResources } = createModelTestContext({
    globalArgs,
    methodName: "build_command",
  });

  await behavior.methods.build_command.execute(
    { cn: "app.example.test", template: "ShortLife", sans: ["a.example.test"] },
    context,
  );

  const written = getWrittenResources();
  assertEquals(written.length, 1);
  assertEquals(written[0].specName, "command");
  assertEquals(written[0].name, "app.example.test");
  assertEquals(written[0].data.template, "ShortLife");
  assertEquals(
    written[0].data.command,
    `iex "& { $(irm https://pki.example.test/issue.ps1) } -cn 'app.example.test' -template 'ShortLife' -sans 'a.example.test'"`,
  );
});

Deno.test("build_command rejects an unknown template and writes nothing", async () => {
  const { context, getWrittenResources } = createModelTestContext({
    globalArgs,
    methodName: "build_command",
  });

  await assertRejects(
    () =>
      behavior.methods.build_command.execute(
        { cn: "app.example.test", template: "Nope" },
        context,
      ),
    Error,
    "template",
  );
  assertEquals(getWrittenResources().length, 0);
});
