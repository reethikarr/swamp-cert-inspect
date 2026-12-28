/**
 * Tests for certificate expiry classification and rendering.
 *
 * @module
 */
import { assertEquals, assertStringIncludes } from "jsr:@std/assert@1";
import { classifyExpiry, renderExpiryMarkdown } from "./expiry.ts";

Deno.test("expired certificates are critical regardless of days", () => {
  assertEquals(
    classifyExpiry({ daysToExpiry: -1, expired: true, notYetValid: false }),
    "expired",
  );
});

Deno.test("not-yet-valid certificates are reported as such", () => {
  assertEquals(
    classifyExpiry({ daysToExpiry: 90, expired: false, notYetValid: true }),
    "not-yet-valid",
  );
});

Deno.test("14 days or fewer is critical, 30 or fewer is warning", () => {
  const c = (d: number) =>
    classifyExpiry({ daysToExpiry: d, expired: false, notYetValid: false });
  assertEquals(c(0), "critical");
  assertEquals(c(14), "critical");
  assertEquals(c(15), "warning");
  assertEquals(c(30), "warning");
  assertEquals(c(31), "ok");
});

Deno.test("thresholds can be overridden", () => {
  assertEquals(
    classifyExpiry(
      { daysToExpiry: 45, expired: false, notYetValid: false },
      { criticalDays: 60, warningDays: 90 },
    ),
    "critical",
  );
});

Deno.test("markdown names the subject, status and days remaining", () => {
  const md = renderExpiryMarkdown({
    subject: "CN=svc.local",
    status: "warning",
    daysToExpiry: 20,
    notAfter: "2027-01-01T00:00:00.000Z",
    spiffeIds: ["spiffe://example.test/g/p/1/union/svc"],
  });
  assertStringIncludes(md, "CN=svc.local");
  assertStringIncludes(md, "warning");
  assertStringIncludes(md, "20");
  assertStringIncludes(md, "spiffe://example.test/g/p/1/union/svc");
});

Deno.test("markdown says how long ago an expired certificate lapsed", () => {
  const md = renderExpiryMarkdown({
    subject: "CN=old.local",
    status: "expired",
    daysToExpiry: -3,
    notAfter: "2026-12-06T00:00:00.000Z",
    spiffeIds: [],
  });
  assertStringIncludes(md, "expired 3 days ago");
});
