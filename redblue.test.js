"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { runFullComparison, renderReportHtml } = require("./redblue-engine");
const { server } = require("./server");

test("HTTP server enforces security headers and blocks cross-origin POST", async () => {
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;
  try {
    const page = await fetch(base);
    assert.equal(page.status, 200);
    assert.equal(page.headers.get("x-frame-options"), "DENY");
    assert.equal(page.headers.get("x-content-type-options"), "nosniff");

    const crossPost = await fetch(`${base}/api/run`, {
      method: "POST",
      headers: { Origin: "https://evil.example" },
    });
    assert.equal(crossPost.status, 403);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("vulnerable mode is exploited across all 9 checks and detected by SIEM + FIM; hardened mode blocks 100%", async () => {
  const comp = await runFullComparison();

  // Before hardening: all 9 stages succeed, webshell is detected by FIM, SIEM raises alerts
  assert.equal(comp.before.summary.totalAttacks, 9);
  assert.equal(comp.before.summary.exploitedCount, 9);
  assert.equal(comp.before.summary.defenseEffectiveness, 0);
  assert.ok(comp.before.summary.fimChanges.added.includes("shell.php"));
  assert.ok(comp.before.summary.siemAlertsCount >= 9);
  assert.ok(comp.before.rawLogs.includes("/api/ping"));

  // After hardening: 100% blocked, 0 FIM changes
  assert.equal(comp.after.summary.exploitedCount, 0);
  assert.equal(comp.after.summary.blockedCount, 9);
  assert.equal(comp.after.summary.defenseEffectiveness, 100);
  assert.equal(comp.after.summary.fimChanges.added.length, 0);

  // Report HTML renders safely
  const html = renderReportHtml(comp);
  assert.ok(html.includes("RedBlue-Lab"));
  assert.ok(html.includes("100%"));
});
