"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { runFullComparison, renderReportHtml, renderNavigatorLayer } = require("./redblue-engine");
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

test("vulnerable mode is exploited across all 11 checks (incl. JWT alg:none & Cloud SSRF); hardened mode blocks 100%", async () => {
  const comp = await runFullComparison();

  assert.equal(comp.before.summary.totalAttacks, 11);
  assert.equal(comp.before.summary.exploitedCount, 11);
  assert.equal(comp.before.summary.defenseEffectiveness, 0);
  assert.ok(comp.before.summary.fimChanges.added.includes("shell.php"));
  assert.ok(comp.before.summary.siemAlertsCount >= 10);
  assert.ok(comp.before.rawLogs.includes("169.254.169.254"));

  assert.equal(comp.after.summary.exploitedCount, 0);
  assert.equal(comp.after.summary.blockedCount, 11);
  assert.equal(comp.after.summary.defenseEffectiveness, 100);
  assert.equal(comp.after.summary.fimChanges.added.length, 0);

  const nav = renderNavigatorLayer(comp);
  assert.equal(nav.versions.layer, "4.5");
  assert.ok(nav.techniques.some((t) => t.techniqueID === "T1078"));
  assert.ok(nav.techniques.some((t) => t.techniqueID === "T1552.005"));

  const html = renderReportHtml(comp);
  assert.ok(html.includes("RedBlue-Lab"));
  assert.ok(html.includes("100%"));
});
