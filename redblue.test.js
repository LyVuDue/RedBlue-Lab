"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { runFullComparison, renderReportHtml } = require("./redblue-engine");

test("vulnerable mode is exploited across all 7 checks and detected by SIEM + FIM; hardened mode blocks 100%", async () => {
  const comp = await runFullComparison();

  // Before hardening: all 7 stages succeed, webshell is detected by FIM, SIEM raises alerts
  assert.equal(comp.before.summary.totalAttacks, 7);
  assert.equal(comp.before.summary.exploitedCount, 7);
  assert.equal(comp.before.summary.defenseEffectiveness, 0);
  assert.ok(comp.before.summary.fimChanges.added.includes("shell.php"));
  assert.ok(comp.before.summary.siemAlertsCount >= 8);

  // After hardening: 100% blocked, 0 FIM changes
  assert.equal(comp.after.summary.exploitedCount, 0);
  assert.equal(comp.after.summary.blockedCount, 7);
  assert.equal(comp.after.summary.defenseEffectiveness, 100);
  assert.equal(comp.after.summary.fimChanges.added.length, 0);

  // Report HTML renders safely
  const html = renderReportHtml(comp);
  assert.ok(html.includes("RedBlue-Lab"));
  assert.ok(html.includes("100%"));
});
