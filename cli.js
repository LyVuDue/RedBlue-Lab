#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const { runFullComparison, renderReportHtml, renderNavigatorLayer } = require("./redblue-engine");

async function main() {
  const args = process.argv.slice(2);
  const asJson = args.includes("--json");
  const htmlIdx = args.indexOf("--html");
  const htmlOut = htmlIdx !== -1 ? args[htmlIdx + 1] : null;
  const navIdx = args.indexOf("--navigator");
  const navOut = navIdx !== -1 ? args[navIdx + 1] : null;

  const comp = await runFullComparison();
  if (htmlOut) {
    fs.writeFileSync(htmlOut, renderReportHtml(comp), "utf8");
    if (!asJson) console.log(`Exported HTML report: ${htmlOut}`);
  }
  if (navOut) {
    fs.writeFileSync(navOut, JSON.stringify(renderNavigatorLayer(comp), null, 2), "utf8");
    if (!asJson) console.log(`Exported MITRE Navigator layer: ${navOut}`);
  }
  if (asJson) {
    console.log(JSON.stringify(comp, null, 2));
    return;
  }

  console.log("\n=== RedBlue-Lab: Before vs After Defense-in-Depth Simulation ===");
  console.log(`BEFORE (Vulnerable): ${comp.before.summary.exploitedCount}/${comp.before.summary.totalAttacks} attacks succeeded | SIEM alerts: ${comp.before.summary.siemAlertsCount} | FIM added: ${comp.before.summary.fimChanges.added.join(", ") || "none"}`);
  console.log(`AFTER  (Hardened)  : ${comp.after.summary.blockedCount}/${comp.after.summary.totalAttacks} attacks blocked (${comp.after.summary.defenseEffectiveness}%) | FIM added: ${comp.after.summary.fimChanges.added.join(", ") || "none"}`);
  console.log("");
  for (let i = 0; i < comp.before.stages.length; i++) {
    const b = comp.before.stages[i];
    const a = comp.after.stages[i];
    console.log(`- ${b.stage} [${b.mitre}]`);
    console.log(`    Before: ${b.attackSucceeded ? "EXPLOITED" : "BLOCKED"} | After: ${a.attackSucceeded ? "EXPLOITED" : "BLOCKED"}`);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
