"use strict";

const fs = require("node:fs");
const fsp = require("node:fs/promises");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const { createTargetServer } = require("./target-server");

/**
 * RedBlue-Lab — Automated Red Team vs Blue Team Simulation Engine
 * Covers:
 *  - Cyber Kill Chain & CEH 5-Stage Attack Methodology
 *  - Multi-Layer Defense-in-Depth (Perimeter / Service / Detection / FIM)
 *  - Direct integration with SentinelLog (MITRE ATT&CK) & GuardFolder (SHA-256 FIM)
 */

function loadSentinelAnalyzer() {
  const localSibling = path.resolve(__dirname, "..", "SentinelLog", "engine.js");
  if (fs.existsSync(localSibling)) {
    return require(localSibling).analyzeLogs;
  }
  // Self-contained fallback if cloned standalone without sibling SentinelLog
  return function fallbackAnalyze(raw) {
    const lines = String(raw || "").split(/\r?\n/).filter(Boolean);
    const alerts = [];
    const rules = [
      { id: "WEB-SQLI", mitre: "T1190", sev: "CRITICAL", re: /(union\+select|' or '1'='1|%27%20or)/i },
      { id: "WEB-CMDI", mitre: "T1059", sev: "CRITICAL", re: /(;|%3b)\s*(whoami|cat|id|bash|sh)\b/i },
      { id: "SIGMA-CLOUD-SSRF", mitre: "T1552.005", sev: "CRITICAL", re: /(169\.254\.169\.254|metadata\.google\.internal)/i },
      { id: "WEB-LFI", mitre: "T1083", sev: "HIGH", re: /(\.\.\/|%2e%2e%2f|\/etc\/passwd)/i },
      { id: "WEB-XSS", mitre: "T1189", sev: "HIGH", re: /(<script|%3cscript)/i },
      { id: "WEB-SENSITIVE", mitre: "T1505.003", sev: "HIGH", re: /(\/\.env|\/\.git|shell\.php|phpmyadmin|backup\.sql)/i },
      { id: "WEB-SCANNER", mitre: "T1595.002", sev: "MEDIUM", re: /(gobuster|sqlmap|nikto|nmap)/i },
    ];
    let sshFails = 0;
    let http404 = 0;
    for (const l of lines) {
      for (const r of rules) {
        if (r.re.test(l)) alerts.push({ id: r.id, mitre: r.mitre, severity: r.sev, title: r.id, evidence: l.slice(0, 140) });
      }
      if (/" (?:403|404) /.test(l)) http404++;
      if (/Failed password/i.test(l)) sshFails++;
      if (/Accepted password/i.test(l) && sshFails >= 5) {
        alerts.push({ id: "SSH-COMPROMISE", mitre: "T1110.001", severity: "CRITICAL", title: "SSH Compromise", evidence: l.slice(0, 140) });
      }
    }
    if (sshFails >= 5) alerts.push({ id: "SSH-BRUTE", mitre: "T1110.001", severity: "HIGH", title: "SSH Brute-Force", evidence: `${sshFails} SSH Failed password events` });
    if (http404 >= 8) alerts.push({ id: "WEB-FUZZ", mitre: "T1595.003", severity: "MEDIUM", title: "Directory Fuzzing Burst", evidence: `${http404} HTTP 403/404 responses` });
    return { meta: { parsedLines: lines.length }, alerts, counts: { CRITICAL: alerts.filter((a) => a.severity === "CRITICAL").length } };
  };
}

function hashDirectory(dir) {
  const map = {};
  for (const name of fs.readdirSync(dir)) {
    const full = path.join(dir, name);
    if (fs.statSync(full).isFile()) {
      map[name] = crypto.createHash("sha256").update(fs.readFileSync(full)).digest("hex");
    }
  }
  return map;
}

function diffHashes(before, after) {
  const added = Object.keys(after).filter((k) => !(k in before));
  const modified = Object.keys(after).filter((k) => k in before && after[k] !== before[k]);
  const deleted = Object.keys(before).filter((k) => !(k in after));
  return { added, modified, deleted };
}

async function runScenario(mode) {
  const tempRoot = await fsp.mkdtemp(path.join(os.tmpdir(), `redblue-${mode}-`));
  const webroot = path.join(tempRoot, "dmz_webroot");
  const target = createTargetServer({ mode, webrootDir: webroot });
  const { url } = await target.start();
  const baselineHashes = hashDirectory(webroot);

  const stages = [];

  try {
    // STAGE 1: Reconnaissance & Directory Fuzzing (CEH Lecture 2)
    const rootRes = await fetch(`${url}/`, { headers: { "User-Agent": "nmap/7.94" } });
    const serverBanner = rootRes.headers.get("server") || "(hidden)";
    const poweredBy = rootRes.headers.get("x-powered-by") || "(hidden)";
    const bannerLeaked = serverBanner !== "(hidden)" || poweredBy !== "(hidden)";

    const fuzzPaths = ["/admin", "/backup.sql", "/phpmyadmin", "/.git/config", "/old", "/debug", "/test.php", "/shell.php", "/config.bak"];
    let fuzz404 = 0;
    for (const p of fuzzPaths) {
      const r = await fetch(`${url}${p}`, { headers: { "User-Agent": "gobuster/3.6" } });
      if (r.status === 404 || r.status === 403) fuzz404++;
    }
    stages.push({
      stage: "Stage 1 — Reconnaissance & Scanning",
      killChain: "Reconnaissance (CEH Bài 2)",
      mitre: "T1595.002 / T1595.003",
      defenseLayer: "Perimeter & Service Banner Hardening",
      attackSucceeded: bannerLeaked,
      evidence: `Server banner: ${serverBanner} | X-Powered-By: ${poweredBy} | Fuzzing probes: ${fuzz404}/${fuzzPaths.length} HTTP 403/404`,
      httpTrace: { request: "GET / (UA: nmap/7.94) + 9 gobuster probes", status: rootRes.status, bodyPreview: `Server: ${serverBanner}\nX-Powered-By: ${poweredBy}\nFuzzing 403/404: ${fuzz404}/${fuzzPaths.length}` },
      countermeasure: "Tắt server_tokens / X-Powered-By và bật Rate Limiting theo IP nguồn.",
    });

    // STAGE 2A: Sensitive File Disclosure (/.env)
    const envRes = await fetch(`${url}/.env`);
    const envText = await envRes.text();
    const envLeaked = envRes.status === 200 && envText.includes("DB_PASS=");
    stages.push({
      stage: "Stage 2A — Sensitive File Exposure (/.env)",
      killChain: "Weaponization / Delivery (CEH Bài 4)",
      mitre: "T1552.001",
      defenseLayer: "Web Server Hardening",
      attackSucceeded: envLeaked,
      evidence: `GET /.env -> HTTP ${envRes.status} (${envLeaked ? "Lộ DB_PASS & JWT_SECRET" : "Bị chặn 403 Forbidden"})`,
      httpTrace: { request: "GET /.env", status: envRes.status, bodyPreview: envText.slice(0, 160) },
      countermeasure: "Chặn toàn bộ truy cập dotfile (/.env, /.git) ở tầng Reverse Proxy (Nginx/Apache).",
    });

    // STAGE 2B: SQL Injection
    const sqliRes = await fetch(`${url}/api/products?id=1%27%20OR%20%271%27=%271`, { headers: { "User-Agent": "sqlmap/1.8" } });
    const sqliBody = await sqliRes.text();
    const sqliSucceeded = sqliRes.status === 200 && sqliBody.includes("leakedUsers");
    stages.push({
      stage: "Stage 2B — SQL Injection (SQLi)",
      killChain: "Exploitation (CEH Bài 4)",
      mitre: "T1190",
      defenseLayer: "Application Input Validation / WAF",
      attackSucceeded: sqliSucceeded,
      evidence: `GET /api/products?id=1' OR '1'='1 -> HTTP ${sqliRes.status} (${sqliSucceeded ? "Trích xuất bảng users thành công" : "Bị từ chối đầu vào không hợp lệ"})`,
      httpTrace: { request: "GET /api/products?id=1' OR '1'='1", status: sqliRes.status, bodyPreview: sqliBody.slice(0, 160) },
      countermeasure: "Dùng Prepared Statements / Parameterized Queries và kiểm tra kiểu dữ liệu nghiêm ngặt.",
    });

    // STAGE 2C: Path Traversal / LFI
    const lfiRes = await fetch(`${url}/download?file=../../../../etc/passwd`);
    const lfiText = await lfiRes.text();
    const lfiSucceeded = lfiRes.status === 200 && lfiText.includes("root:x:0:0");
    stages.push({
      stage: "Stage 2C — Path Traversal / LFI",
      killChain: "Exploitation (CEH Bài 4)",
      mitre: "T1083",
      defenseLayer: "Application Path Whitelist",
      attackSucceeded: lfiSucceeded,
      evidence: `GET /download?file=../../../../etc/passwd -> HTTP ${lfiRes.status} (${lfiSucceeded ? "Đọc được nội dung /etc/passwd" : "Bị chặn 403 Forbidden"})`,
      httpTrace: { request: "GET /download?file=../../../../etc/passwd", status: lfiRes.status, bodyPreview: lfiText.slice(0, 160) },
      countermeasure: "Áp dụng whitelist tên tệp hợp lệ và chuẩn hóa đường dẫn bằng path.basename/resolve.",
    });

    // STAGE 2D: Reflected XSS & Missing CSP
    const xssPayload = "<script>alert(1)</script>";
    const xssRes = await fetch(`${url}/comment?text=${encodeURIComponent(xssPayload)}`);
    const xssText = await xssRes.text();
    const hasCsp = Boolean(xssRes.headers.get("content-security-policy"));
    const xssSucceeded = xssText.includes(xssPayload) && !hasCsp;
    stages.push({
      stage: "Stage 2D — Reflected XSS & Missing CSP",
      killChain: "Exploitation (CEH Bài 4)",
      mitre: "T1189",
      defenseLayer: "Output Encoding & Security Headers",
      attackSucceeded: xssSucceeded,
      evidence: `CSP Header: ${hasCsp ? "Present" : "Missing"} | Payload reflected raw: ${xssText.includes(xssPayload)}`,
      httpTrace: { request: `GET /comment?text=${encodeURIComponent(xssPayload)}`, status: xssRes.status, bodyPreview: xssText.slice(0, 160) },
      countermeasure: "Mã hóa HTML đầu ra theo ngữ cảnh và thiết lập Content-Security-Policy (CSP).",
    });

    // STAGE 2E: OS Command Injection (CEH Lecture 4)
    const cmdiPath = "/api/ping?host=127.0.0.1;whoami";
    const cmdiRes = await fetch(`${url}${cmdiPath}`);
    const cmdiText = await cmdiRes.text();
    const cmdiSucceeded = cmdiRes.status === 200 && cmdiText.includes("uid=33(www-data)");
    stages.push({
      stage: "Stage 2E — OS Command Injection (RCE)",
      killChain: "Execution (CEH Bài 4)",
      mitre: "T1059",
      defenseLayer: "Strict Input Allowlist (No Shell Exec)",
      attackSucceeded: cmdiSucceeded,
      evidence: `GET ${cmdiPath} -> HTTP ${cmdiRes.status} (${cmdiSucceeded ? "Thực thi lệnh hệ thống: uid=33(www-data)" : "Bị từ chối 400 Bad Request"})`,
      httpTrace: { request: `GET ${cmdiPath}`, status: cmdiRes.status, bodyPreview: cmdiText.slice(0, 160) },
      countermeasure: "Không nối đầu vào người dùng vào shell command; chỉ chấp nhận regex hostname hợp lệ.",
    });

    // STAGE 3A: Credential Brute-Force & Session Hijacking Surface (CEH Lecture 3 & 4)
    const badPasswords = ["123456", "admin123", "password", "qwerty", "root2026"];
    for (const pw of badPasswords) {
      await fetch(`${url}/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: "deploy", password: pw }),
      });
    }
    const finalLogin = await fetch(`${url}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "deploy", password: "Deploy@2026" }), // secretshield:ignore
    });
    const loginBody = await finalLogin.text();
    const setCookie = finalLogin.headers.get("set-cookie") || "";
    const bruteSucceeded = finalLogin.status === 200;
    const cookieWeak = bruteSucceeded && !/httponly/i.test(setCookie);
    stages.push({
      stage: "Stage 3A — Brute-Force & Session Hijacking",
      killChain: "Credential Access (CEH Bài 3 & 4)",
      mitre: "T1110.001 / T1539",
      defenseLayer: "Rate Limiting / Fail2Ban & Cookie Flags",
      attackSucceeded: bruteSucceeded || cookieWeak,
      evidence: bruteSucceeded
        ? `Đăng nhập thành công sau 5 lần thử sai (HTTP 200) | Cookie: ${setCookie}`
        : `Bị chặn ở lần thử thứ 6 (HTTP ${finalLogin.status} Too Many Requests — Account/IP locked)`,
      httpTrace: { request: "POST /login (6 attempts)", status: finalLogin.status, bodyPreview: `Set-Cookie: ${setCookie || "(none)"}\nBody: ${loginBody.slice(0, 120)}` },
      countermeasure: "Bật Fail2Ban / Account Lockout sau 5 lần sai, tắt SSH password và gắn cờ HttpOnly + SameSite=Strict.",
    });

    // STAGE 3B: Security Headers & Clickjacking Audit
    const xfo = rootRes.headers.get("x-frame-options") || "(missing)";
    const xcto = rootRes.headers.get("x-content-type-options") || "(missing)";
    const headersMissing = xfo === "(missing)" || xcto === "(missing)";
    stages.push({
      stage: "Stage 3B — Security Headers & Clickjacking",
      killChain: "Defense Evasion / Client Attack (CEH Bài 4)",
      mitre: "T1189",
      defenseLayer: "HTTP Security Headers Hardening",
      attackSucceeded: headersMissing,
      evidence: `X-Frame-Options: ${xfo} | X-Content-Type-Options: ${xcto}`,
      httpTrace: { request: "GET /", status: rootRes.status, bodyPreview: `X-Frame-Options=${xfo}\nX-Content-Type-Options=${xcto}\nServer=${serverBanner}` },
      countermeasure: "Bật X-Frame-Options: DENY, X-Content-Type-Options: nosniff và Referrer-Policy: no-referrer.",
    });

    // STAGE 3C: JWT alg:none Privilege Escalation
    const b64u = (obj) => Buffer.from(JSON.stringify(obj)).toString("base64url");
    const forgedJwt = `${b64u({ alg: "none", typ: "JWT" })}.${b64u({ user: "attacker", role: "admin" })}.`;
    const jwtRes = await fetch(`${url}/api/admin`, {
      headers: { Authorization: `Bearer ${forgedJwt}` },
    });
    const jwtBody = await jwtRes.text();
    const jwtEscalated = jwtRes.status === 200 && jwtBody.includes("ADMIN_PRIVILEGE_ESCALATED");
    stages.push({
      stage: "Stage 3C — JWT 'alg: none' Privilege Escalation",
      killChain: "Privilege Escalation (Modern AppSec)",
      mitre: "T1078",
      defenseLayer: "Cryptographic JWT Algorithm Pinning (HS256)",
      attackSucceeded: jwtEscalated,
      evidence: `GET /api/admin (Bearer alg:none) -> HTTP ${jwtRes.status} (${jwtEscalated ? "Leo thang quyền Admin không cần chữ ký!" : "Bị từ chối 401 — bắt buộc chữ ký HMAC-SHA256"})`,
      httpTrace: { request: "GET /api/admin (Authorization: Bearer eyJhbGciOiJub25lIn0...)", status: jwtRes.status, bodyPreview: jwtBody.slice(0, 160) },
      countermeasure: "Khóa cứng whitelist thuật toán ký (algorithms: ['HS256'/'RS256']), tuyệt đối từ chối 'alg: none'.",
    });

    // STAGE 4A: Persistence — Webshell Upload + GuardFolder SHA-256 FIM Verification (CEH Lecture 3)
    const uploadRes = await fetch(`${url}/upload`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ filename: "shell.php", content: "<?php /* synthetic webshell marker */ ?>" }),
    });
    const uploadBody = await uploadRes.text();
    const afterHashes = hashDirectory(webroot);
    const fimDiff = diffHashes(baselineHashes, afterHashes);
    const webshellDropped = uploadRes.status === 201 && fimDiff.added.includes("shell.php");
    stages.push({
      stage: "Stage 4A — Persistence (Webshell Upload + FIM)",
      killChain: "Installation / Persistence (CEH Bài 3)",
      mitre: "T1505.003",
      defenseLayer: "Upload Allowlist + File Integrity Monitoring",
      attackSucceeded: webshellDropped,
      evidence: webshellDropped
        ? `Upload shell.php thành công (HTTP 201) -> FIM phát hiện ADDED: ${fimDiff.added.join(", ")}`
        : `Upload shell.php bị chặn (HTTP ${uploadRes.status}) -> FIM xác nhận webroot nguyên vẹn (0 thay đổi)`,
      httpTrace: { request: "POST /upload (filename=shell.php)", status: uploadRes.status, bodyPreview: uploadBody.slice(0, 140) },
      countermeasure: "Chỉ cho phép đuôi tệp an toàn (.png/.jpg/.txt), tắt thực thi script trong thư mục upload và bật GuardFolder FIM.",
    });

    // STAGE 4B: Cloud Metadata SSRF Credential Theft (169.254.169.254)
    const ssrfUrl = "http://169.254.169.254/latest/meta-data/iam/security-credentials/prod-role";
    const ssrfPath = `/api/webhook-preview?url=${encodeURIComponent(ssrfUrl)}`;
    const ssrfRes = await fetch(`${url}${ssrfPath}`);
    const ssrfBody = await ssrfRes.text();
    const ssrfLeaked = ssrfRes.status === 200 && ssrfBody.includes("AccessKeyId");
    stages.push({
      stage: "Stage 4B — Cloud Metadata SSRF (169.254.169.254)",
      killChain: "Credential Access / Cloud Pivot",
      mitre: "T1552.005",
      defenseLayer: "SSRF Private/Link-Local IP Blacklist & IMDSv2",
      attackSucceeded: ssrfLeaked,
      evidence: `GET /api/webhook-preview?url=169.254.169.254 -> HTTP ${ssrfRes.status} (${ssrfLeaked ? "Đánh cắp IAM Temporary Role Key!" : "Bị chặn 403 — từ chối dải link-local 169.254.0.0/16"})`,
      httpTrace: { request: `GET ${ssrfPath}`, status: ssrfRes.status, bodyPreview: ssrfBody.slice(0, 160) },
      countermeasure: "Chặn toàn bộ IP nội bộ/link-local (169.254.0.0/16, RFC1918) trước khi gọi outbound HTTP và bắt buộc AWS IMDSv2.",
    });

    // STAGE 5: Blue Team SIEM Detection via SentinelLog
    const { accessLogs, authLogs } = target.getLogs();
    const combinedLogs = [...accessLogs, ...authLogs].join("\n");
    const analyzeLogs = loadSentinelAnalyzer();
    const siemReport = analyzeLogs(combinedLogs);

    const exploitedCount = stages.filter((s) => s.attackSucceeded).length;
    const blockedCount = stages.length - exploitedCount;

    return {
      mode,
      executedAt: new Date().toISOString(),
      summary: {
        totalAttacks: stages.length,
        exploitedCount,
        blockedCount,
        defenseEffectiveness: Math.round((blockedCount / stages.length) * 100),
        siemAlertsCount: siemReport.alerts.length,
        fimChanges: fimDiff,
      },
      stages,
      siem: {
        parsedLines: siemReport.meta.parsedLines,
        counts: siemReport.counts,
        topAlerts: siemReport.alerts,
      },
      rawLogs: combinedLogs,
    };
  } finally {
    await target.stop();
    await fsp.rm(tempRoot, { recursive: true, force: true });
  }
}

async function runFullComparison() {
  const before = await runScenario("vulnerable");
  const after = await runScenario("hardened");
  return {
    generatedAt: new Date().toISOString(),
    before,
    after,
  };
}

function renderReportHtml(comp) {
  const esc = (s) => String(s || "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const rows = comp.before.stages
    .map((b, idx) => {
      const a = comp.after.stages[idx];
      return `<tr>
        <td><strong>${esc(b.stage)}</strong><br><small>${esc(b.killChain)} · ${esc(b.mitre)}</small></td>
        <td>${b.attackSucceeded ? '<strong style="color:#b91c1c">EXPLOITED</strong>' : '<strong style="color:#15803d">BLOCKED</strong>'}<br><small>${esc(b.evidence)}</small></td>
        <td>${a.attackSucceeded ? '<strong style="color:#b91c1c">EXPLOITED</strong>' : '<strong style="color:#15803d">BLOCKED</strong>'}<br><small>${esc(a.evidence)}</small></td>
        <td>${esc(b.defenseLayer)}<br><small>${esc(b.countermeasure)}</small></td>
      </tr>`;
    })
    .join("");

  return `<!doctype html><html lang="vi"><head><meta charset="utf-8"><title>RedBlue-Lab — Before vs After Defense Report</title>
<style>body{font-family:Segoe UI,Arial,sans-serif;max-width:1120px;margin:24px auto;padding:0 16px;color:#0f172a}
table{width:100%;border-collapse:collapse;font-size:13px;margin-top:16px}th,td{border:1px solid #cbd5e1;padding:9px;vertical-align:top;text-align:left}th{background:#0f172a;color:#fff}
.kpi{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin:16px 0}.box{border:1px solid #cbd5e1;padding:12px;border-radius:6px}</style></head><body>
<h1>RedBlue-Lab — Báo Cáo Thực Nghiệm Red Team vs Blue Team (Before &amp; After)</h1>
<p>Thời điểm chạy: ${esc(comp.generatedAt)} | Chuẩn đối chiếu: Cyber Kill Chain · CEH · MITRE ATT&amp;CK · Defense-in-Depth</p>
<div class="kpi">
  <div class="box"><small>Trước phòng thủ (Vulnerable)</small><br><strong style="font-size:20px;color:#b91c1c">${comp.before.summary.exploitedCount}/${comp.before.summary.totalAttacks} bị khai thác</strong></div>
  <div class="box"><small>Sau phòng thủ (Hardened)</small><br><strong style="font-size:20px;color:#15803d">${comp.after.summary.blockedCount}/${comp.after.summary.totalAttacks} bị chặn (${comp.after.summary.defenseEffectiveness}%)</strong></div>
  <div class="box"><small>Cảnh báo SIEM (SentinelLog)</small><br><strong style="font-size:20px">${comp.before.summary.siemAlertsCount} alerts</strong></div>
  <div class="box"><small>FIM (GuardFolder SHA-256)</small><br><strong style="font-size:20px">Before: +${comp.before.summary.fimChanges.added.length} | After: 0</strong></div>
</div>
<table><thead><tr><th>Giai đoạn / MITRE</th><th>Trước phòng thủ (Vulnerable)</th><th>Sau phòng thủ (Hardened)</th><th>Lớp phòng thủ &amp; Biện pháp</th></tr></thead><tbody>${rows}</tbody></table>
</body></html>`;
}

function renderNavigatorLayer(comp) {
  const techniques = [];
  const seen = new Set();
  for (let i = 0; i < comp.before.stages.length; i++) {
    const b = comp.before.stages[i];
    const a = comp.after.stages[i];
    for (const rawId of String(b.mitre).split("/")) {
      const tid = rawId.trim();
      if (!/^T\d{4}/.test(tid) || seen.has(tid)) continue;
      seen.add(tid);
      const mitigated = !a.attackSucceeded;
      techniques.push({
        techniqueID: tid,
        score: mitigated ? 100 : 0,
        color: mitigated ? "#22c55e" : "#ef4444",
        comment: `${b.stage} -> Before: ${b.attackSucceeded ? "EXPLOITED" : "BLOCKED"}, After: ${a.attackSucceeded ? "EXPLOITED" : "BLOCKED"}`,
        enabled: true,
      });
    }
  }
  return {
    name: "RedBlue-Lab Defense-in-Depth Coverage (11 Stages)",
    versions: { attack: "14", navigator: "4.9.1", layer: "4.5" },
    domain: "enterprise-attack",
    description: `RedBlue-Lab Before vs After Hardening Validation (${comp.generatedAt})`,
    techniques,
  };
}

module.exports = { runScenario, runFullComparison, renderReportHtml, renderNavigatorLayer };
