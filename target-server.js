"use strict";

const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");

const SERVER_JWT_SECRET = crypto.randomBytes(32).toString("hex");

/**
 * Local loopback-only (127.0.0.1) DMZ Target Sandbox for Red Team / Blue Team experiments.
 * Supports two modes:
 *   - "vulnerable": intentionally misconfigured (Lectures 2-4 CEH attack surface)
 *   - "hardened":   Defense-in-Depth countermeasures enabled
 */

const MOCK_USERS = [
  { id: 1, name: "admin", role: "superadmin" },
  { id: 2, name: "staff01", role: "employee" },
];

const MOCK_PRODUCTS = [
  { id: 1, name: "Cisco Catalyst 2960", price: 450 },
  { id: 2, name: "Cisco ISR 2911", price: 820 },
];

function escapeHtml(s) {
  return String(s || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function nginxTimestamp() {
  return "27/Dec/2026:19:30:00 +0700";
}

function syslogTimestamp() {
  return "Dec 27 19:30:05";
}

function createTargetServer({ mode = "vulnerable", webrootDir }) {
  const isHardened = mode === "hardened";
  const accessLogs = [];
  const authLogs = [];
  const failedAttempts = new Map();

  fs.mkdirSync(webrootDir, { recursive: true });
  fs.writeFileSync(path.join(webrootDir, "index.html"), "<h1>congty.ute DMZ Portal</h1>\n", "utf8");

  function logAccess(ip, method, rawUrl, status, bytes, ua) {
    accessLogs.push(`${ip} - - [${nginxTimestamp()}] "${method} ${rawUrl} HTTP/1.1" ${status} ${bytes} "-" "${ua || "Mozilla/5.0"}"`);
  }

  function applyHeaders(res) {
    if (isHardened) {
      res.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self'");
      res.setHeader("X-Frame-Options", "DENY");
      res.setHeader("X-Content-Type-Options", "nosniff");
      res.setHeader("Referrer-Policy", "no-referrer");
    } else {
      res.setHeader("Server", "Apache/2.4.49 (Ubuntu) OpenSSL/1.1.1k");
      res.setHeader("X-Powered-By", "PHP/7.4.3");
    }
  }

  function readBody(req) {
    return new Promise((resolve) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    });
  }

  const server = http.createServer(async (req, res) => {
    try {
      applyHeaders(res);
      const ip = "198.51.100.42";
      const ua = req.headers["user-agent"] || "Mozilla/5.0";
      const u = new URL(req.url, "http://127.0.0.1");

      const send = (status, body, contentType = "text/plain; charset=utf-8") => {
        const buf = Buffer.from(String(body), "utf8");
        res.writeHead(status, { "Content-Type": contentType, "Content-Length": buf.length });
        res.end(buf);
        logAccess(ip, req.method, req.url, status, buf.length, ua);
      };

    // 1. Root page
    if (req.method === "GET" && u.pathname === "/") {
      return send(200, "<h1>congty.ute DMZ Web Server</h1>", "text/html; charset=utf-8");
    }

    // 2. Sensitive file exposure (/.env)
    if (req.method === "GET" && u.pathname === "/.env") {
      if (isHardened) return send(403, "Forbidden: dotfiles blocked by reverse proxy");
      return send(200, "DB_HOST=192.168.40.10\nDB_PASS=DemoLabOnly_NotReal\nJWT_SECRET=DemoSecret12345\n");
    }

    // 3. Product lookup (SQL Injection surface)
    if (req.method === "GET" && u.pathname === "/api/products") {
      const idParam = u.searchParams.get("id") || "";
      if (isHardened) {
        if (!/^\d+$/.test(idParam)) return send(400, JSON.stringify({ error: "Invalid numeric id (SQLi blocked)" }), "application/json");
        const found = MOCK_PRODUCTS.filter((p) => p.id === Number(idParam));
        return send(200, JSON.stringify({ products: found }), "application/json");
      }
      if (/('|\bunion\b|\bor\b\s+1\s*=\s*1)/i.test(idParam)) {
        return send(200, JSON.stringify({ products: MOCK_PRODUCTS, leakedUsers: MOCK_USERS }), "application/json");
      }
      const found = MOCK_PRODUCTS.filter((p) => String(p.id) === idParam);
      return send(200, JSON.stringify({ products: found }), "application/json");
    }

    // 4. File download (Path Traversal / LFI surface)
    if (req.method === "GET" && u.pathname === "/download") {
      const file = u.searchParams.get("file") || "";
      if (isHardened) {
        if (!/^[a-zA-Z0-9_-]+\.txt$/.test(file)) return send(403, "Forbidden: invalid filename (LFI blocked)");
        return send(200, `Safe file content: ${file}`);
      }
      if (file.includes("..") || file.includes("/etc/passwd")) {
        return send(200, "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n");
      }
      return send(404, "Not found");
    }

    // 5. Reflected comment (XSS surface)
    if (req.method === "GET" && u.pathname === "/comment") {
      const text = u.searchParams.get("text") || "";
      if (isHardened) return send(200, `<p>Comment: ${escapeHtml(text)}</p>`, "text/html; charset=utf-8");
      return send(200, `<p>Comment: ${text}</p>`, "text/html; charset=utf-8");
    }

    // 5B. OS Command Injection surface (/api/ping)
    if (req.method === "GET" && u.pathname === "/api/ping") {
      const host = u.searchParams.get("host") || "";
      if (isHardened) {
        if (!/^[a-zA-Z0-9.-]{1,64}$/.test(host)) {
          return send(400, JSON.stringify({ error: "Invalid hostname (Command Injection blocked)" }), "application/json");
        }
        return send(200, JSON.stringify({ output: `PING ${host}: 1 packet transmitted, 1 received` }), "application/json");
      }
      if (/[;|&`]|\$\(/.test(host)) {
        return send(200, JSON.stringify({ output: "PING 127.0.0.1 OK\nuid=33(www-data) gid=33(www-data) groups=33(www-data)" }), "application/json");
      }
      return send(200, JSON.stringify({ output: `PING ${host}: 1 packet transmitted, 1 received` }), "application/json");
    }

    // 6. Auth endpoint (Brute-force + Session Hijacking cookie surface)
    if (req.method === "POST" && u.pathname === "/login") {
      const body = JSON.parse((await readBody(req)) || "{}");
      const user = String(body.username || "unknown");
      const pass = String(body.password || "");
      const fails = failedAttempts.get(ip) || 0;

      if (isHardened && fails >= 5) {
        authLogs.push(`${syslogTimestamp()} web-dmz sshd[4200]: Connection blocked by Fail2Ban for ${user} from ${ip} port 54000 ssh2`);
        return send(429, JSON.stringify({ error: "Too many failed attempts (Account/IP locked)" }), "application/json");
      }

      if (user === "deploy" && pass === "Deploy@2026") {
        authLogs.push(`${syslogTimestamp()} web-dmz sshd[4200]: Accepted password for ${user} from ${ip} port 54010 ssh2`);
        const cookie = isHardened
          ? "sid=sess_98f1a2; HttpOnly; SameSite=Strict; Path=/"
          : "sid=sess_98f1a2; Path=/";
        res.setHeader("Set-Cookie", cookie);
        return send(200, JSON.stringify({ ok: true, user }), "application/json");
      }

      failedAttempts.set(ip, fails + 1);
      authLogs.push(`${syslogTimestamp()} web-dmz sshd[4200]: Failed password for ${user} from ${ip} port ${54000 + fails} ssh2`);
      return send(401, JSON.stringify({ ok: false, error: "Invalid credentials" }), "application/json");
    }

    // 7. File upload (Persistence / Webshell surface)
    if (req.method === "POST" && u.pathname === "/upload") {
      const body = JSON.parse((await readBody(req)) || "{}");
      const filename = path.basename(String(body.filename || "file.txt"));
      const content = String(body.content || "");
      const ext = path.extname(filename).toLowerCase();

      if (isHardened && ![".txt", ".png", ".jpg"].includes(ext)) {
        return send(403, JSON.stringify({ error: "Forbidden file extension (Webshell upload blocked)" }), "application/json");
      }
      fs.writeFileSync(path.join(webrootDir, filename), content, "utf8");
      return send(201, JSON.stringify({ uploaded: filename }), "application/json");
    }

    // 8. Admin API protected by JWT (JWT alg:none privilege escalation surface)
    if (req.method === "GET" && u.pathname === "/api/admin") {
      const auth = String(req.headers.authorization || "");
      const token = auth.startsWith("Bearer ") ? auth.slice(7).trim() : "";
      const parts = token.split(".");
      if (parts.length !== 3) return send(401, JSON.stringify({ error: "Missing JWT" }), "application/json");
      const header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
      const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));

      if (isHardened) {
        if (header.alg !== "HS256" || !parts[2]) {
          return send(401, JSON.stringify({ error: "Rejected insecure JWT algorithm (HS256 required)" }), "application/json");
        }
        const expectedSig = crypto.createHmac("sha256", SERVER_JWT_SECRET).update(`${parts[0]}.${parts[1]}`).digest("base64url");
        const a = Buffer.from(parts[2]);
        const b = Buffer.from(expectedSig);
        if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
          return send(401, JSON.stringify({ error: "Invalid JWT signature" }), "application/json");
        }
      } else {
        // Vulnerable: trusts alg === "none" without verifying signature
        if (String(header.alg).toLowerCase() !== "none" && !parts[2]) {
          return send(401, JSON.stringify({ error: "Unsigned token" }), "application/json");
        }
      }

      if (payload.role !== "admin") return send(403, JSON.stringify({ error: "Admin role required" }), "application/json");
      return send(200, JSON.stringify({ adminPanel: true, flag: "ADMIN_PRIVILEGE_ESCALATED", user: payload.user }), "application/json");
    }

    // 9. URL Preview endpoint (Cloud Metadata SSRF surface — 169.254.169.254)
    if (req.method === "GET" && u.pathname === "/api/webhook-preview") {
      const targetUrl = u.searchParams.get("url") || "";
      let parsedUrl;
      try { parsedUrl = new URL(targetUrl); }
      catch { return send(400, JSON.stringify({ error: "Invalid URL" }), "application/json"); }

      if (isHardened) {
        const host = parsedUrl.hostname.toLowerCase().replace(/^\[|\]$/g, "");
        const isPrivateOrMeta =
          parsedUrl.protocol !== "https:" ||
          host === "localhost" ||
          host === "0.0.0.0" ||
          host === "::1" ||
          host === "metadata.google.internal" ||
          /^(?:0x[0-9a-f]+|\d+)$/i.test(host) ||
          /^(?:fe80|fc00|fd[0-9a-f]{2}):/i.test(host) ||
          /^127\.|^10\.|^192\.168\.|^169\.254\.|^172\.(1[6-9]|2\d|3[01])\./.test(host);
        if (isPrivateOrMeta) {
          return send(403, JSON.stringify({ error: "SSRF Blocked: private/link-local metadata address denied" }), "application/json");
        }
        return send(200, JSON.stringify({ preview: "Safe HTTPS external preview" }), "application/json");
      }

      if (parsedUrl.hostname === "169.254.169.254") {
        return send(200, JSON.stringify({
          Code: "Success",
          AccessKeyId: "ASIADEMOcloudMETA001",
          SecretAccessKey: "DemoMetaSecretNotRealKey999",
          Token: "IQoJb3JpZ2luX2VjECQaCXVzLWVhc3QtMSJHMEUC...",
        }), "application/json");
      }
      return send(200, JSON.stringify({ preview: `Fetched ${parsedUrl.hostname}` }), "application/json");
    }

    return send(404, "Not Found");
    } catch (err) {
      if (!res.headersSent) {
        res.writeHead(400, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ error: "Malformed request", detail: err.message }));
      }
    }
  });

  return {
    server,
    getLogs() {
      return { accessLogs: [...accessLogs], authLogs: [...authLogs] };
    },
    start() {
      return new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(0, "127.0.0.1", () => {
          const { port } = server.address();
          resolve({ url: `http://127.0.0.1:${port}`, port });
        });
      });
    },
    stop() {
      return new Promise((resolve) => server.close(() => resolve()));
    },
  };
}

module.exports = { createTargetServer };
