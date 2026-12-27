"use strict";

const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const { spawn } = require("node:child_process");
const { runFullComparison, renderReportHtml, renderNavigatorLayer } = require("./redblue-engine");

const HOST = "127.0.0.1";
const PORT = Number(process.env.PORT || 4104);
let lastComparison = null;

function setSecurityHeaders(res) {
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
}

function sendJson(res, status, data) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(data));
}

function isLocalOrigin(req, host) {
  const origin = req.headers.origin;
  return !origin || origin === `http://${host}`;
}

const server = http.createServer(async (req, res) => {
  setSecurityHeaders(res);
  const host = req.headers.host || "";
  if (!/^127\.0\.0\.1:\d+$/.test(host)) {
    return sendJson(res, 403, { error: "Local loopback access only" });
  }
  if (req.method === "POST" && !isLocalOrigin(req, host)) {
    return sendJson(res, 403, { error: "Cross-origin POST blocked" });
  }

  try {
    const u = new URL(req.url, `http://${host}`);
    if (req.method === "GET" && u.pathname === "/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return res.end(fs.readFileSync(path.join(__dirname, "index.html"), "utf8"));
    }
    if (req.method === "POST" && u.pathname === "/api/run") {
      lastComparison = await runFullComparison();
      return sendJson(res, 200, lastComparison);
    }
    if (req.method === "GET" && u.pathname === "/api/export-navigator") {
      if (!lastComparison) lastComparison = await runFullComparison();
      res.writeHead(200, {
        "Content-Type": "application/json; charset=utf-8",
        "Content-Disposition": 'attachment; filename="RedBlue-MITRE-Navigator.json"',
      });
      return res.end(JSON.stringify(renderNavigatorLayer(lastComparison), null, 2));
    }
    if (req.method === "GET" && u.pathname === "/api/export-html") {
      if (!lastComparison) lastComparison = await runFullComparison();
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Disposition": 'attachment; filename="RedBlue-Lab-Report.html"',
      });
      return res.end(renderReportHtml(lastComparison));
    }
    sendJson(res, 404, { error: "Not found" });
  } catch (err) {
    sendJson(res, 500, { error: err.message });
  }
});

function openBrowser(url) {
  if (process.platform === "win32") {
    const child = spawn("powershell.exe", ["-NoProfile", "-Command", `Start-Process -FilePath '${url}'`], { detached: true, stdio: "ignore", windowsHide: true });
    child.on("error", () => {});
    child.unref();
  }
}

if (require.main === module) {
  const url = `http://${HOST}:${PORT}`;
  server.on("error", (err) => {
    if (err.code === "EADDRINUSE") {
      console.log(`RedBlue-Lab is already running at ${url}`);
      if (process.argv.includes("--open")) openBrowser(url);
      process.exit(0);
    }
    throw err;
  });
  server.listen(PORT, HOST, () => {
    console.log(`RedBlue-Lab running at ${url}`);
    if (process.argv.includes("--open")) openBrowser(url);
  });
}

module.exports = { server };
