"use strict";

const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const { runFullComparison, renderReportHtml } = require("./redblue-engine");

const HOST = "127.0.0.1";
const PORT = Number(process.env.PORT || 4104);
let lastComparison = null;

function sendJson(res, status, data) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(data));
}

const server = http.createServer(async (req, res) => {
  try {
    const u = new URL(req.url, `http://${HOST}:${PORT}`);
    if (req.method === "GET" && u.pathname === "/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return res.end(fs.readFileSync(path.join(__dirname, "index.html"), "utf8"));
    }
    if (req.method === "POST" && u.pathname === "/api/run") {
      lastComparison = await runFullComparison();
      return sendJson(res, 200, lastComparison);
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

if (require.main === module) {
  server.listen(PORT, HOST, () => console.log(`RedBlue-Lab running at http://${HOST}:${PORT}`));
}

module.exports = { server };
