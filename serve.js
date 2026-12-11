// Local server for the Transactions site, with login.
// Google sign-in does not work from file://, so run:  node serve.js   then open http://localhost:5500
// First time: node setup-auth.js   (creates .env with your login settings)
// On Vercel the same handler runs as api/handler.js (see vercel.json).
const http = require("http");
const fs = require("fs");
const path = require("path");

// Minimal .env loader (KEY=value lines; existing environment variables win).
try {
  for (const line of fs.readFileSync(path.join(__dirname, ".env"), "utf8").split(/\r?\n/)) {
    const m = /^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/.exec(line);
    if (m && !(m[1] in process.env)) process.env[m[1]] = m[2].replace(/^"(.*)"$/, "$1");
  }
} catch {}

const { handleRequest } = require("./server");
const PORT = Number(process.env.PORT) || 5500;

http
  .createServer((req, res) => {
    let pathname;
    try { pathname = decodeURIComponent(new URL(req.url, "http://x").pathname); }
    catch { res.writeHead(400); return res.end("Bad request"); }
    handleRequest(req, res, pathname).catch((e) => { console.error(e); if (!res.headersSent) { res.writeHead(500); res.end("Server error"); } });
  })
  .listen(PORT, () => console.log(`Transactions app running at http://localhost:${PORT}`));
