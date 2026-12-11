// Local server for the Transactions site, with login.
// Google sign-in does not work from file://, so run:  node serve.js   then open http://localhost:5500
// First time: node setup-auth.js   (creates .env with your login settings)
const http = require("http");
const fs = require("fs");
const path = require("path");

const ROOT = __dirname;

// Minimal .env loader (KEY=value lines; existing environment variables win).
try {
  for (const line of fs.readFileSync(path.join(ROOT, ".env"), "utf8").split(/\r?\n/)) {
    const m = /^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/.exec(line);
    if (m && !(m[1] in process.env)) process.env[m[1]] = m[2].replace(/^"(.*)"$/, "$1");
  }
} catch {}

const auth = require("./auth");
const google = require("./google");
const admin = require("./admin");
const users = require("./users");
const PORT = Number(process.env.PORT) || 5500;
const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
};
// Files only a signed-in user may load.
const PRIVATE = new Set(["/index.html", "/app.js", "/config.js", "/styles.css"]);
const SECURITY_HEADERS = {
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Cache-Control": "no-store",
};

function send(res, status, body, headers = {}) {
  res.writeHead(status, { ...SECURITY_HEADERS, ...headers });
  res.end(body);
}
function sendFile(res, file) {
  fs.readFile(path.join(ROOT, file), (err, data) => {
    if (err) return send(res, 404, "Not found");
    send(res, 200, data, { "Content-Type": TYPES[path.extname(file)] || "application/octet-stream" });
  });
}
function readJson(req) {
  return new Promise((resolve) => {
    let s = "";
    req.on("data", (d) => { s += d; if (s.length > 10_000) req.destroy(); });
    req.on("end", () => { try { resolve(JSON.parse(s || "{}")); } catch { resolve({}); } });
  });
}

http
  .createServer(async (req, res) => {
    const url = new URL(req.url, "http://x");
    let p = decodeURIComponent(url.pathname);

    // ---- auth + Gmail API ----
    const api = /^\/api\/(auth|gmail|admin)\/(options|login|verify|sms|logout|signup|signup-verify|status|connect|token|disconnect|list|approve|revoke|delete)$/.exec(p);
    if (api) {
      if (req.method !== "POST") return send(res, 405, "Method not allowed");
      // Only accept same-origin requests (blocks cross-site form posts).
      const origin = req.headers.origin;
      if (origin && origin !== `http://${req.headers.host}` && origin !== `https://${req.headers.host}`) return send(res, 403, "Forbidden");
      try {
        const input = await readJson(req);
        const r = api[1] === "auth" ? await auth.handle(api[2], input, req.socket.remoteAddress || "local")
          : await (api[1] === "gmail" ? google : admin).handle(api[2], input, auth.sessionUser(req.headers.cookie));
        const headers = { "Content-Type": "application/json" };
        if (r.cookie) headers["Set-Cookie"] = auth.cookieHeader(r.cookie, req.headers["x-forwarded-proto"] === "https");
        return send(res, r.status, JSON.stringify(r.body), headers);
      } catch (e) {
        console.error(e.message);
        return send(res, 500, JSON.stringify({ error: e.message.startsWith("Login is not configured") ? e.message : "Server error." }),
          { "Content-Type": "application/json" });
      }
    }

    // ---- pages ----
    if (p === "/login") {
      if (auth.isSignedIn(req.headers.cookie)) return send(res, 302, "", { Location: "/" });
      return sendFile(res, "login.html");
    }
    if (p === "/admin") {
      const me = users.get(auth.sessionUser(req.headers.cookie));
      if (!me) return send(res, 302, "", { Location: "/login" });
      if (!users.isAdmin(me)) return send(res, 302, "", { Location: "/" });
      return sendFile(res, "admin.html");
    }
    if (p === "/") p = "/index.html";
    if (!PRIVATE.has(p)) return send(res, 404, "Not found");
    if (!auth.isSignedIn(req.headers.cookie)) {
      return p === "/index.html" ? send(res, 302, "", { Location: "/login" }) : send(res, 401, "Sign in first");
    }
    sendFile(res, p);
  })
  .listen(PORT, () => console.log(`Transactions app running at http://localhost:${PORT}`));
