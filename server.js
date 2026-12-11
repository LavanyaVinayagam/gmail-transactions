// Request handler for the Transactions site, shared by the local server (serve.js) and
// the Vercel function (api/handler.js). Pages and app files are served only to signed-in users.
"use strict";
const fs = require("fs");
const path = require("path");
const auth = require("./auth");
const google = require("./google");
const admin = require("./admin");
const users = require("./users");

const ROOT = __dirname;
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
async function sendFile(res, file) {
  let data;
  try { data = await fs.promises.readFile(path.join(ROOT, file)); } catch { return send(res, 404, "Not found"); }
  send(res, 200, data, { "Content-Type": TYPES[path.extname(file)] || "application/octet-stream" });
}
function readJson(req) {
  // On Vercel the body is already parsed into req.body; locally it is read from the stream.
  if ("body" in req) {
    const b = req.body;
    if (b && typeof b === "object" && !Buffer.isBuffer(b)) return Promise.resolve(b);
    try { return Promise.resolve(JSON.parse(String(b || "{}"))); } catch { return Promise.resolve({}); }
  }
  return new Promise((resolve) => {
    let s = "";
    req.on("data", (d) => { s += d; if (s.length > 10_000) req.destroy(); });
    req.on("end", () => { try { resolve(JSON.parse(s || "{}")); } catch { resolve({}); } });
  });
}
const clientKey = (req) =>
  String(req.headers["x-forwarded-for"] || "").split(",")[0].trim() || (req.socket && req.socket.remoteAddress) || "local";

async function handleRequest(req, res, pathname) {
  let p = pathname;
  const cookie = req.headers.cookie;

  // ---- auth + Gmail API ----
  const api = /^\/api\/(auth|gmail|admin)\/(options|login|verify|sms|logout|signup|signup-verify|status|connect|token|disconnect|list|approve|revoke|delete)$/.exec(p);
  if (api) {
    if (req.method !== "POST") return send(res, 405, "Method not allowed");
    // Only accept same-origin requests (blocks cross-site form posts).
    const origin = req.headers.origin;
    if (origin && origin !== `http://${req.headers.host}` && origin !== `https://${req.headers.host}`) return send(res, 403, "Forbidden");
    try {
      const input = await readJson(req);
      const r = api[1] === "auth" ? await auth.handle(api[2], input, clientKey(req))
        : await (api[1] === "gmail" ? google : admin).handle(api[2], input, await auth.sessionUser(cookie));
      const headers = { "Content-Type": "application/json" };
      if (r.cookie) headers["Set-Cookie"] = auth.cookieHeader(r.cookie, req.headers["x-forwarded-proto"] === "https");
      return send(res, r.status, JSON.stringify(r.body), headers);
    } catch (e) {
      console.error(e);
      return send(res, 500, JSON.stringify({ error: e.message.startsWith("Login is not configured") ? e.message : "Server error." }),
        { "Content-Type": "application/json" });
    }
  }

  // ---- pages ----
  if (p === "/login") {
    if (await auth.isSignedIn(cookie)) return send(res, 302, "", { Location: "/" });
    return sendFile(res, "login.html");
  }
  if (p === "/admin") {
    const me = await users.get(await auth.sessionUser(cookie));
    if (!me) return send(res, 302, "", { Location: "/login" });
    if (!users.isAdmin(me)) return send(res, 302, "", { Location: "/" });
    return sendFile(res, "admin.html");
  }
  if (p === "/") p = "/index.html";
  if (!PRIVATE.has(p)) return send(res, 404, "Not found");
  if (!(await auth.isSignedIn(cookie))) {
    return p === "/index.html" ? send(res, 302, "", { Location: "/login" }) : send(res, 401, "Sign in first");
  }
  return sendFile(res, p);
}

module.exports = { handleRequest };
