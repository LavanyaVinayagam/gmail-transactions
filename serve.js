// Tiny zero-dependency static server. Google sign-in does not work from file://,
// so run:  node serve.js   then open http://localhost:5500
const http = require("http");
const fs = require("fs");
const path = require("path");

const PORT = Number(process.env.PORT) || 5500;
const ROOT = __dirname;
const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".json": "application/json",
};
const ALLOWED = new Set(["/index.html", "/app.js", "/config.js", "/styles.css"]);

http
  .createServer((req, res) => {
    let urlPath = decodeURIComponent(new URL(req.url, "http://x").pathname);
    if (urlPath === "/") urlPath = "/index.html";
    if (!ALLOWED.has(urlPath)) {
      res.writeHead(404).end("Not found");
      return;
    }
    const file = path.join(ROOT, urlPath);
    fs.readFile(file, (err, data) => {
      if (err) return res.writeHead(404).end("Not found");
      res.writeHead(200, {
        "Content-Type": TYPES[path.extname(file)] || "application/octet-stream",
        "Cache-Control": "no-store",
      });
      res.end(data);
    });
  })
  .listen(PORT, () => console.log(`Transactions app running at http://localhost:${PORT}`));
