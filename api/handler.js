// Vercel entry point: every request that is not a file in public/ is rewritten here
// (vercel.json) with the original path in ?__p=, and handled exactly as serve.js does locally.
const { handleRequest } = require("../server");

module.exports = async (req, res) => {
  const url = new URL(req.url, "http://x");
  // The rewrite always adds __p; it is empty for the site root.
  let pathname = url.searchParams.has("__p") ? url.searchParams.get("__p") || "/" : url.pathname;
  try { pathname = decodeURIComponent(pathname); } catch { res.statusCode = 400; return res.end("Bad request"); }
  if (!pathname.startsWith("/")) pathname = "/" + pathname;
  try {
    await handleRequest(req, res, pathname);
  } catch (e) {
    console.error(e);
    if (!res.headersSent) { res.statusCode = 500; res.end("Server error"); }
  }
};
