// One-time login setup. Writes .env (git- and Vercel-ignored) with:
//   AUTH_USER, AUTH_PASS_HASH (scrypt hash, never the plain password), TOTP_SECRET, SESSION_SECRET
// and prints the otpauth:// link to add to an authenticator app (8-digit codes).
//
// Usage (PowerShell):  $env:SETUP_USER="lava"; $env:SETUP_PASS="..."; node setup-auth.js
// Re-running replaces the login settings and the authenticator secret (re-scan the QR afterwards).
// SMS settings already in .env (TWILIO_*, SMS_TO) are kept.
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { hashPassword, base32Encode } = require("./auth");

const user = (process.env.SETUP_USER || "").trim();
const pass = process.env.SETUP_PASS || "";
if (!user || pass.length < 8) {
  console.error("Set SETUP_USER and SETUP_PASS (at least 8 characters) first.");
  process.exit(1);
}

const envFile = path.join(__dirname, ".env");
const keep = fs.existsSync(envFile)
  ? fs.readFileSync(envFile, "utf8").split(/\r?\n/).filter((l) => /^\s*(TWILIO_|SMS_TO|SESSION_HOURS|GOOGLE_)/.test(l))
  : [];
const secret = base32Encode(crypto.randomBytes(20));
const lines = [
  "# Login settings for serve.js. Keep private; never commit or deploy this file.",
  `AUTH_USER=${user}`,
  `AUTH_PASS_HASH=${hashPassword(pass)}`,
  `TOTP_SECRET=${secret}`,
  `SESSION_SECRET=${crypto.randomBytes(32).toString("base64url")}`,
  ...keep,
  "",
];
fs.writeFileSync(envFile, lines.join("\n"), { mode: 0o600 });

const label = encodeURIComponent(`Transactions:${user}`);
const uri = `otpauth://totp/${label}?secret=${secret}&issuer=Transactions&algorithm=SHA1&digits=8&period=30`;
fs.writeFileSync(path.join(__dirname, ".auth-setup.txt"), uri + "\n", { mode: 0o600 });
console.log("Wrote .env and .auth-setup.txt (authenticator link). Add it to your app, then delete .auth-setup.txt.");
