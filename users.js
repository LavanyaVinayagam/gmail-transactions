// User accounts for the Transactions site, kept in data/users.json (git- and Vercel-ignored).
// Each user: { username, passHash, method ("app" | "sms"), totpSecret, gmail, phone, approved,
//              google: { refresh (encrypted), email }, created }.
// New sign-ups start with approved: false; an admin approves them after adding their Gmail as a
// test user in Google Cloud (otherwise Google blocks their "Connect Gmail").
// Admins: ADMIN_USERS in .env (comma-separated), default = AUTH_USER.
// The first account can also come from .env (AUTH_USER / AUTH_PASS_HASH / TOTP_SECRET / SMS_TO);
// it is copied into the file the first time the server starts.
//
// Note for Vercel later: serverless functions cannot write files, so this module will need a
// database (e.g. Vercel KV / Upstash) behind the same get/put/create functions.
"use strict";
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const FILE = path.join(__dirname, "data", "users.json");
let cache = null;

function load() {
  if (cache) return cache;
  try { cache = JSON.parse(fs.readFileSync(FILE, "utf8")); } catch { cache = { users: {} }; }
  const e = process.env;
  const seed = (e.AUTH_USER || "").trim().toLowerCase();
  if (seed && e.AUTH_PASS_HASH && e.TOTP_SECRET && !cache.users[seed]) {
    cache.users[seed] = { username: seed, passHash: e.AUTH_PASS_HASH, totpSecret: e.TOTP_SECRET,
      gmail: null, phone: e.SMS_TO || null, google: null, created: new Date().toISOString() };
    save();
  }
  return cache;
}
function save() {
  fs.mkdirSync(path.dirname(FILE), { recursive: true });
  const tmp = FILE + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(cache, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, FILE);
}

const norm = (u) => String(u || "").trim().toLowerCase();
const get = (username) => load().users[norm(username)] || null;
function create(user) {
  const db = load(), key = norm(user.username);
  if (db.users[key]) return false;
  db.users[key] = { ...user, username: key, google: null, created: new Date().toISOString() };
  save();
  return true;
}
function remove(username) {
  const db = load(), key = norm(username);
  if (!db.users[key]) return false;
  delete db.users[key];
  save();
  return true;
}
const list = () => Object.values(load().users);
const isAdmin = (u) => !!u && (process.env.ADMIN_USERS || process.env.AUTH_USER || "")
  .split(",").map(norm).filter(Boolean).includes(u.username);
// Records from before approvals existed have no "approved" field: treat them as approved.
const isApproved = (u) => !!u && (u.approved !== false || isAdmin(u));
function update(username, changes) {
  const u = get(username);
  if (!u) return null;
  Object.assign(u, changes);
  save();
  return u;
}

// ---- encryption for stored Google refresh tokens (AES-256-GCM, key derived from SESSION_SECRET) ----
const key = () => crypto.createHmac("sha256", process.env.SESSION_SECRET || "").update("google-refresh-token").digest();
function seal(text) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", key(), iv);
  const ct = Buffer.concat([c.update(text, "utf8"), c.final()]);
  return ["v1", iv.toString("base64"), c.getAuthTag().toString("base64"), ct.toString("base64")].join(":");
}
function open(sealed) {
  const [v, iv, tag, ct] = String(sealed || "").split(":");
  if (v !== "v1") return null;
  try {
    const d = crypto.createDecipheriv("aes-256-gcm", key(), Buffer.from(iv, "base64"));
    d.setAuthTag(Buffer.from(tag, "base64"));
    return Buffer.concat([d.update(Buffer.from(ct, "base64")), d.final()]).toString("utf8");
  } catch { return null; }
}

module.exports = { get, create, update, remove, list, isAdmin, isApproved, norm, seal, open, FILE };
