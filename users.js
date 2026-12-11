// User accounts for the Transactions site.
// Each user: { username, passHash, method ("app" | "sms"), totpSecret, gmail, phone, approved,
//              google: { refresh (encrypted), email }, created }.
// New sign-ups start with approved: false; an admin approves them after adding their Gmail as a
// test user in Google Cloud (otherwise Google blocks their "Connect Gmail").
// Admins: ADMIN_USERS (comma-separated), default = AUTH_USER.
//
// Storage:
//  - locally: data/users.json (git- and Vercel-ignored)
//  - on Vercel (a Blob store is connected): private blobs users/<time>-<random>.json. Every save
//    writes a new snapshot of the whole list and the newest one wins. Unique names mean a read
//    never gets a stale cached copy. Old snapshots beyond KEEP are deleted.
// Seeding when storage is empty: USERS_SEED (base64 of a users.json), else the first account
// from AUTH_USER / AUTH_PASS_HASH / TOTP_SECRET / SMS_TO.
"use strict";
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const FILE = path.join(__dirname, "data", "users.json");
const PREFIX = "users/";
const KEEP = 30;
const useBlob = () => Boolean(process.env.BLOB_STORE_ID || process.env.BLOB_READ_WRITE_TOKEN);

let fileCache = null; // local only: the file is ours alone, so it can stay in memory

function seed() {
  const e = process.env;
  if (e.USERS_SEED) {
    try { const db = JSON.parse(Buffer.from(e.USERS_SEED, "base64").toString("utf8")); if (db && db.users) return db; } catch {}
  }
  const db = { users: {} };
  const name = (e.AUTH_USER || "").trim().toLowerCase();
  if (name && e.AUTH_PASS_HASH && e.TOTP_SECRET) {
    db.users[name] = { username: name, passHash: e.AUTH_PASS_HASH, totpSecret: e.TOTP_SECRET,
      gmail: null, phone: e.SMS_TO || null, google: null, created: new Date().toISOString() };
  }
  return db;
}

async function blobLatest() {
  const { list } = require("@vercel/blob");
  const all = [];
  let cursor;
  do {
    const r = await list({ prefix: PREFIX, cursor, limit: 1000 });
    all.push(...r.blobs.map((b) => b.pathname));
    cursor = r.hasMore ? r.cursor : undefined;
  } while (cursor);
  all.sort();
  return all;
}

async function load() {
  if (!useBlob()) {
    if (fileCache) return fileCache;
    try { fileCache = JSON.parse(fs.readFileSync(FILE, "utf8")); }
    catch { fileCache = seed(); if (Object.keys(fileCache.users).length) await save(fileCache); }
    return fileCache;
  }
  const names = await blobLatest();
  if (!names.length) {
    const db = seed();
    if (Object.keys(db.users).length) await save(db);
    return db;
  }
  const { get } = require("@vercel/blob");
  const r = await get(names[names.length - 1], { access: "private" });
  if (!r || r.statusCode !== 200) throw new Error("Could not read the user list.");
  return JSON.parse(await new Response(r.stream).text());
}

async function save(db) {
  if (!useBlob()) {
    fileCache = db;
    fs.mkdirSync(path.dirname(FILE), { recursive: true });
    const tmp = FILE + ".tmp";
    fs.writeFileSync(tmp, JSON.stringify(db, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, FILE);
    return;
  }
  const { put, del } = require("@vercel/blob");
  const name = `${PREFIX}${String(Date.now()).padStart(15, "0")}-${crypto.randomBytes(4).toString("hex")}.json`;
  await put(name, JSON.stringify(db), { access: "private", addRandomSuffix: false, contentType: "application/json" });
  try {
    const names = await blobLatest();
    const old = names.slice(0, Math.max(0, names.length - KEEP));
    if (old.length) await del(old);
  } catch {} // tidying is best-effort
}

const norm = (u) => String(u || "").trim().toLowerCase();
async function get(username) { return (await load()).users[norm(username)] || null; }
async function create(user) {
  const db = await load(), key = norm(user.username);
  if (db.users[key]) return false;
  db.users[key] = { ...user, username: key, google: null, created: new Date().toISOString() };
  await save(db);
  return true;
}
async function remove(username) {
  const db = await load(), key = norm(username);
  if (!db.users[key]) return false;
  delete db.users[key];
  await save(db);
  return true;
}
async function list() { return Object.values((await load()).users); }
async function update(username, changes) {
  const db = await load(), u = db.users[norm(username)];
  if (!u) return null;
  Object.assign(u, changes);
  await save(db);
  return u;
}
const isAdmin = (u) => !!u && (process.env.ADMIN_USERS || process.env.AUTH_USER || "")
  .split(",").map(norm).filter(Boolean).includes(u.username);
// Records from before approvals existed have no "approved" field: treat them as approved.
const isApproved = (u) => !!u && (u.approved !== false || isAdmin(u));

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
