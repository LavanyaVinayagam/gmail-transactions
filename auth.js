// Login for the Transactions site: username + password, then a second factor
// (authenticator-app code, or a code sent by SMS when an SMS provider is configured).
// Accounts live in users.js; sign-up creates a new one after the person proves their
// authenticator app works. Sessions are HMAC-signed tokens (no server-side session store).
//
// Configuration comes from environment variables (.env):
//   SESSION_SECRET, optional SESSION_HOURS (default 12),
//   optional first account: AUTH_USER, AUTH_PASS_HASH, TOTP_SECRET (copied into data/users.json),
//   optional SMS via Twilio: TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM (each user's own number is used)
"use strict";
const crypto = require("crypto");
const users = require("./users");

const PENDING_MIN = 5; // time allowed between password and code
const SMS_CODE_MIN = 5;
const MAX_FAILS = 5;
const LOCK_MIN = 15;

function cfg() {
  const e = process.env;
  if (!e.SESSION_SECRET) throw new Error("Login is not configured: missing SESSION_SECRET (run: node setup-auth.js)");
  return {
    secret: e.SESSION_SECRET,
    sessionHours: Number(e.SESSION_HOURS) || 12,
    sms: e.TWILIO_ACCOUNT_SID && e.TWILIO_AUTH_TOKEN && e.TWILIO_FROM
      ? { sid: e.TWILIO_ACCOUNT_SID, token: e.TWILIO_AUTH_TOKEN, from: e.TWILIO_FROM }
      : null,
  };
}

// ---------- password ----------
function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 32, { N: 16384, r: 8, p: 1 });
  return `scrypt$${salt.toString("base64")}$${hash.toString("base64")}`;
}
function checkPassword(password, stored) {
  const [kind, saltB64, hashB64] = String(stored).split("$");
  if (kind !== "scrypt" || !saltB64 || !hashB64) return false;
  const want = Buffer.from(hashB64, "base64");
  const got = crypto.scryptSync(String(password), Buffer.from(saltB64, "base64"), want.length, { N: 16384, r: 8, p: 1 });
  return crypto.timingSafeEqual(got, want);
}
const safeEq = (a, b) => {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};

// ---------- TOTP (RFC 6238, SHA-1, 30 s) ----------
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function base32Decode(s) {
  let bits = 0, val = 0;
  const out = [];
  for (const ch of s.replace(/[\s=-]/g, "").toUpperCase()) {
    const i = B32.indexOf(ch);
    if (i < 0) throw new Error("bad base32");
    val = (val << 5) | i; bits += 5;
    if (bits >= 8) { bits -= 8; out.push((val >> bits) & 0xff); }
  }
  return Buffer.from(out);
}
function base32Encode(buf) {
  let bits = 0, val = 0, out = "";
  for (const b of buf) {
    val = (val << 8) | b; bits += 8;
    while (bits >= 5) { bits -= 5; out += B32[(val >> bits) & 31]; }
  }
  if (bits) out += B32[(val << (5 - bits)) & 31];
  return out;
}
function hotpRaw(key, counter) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac("sha1", key).update(msg).digest();
  const o = h[h.length - 1] & 0xf;
  return ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
}
/** Accepts 6- or 8-digit codes (an 8-digit code's last 6 digits are the 6-digit code), ±1 step of clock drift. */
function checkTotp(code, secretB32, now = Date.now()) {
  code = String(code || "").replace(/\s/g, "");
  if (!/^(\d{6}|\d{8})$/.test(code)) return false;
  const key = base32Decode(secretB32);
  const step = Math.floor(now / 1000 / 30);
  const mod = 10 ** code.length;
  for (const d of [0, -1, 1]) {
    if (safeEq(String(hotpRaw(key, step + d) % mod).padStart(code.length, "0"), code)) return true;
  }
  return false;
}
function totpNow(secretB32, digits = 8, now = Date.now()) {
  return String(hotpRaw(base32Decode(secretB32), Math.floor(now / 1000 / 30)) % 10 ** digits).padStart(digits, "0");
}

// ---------- signed tokens ----------
const b64u = (b) => Buffer.from(b).toString("base64url");
function sign(payload, secret) {
  const body = b64u(JSON.stringify(payload));
  return `${body}.${crypto.createHmac("sha256", secret).update(body).digest("base64url")}`;
}
function verify(token, secret, kind) {
  const [body, mac] = String(token || "").split(".");
  if (!body || !mac) return null;
  if (!safeEq(mac, crypto.createHmac("sha256", secret).update(body).digest("base64url"))) return null;
  let p;
  try { p = JSON.parse(Buffer.from(body, "base64url").toString()); } catch { return null; }
  if (p.k !== kind || !(p.exp > Date.now())) return null;
  return p;
}

// ---------- brute-force lockout (per client key; in memory) ----------
const fails = new Map();
function locked(key) {
  const f = fails.get(key);
  if (f && f.until > Date.now()) return Math.ceil((f.until - Date.now()) / 60000);
  return 0;
}
function noteFail(key) {
  const f = fails.get(key) || { n: 0, until: 0 };
  f.n++;
  if (f.n >= MAX_FAILS) { f.n = 0; f.until = Date.now() + LOCK_MIN * 60000; }
  fails.set(key, f);
}

// ---------- SMS (Twilio) ----------
async function sendSms(sms, to, text) {
  const res = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${sms.sid}/Messages.json`, {
    method: "POST",
    headers: {
      authorization: "Basic " + Buffer.from(`${sms.sid}:${sms.token}`).toString("base64"),
      "content-type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({ From: sms.from, To: to, Body: text }),
  });
  if (!res.ok) throw new Error(`SMS provider error ${res.status}`);
}
const maskPhone = (p) => p.replace(/^(\+?\d{2})\d+(\d{2})$/, "$1******$2");

// ---------- the API (framework-neutral) ----------
// Each returns { status, body, cookie? }. `client` identifies the caller for lockout (e.g. IP).
const USERNAME_RE = /^[a-z0-9._-]{3,32}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const PHONE_RE = /^\+[1-9]\d{7,14}$/;
const DUMMY_HASH = hashPassword(crypto.randomBytes(16).toString("hex")); // keeps "no such user" as slow as "wrong password"

async function qrSvg(text) {
  try { return await require("qrcode").toString(text, { type: "svg", margin: 1, errorCorrectionLevel: "M" }); }
  catch { return null; } // qrcode not installed: the page shows the setup key instead
}
function startSession(c, username) {
  const maxAge = c.sessionHours * 3600;
  const session = sign({ k: "session", u: username, exp: Date.now() + maxAge * 1000 }, c.secret);
  return { status: 200, body: { ok: true }, cookie: { value: session, maxAge } };
}
const smsTarget = (c, user) => (c.sms && user && user.phone ? user.phone : null);
const smsHash = (c, who, code) => crypto.createHmac("sha256", c.secret).update(`sms:${who}:${code}`).digest("base64url");
/** Texts a fresh 8-digit code to `to`; returns a signed token that can later check it. */
async function textCode(c, who, to, purpose) {
  const code = String(crypto.randomInt(0, 1e8)).padStart(8, "0");
  await sendSms(c.sms, to, `Your Transactions ${purpose} code is ${code}. It expires in ${SMS_CODE_MIN} minutes.`);
  return sign({ k: "sms", u: who, exp: Date.now() + SMS_CODE_MIN * 60000, h: smsHash(c, who, code) }, c.secret);
}
function smsCodeOk(c, smsToken, who, code) {
  const t = verify(smsToken, c.secret, "sms");
  return !!t && t.u === who && safeEq(t.h, smsHash(c, who, code));
}
const methodOf = (user) => (user.method === "sms" ? "sms" : "app");

async function handle(action, input, client) {
  const c = cfg();
  const lock = locked(client);
  if (lock && !["logout", "options"].includes(action)) return { status: 429, body: { error: `Too many attempts. Try again in ${lock} min.` } };

  // What the sign-up page may offer.
  if (action === "options") return { status: 200, body: { smsAvailable: !!c.sms } };

  if (action === "login") {
    const user = await users.get(input.username);
    const okPass = checkPassword(input.password || "", user ? user.passHash : DUMMY_HASH);
    if (!user || !okPass) { noteFail(client); return { status: 401, body: { error: "Wrong username or password." } }; }
    const pending = sign({ k: "pending", u: user.username, exp: Date.now() + PENDING_MIN * 60000 }, c.secret);
    const to = smsTarget(c, user);
    if (methodOf(user) === "sms") {
      // SMS users get their code straight away.
      if (!to) return { status: 503, body: { error: "SMS codes are not available right now. Ask the admin for help." } };
      const smsToken = await textCode(c, user.username, to, "login");
      return { status: 200, body: { pending, method: "sms", smsToken, sentTo: maskPhone(to), sms: maskPhone(to) } };
    }
    return { status: 200, body: { pending, method: "app", sms: to ? maskPhone(to) : null } };
  }

  // (Re)send an SMS login code.
  if (action === "sms") {
    const p = verify(input.pending, c.secret, "pending");
    if (!p) return { status: 401, body: { error: "Session expired. Sign in again." } };
    const to = smsTarget(c, await users.get(p.u));
    if (!to) return { status: 400, body: { error: "SMS is not set up." } };
    return { status: 200, body: { smsToken: await textCode(c, p.u, to, "login"), sentTo: maskPhone(to) } };
  }

  if (action === "verify") {
    const p = verify(input.pending, c.secret, "pending");
    const user = p && await users.get(p.u);
    if (!user) return { status: 401, body: { error: "Session expired. Sign in again." } };
    const code = String(input.code || "").replace(/\s/g, "");
    const ok = (user.totpSecret && checkTotp(code, user.totpSecret)) ||
      (!!input.smsToken && smsCodeOk(c, input.smsToken, user.username, code));
    if (!ok) { noteFail(client); return { status: 401, body: { error: "Wrong or expired code." } }; }
    fails.delete(client);
    return startSession(c, user.username);
  }

  // Sign-up step 1: check the details, then either hand back a new authenticator secret to scan
  // (method "app") or text a code to the mobile number (method "sms").
  // Nothing is saved until step 2 proves the chosen method works.
  if (action === "signup") {
    const username = users.norm(input.username);
    const password = String(input.password || "");
    const gmail = String(input.gmail || "").trim().toLowerCase();
    const phone = String(input.phone || "").replace(/[\s-]/g, "");
    const method = input.method === "sms" ? "sms" : "app";
    if (!USERNAME_RE.test(username)) return { status: 400, body: { error: "Username: 3–32 characters, letters, numbers, dot, dash or underscore." } };
    if (password.length < 8) return { status: 400, body: { error: "Password must be at least 8 characters." } };
    if (!EMAIL_RE.test(gmail)) return { status: 400, body: { error: "Enter the Gmail address whose transactions you want to see." } };
    if (method === "sms" && !phone) return { status: 400, body: { error: "Enter your mobile number to get codes by SMS." } };
    if (phone && !PHONE_RE.test(phone)) return { status: 400, body: { error: "Mobile number must include the country code, e.g. +919876543210." } };
    if (method === "sms" && !c.sms) return { status: 400, body: { error: "SMS codes are not available yet. Choose the authenticator app." } };
    if (await users.get(username)) return { status: 409, body: { error: "That username is taken. Choose another." } };

    const user = { username, passHash: hashPassword(password), gmail, phone: phone || null, method, totpSecret: null };
    if (method === "sms") {
      const smsToken = await textCode(c, `signup:${username}`, phone, "sign-up");
      const enroll = sign({ k: "enroll", exp: Date.now() + 15 * 60000, user }, c.secret);
      return { status: 200, body: { enroll, method, smsToken, sentTo: maskPhone(phone) } };
    }
    user.totpSecret = base32Encode(crypto.randomBytes(20));
    const enroll = sign({ k: "enroll", exp: Date.now() + 15 * 60000, user }, c.secret);
    const otpauth = `otpauth://totp/${encodeURIComponent(`Transactions:${username}`)}?secret=${user.totpSecret}` +
      "&issuer=Transactions&algorithm=SHA1&digits=8&period=30";
    return { status: 200, body: { enroll, method, otpauth, secret: user.totpSecret.replace(/(.{4})/g, "$1 ").trim(), qr: await qrSvg(otpauth) } };
  }

  // Sign-up step 2: the first code (authenticator or SMS) -> create the account (waiting for admin approval) and sign in.
  if (action === "signup-verify") {
    const e = verify(input.enroll, c.secret, "enroll");
    if (!e) return { status: 401, body: { error: "Sign-up expired. Start again." } };
    const u = e.user, code = String(input.code || "").replace(/\s/g, "");
    const ok = u.method === "sms"
      ? !!input.smsToken && smsCodeOk(c, input.smsToken, `signup:${u.username}`, code)
      : checkTotp(code, u.totpSecret);
    if (!ok) { noteFail(client); return { status: 401, body: { error: u.method === "sms" ? "Wrong or expired code." : "Wrong code. Check you scanned the new QR code." } }; }
    if (!(await users.create({ ...u, approved: false }))) return { status: 409, body: { error: "That username was just taken. Start again with another." } };
    fails.delete(client);
    return startSession(c, u.username);
  }

  if (action === "logout") return { status: 200, body: { ok: true }, cookie: { value: "", maxAge: 0 } };
  return { status: 404, body: { error: "Unknown action" } };
}

/** The signed-in username for this request's cookie, or null. */
async function sessionUser(cookieHeader) {
  const m = /(?:^|;\s*)tx_session=([^;]+)/.exec(cookieHeader || "");
  let p;
  try { p = m && verify(decodeURIComponent(m[1]), cfg().secret, "session"); } catch { return null; }
  return p && p.u && (await users.get(p.u)) ? p.u : null;
}
const isSignedIn = async (cookieHeader) => !!(await sessionUser(cookieHeader));
function cookieHeader({ value, maxAge }, secure) {
  return `tx_session=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${secure ? "; Secure" : ""}`;
}

module.exports = { handle, isSignedIn, sessionUser, cookieHeader, hashPassword, checkPassword, checkTotp, totpNow, base32Encode, cfg };
